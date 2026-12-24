package diskcrypt

// This file asks Windows about BitLocker volumes. The question is put to
// Windows' own management interface (the Win32_EncryptableVolume class)
// through PowerShell; this file holds the script and reads its answer, and
// bitlocker_windows.go runs it.
//
// The script asks only for each volume's cipher, state and the kinds of
// "key protector" (BitLocker's word for an unlock method), and the
// version of the TPM. For a protector that uses a certificate it also asks
// for the certificate's thumbprint and public key (GetKeyProtectorCertificate),
// to say which algorithm and size protects the volume. It never calls the
// functions that return recovery passwords or keys.
//
// The TPM's version matters (tpmMethod): a TPM 1.2 seals a key by
// encrypting it with its RSA-2048 storage root key, where a TPM 2.0 uses
// symmetric encryption.

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// bitLockerScript uses no double quotes, so it passes safely as one
// argument.
//
// Its first line must stay first. PowerShell loads a module by itself the
// first time one of its commands is used, and it looks in the user's own
// Documents folder before Windows' folder. A program running as the user,
// without administrator rights, could put a module there that then runs
// elevated when the user scans as administrator. So only Windows' own
// modules are looked for. (No command is used to build the path: it would
// load a module too.)
const bitLockerScript = `$env:PSModulePath = $PSHOME + '\Modules'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function ask($volume, $method, $with) { Invoke-CimMethod -InputObject $volume -MethodName $method -Arguments $with }
try {
  $found = @(foreach ($v in @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume)) {
    $ids = @((ask $v 'GetKeyProtectors' @{}).VolumeKeyProtectorID)
    [pscustomobject]@{
      drive = [string]$v.DriveLetter
      device = [string]$v.DeviceID
      protection = $v.ProtectionStatus
      conversion = (ask $v 'GetConversionStatus' @{}).ConversionStatus
      method = (ask $v 'GetEncryptionMethod' @{}).EncryptionMethod
      protectors = @(foreach ($id in $ids) { if ($id) {
        $type = (ask $v 'GetKeyProtectorType' @{VolumeKeyProtectorID = $id}).KeyProtectorType
        $thumbprint = ''
        $key = ''
        if ($type -eq 7 -or $type -eq 9) {
          try {
            $c = ask $v 'GetKeyProtectorCertificate' @{VolumeKeyProtectorID = $id}
            $thumbprint = [string]$c.CertThumbprint
            if ($c.PublicKey) { $key = [Convert]::ToBase64String([byte[]]$c.PublicKey) }
          } catch {}
        }
        [pscustomobject]@{type = $type; thumbprint = $thumbprint; key = $key}
      } })
    }
  })
  $tpm = ''
  try { $tpm = [string](Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm).SpecVersion } catch {}
  ConvertTo-Json -InputObject @{volumes = $found; tpm = $tpm} -Depth 4 -Compress
} catch {
  ConvertTo-Json -InputObject @{failed = [string]$_.Exception.NativeErrorCode; message = [string]$_.Exception.Message} -Compress
}`

// dotNetSettings are the starts of the names of environment variables that
// change what the .NET runtime, which PowerShell runs on, loads. A user can
// set them without administrator rights, and an elevated program is given
// them too: COR_PROFILER_PATH, for one, names a DLL to load.
var dotNetSettings = []string{"COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "APPDOMAIN_MANAGER_"}

// powerShellEnvironment gives the environment to run PowerShell in: this
// program's own, less the dotNetSettings.
func powerShellEnvironment(environment []string) []string {
	kept := []string{}
	for _, entry := range environment {
		name := strings.ToUpper(entry) // names are not case-sensitive on Windows
		if !slices.ContainsFunc(dotNetSettings, func(start string) bool { return strings.HasPrefix(name, start) }) {
			kept = append(kept, entry)
		}
	}
	return kept
}

// ErrNeedsAdministrator means Windows would not say without administrator
// rights.
var ErrNeedsAdministrator = errors.New("administrator rights are needed to ask about BitLocker")

type bitLockerAnswer struct {
	Volumes []struct {
		Drive, Device string
		Protection    int // 0 off, 1 on
		Conversion    int // 0 fully decrypted
		Method        int
		Protectors    []bitLockerProtector
	}
	// TPM is the chip's specification version, for example "2.0, 0, 1.64";
	// empty if there is none or it could not be read.
	TPM             string
	Failed, Message string
}

// bitLockerProtector is one key protector. Thumbprint and Key (the public
// key, Base64) are given for the kinds that use a certificate, if Windows
// would say.
type bitLockerProtector struct {
	Type       int
	Thumbprint string
	Key        string
}

// bitLockerCiphers are the numbers GetEncryptionMethod gives. The key size
// is the whole key: XTS uses two.
var bitLockerCiphers = map[int]struct {
	cipher string
	bits   int
}{
	1: {"aes-cbc-diffuser", 128},
	2: {"aes-cbc-diffuser", 256},
	3: {"aes-cbc", 128},
	4: {"aes-cbc", 256},
	5: {"drive hardware encryption", 0},
	6: {"aes-xts", 256},
	7: {"aes-xts", 512},
}

// bitLockerProtectors are the numbers GetKeyProtectorType gives.
var bitLockerProtectors = map[int]Method{
	1: {Type: MethodTPM},
	2: {Type: "external key file (USB stick)"},
	3: {Type: "recovery password"},
	4: {Type: MethodTPM, Detail: "with a PIN"},
	5: {Type: MethodTPM, Detail: "with a startup key file"},
	6: {Type: MethodTPM, Detail: "with a PIN and a startup key file"},
	7: {Type: "certificate", Detail: "smart card or data recovery agent: RSA or elliptic curve", PublicKey: true},
	8: {Type: "passphrase"},
	9: {Type: "Network Unlock", Detail: "a server's certificate (RSA)", PublicKey: true},
	10: {Type: "Active Directory account or group", Unknown: true,
		Detail: "whether this uses public-key cryptography has not been established"},
}

// tpmMethod adds to a TPM unlock method what the TPM's version means for
// it. extra is true when a PIN or startup key is needed as well.
func tpmMethod(method Method, version string, extra bool) Method {
	note := ""
	switch {
	case strings.HasPrefix(version, "2."):
		return method
	case strings.HasPrefix(version, "1.") && !extra:
		method.PublicKey, method.Primitive = true, "RSA-2048"
		note = "TPM 1.2 seals the key with its RSA-2048 root key, whose private half stays in the chip"
	case strings.HasPrefix(version, "1."):
		method.Unknown, method.Primitive = true, "RSA-2048"
		note = "TPM 1.2 uses RSA; whether the PIN or startup key also protects the key has not been established"
	default:
		method.Unknown = true
		note = "the TPM's version could not be read, and a TPM 1.2 would use RSA"
	}
	if method.Detail != "" {
		note = method.Detail + "; " + note
	}
	method.Detail = note
	return method
}

// certificateMethod adds to a certificate protector the algorithm and size
// of the certificate's key, and its thumbprint, so that the report says
// what protects the volume. Windows gives the key as the certificate itself,
// or as the bare public key; both are tried. If neither can be read the
// description stays as it was.
func certificateMethod(method Method, protector bitLockerProtector) Method {
	if protector.Thumbprint != "" {
		method.Detail += "; certificate " + protector.Thumbprint
	}
	raw, err := base64.StdEncoding.DecodeString(protector.Key)
	if err != nil || len(raw) == 0 {
		return method
	}
	var key any
	if certificate, err := x509.ParseCertificate(raw); err == nil {
		key = certificate.PublicKey
	} else if parsed, err := x509.ParsePKIXPublicKey(raw); err == nil {
		key = parsed
	} else if parsed, err := x509.ParsePKCS1PublicKey(raw); err == nil {
		key = parsed
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		method.Primitive = fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		method.Primitive = k.Curve.Params().Name // for example "P-256"
	default:
		return method
	}
	method.Detail = strings.Replace(method.Detail, "RSA or elliptic curve", method.Primitive, 1)
	return method
}

// parseBitLocker reads the script's answer. A machine without the
// BitLocker feature has no volumes.
func parseBitLocker(output []byte) (Result, error) {
	result := Result{}
	answer := bitLockerAnswer{}
	if err := json.Unmarshal(output, &answer); err != nil {
		return result, errors.New("PowerShell's answer about BitLocker could not be read")
	}
	switch answer.Failed {
	case "":
	case "InvalidNamespace":
		return result, nil
	case "AccessDenied":
		return result, ErrNeedsAdministrator
	default:
		return result, errors.New("asking about BitLocker failed: " + strings.TrimSpace(answer.Message))
	}
	for _, v := range answer.Volumes {
		if v.Conversion == 0 && v.Method == 0 {
			continue // not encrypted
		}
		volume := Volume{Device: v.Drive, Format: "BitLocker"}
		if volume.Device == "" {
			volume.Device = v.Device // a volume with no drive letter
		}
		cipher := bitLockerCiphers[v.Method]
		volume.Cipher, volume.KeyBits = cipher.cipher, cipher.bits
		// Protection "off" on an encrypted volume (suspended, or never
		// switched on) means the key is on the disk for anyone to read. A
		// locked volume also reports other than "on", so only 0 counts.
		volume.Unprotected = v.Protection == 0 && v.Conversion != 0
		for _, protector := range v.Protectors {
			number := protector.Type
			method, known := bitLockerProtectors[number]
			if !known {
				method = Method{Type: MethodOther, Detail: "a kind of key protector not known to Clavesight", Unknown: true}
			}
			if method.Type == MethodTPM {
				method = tpmMethod(method, answer.TPM, number != 1)
			}
			if method.PublicKey && (number == 7 || number == 9) {
				method = certificateMethod(method, protector)
			}
			volume.add(method)
		}
		result.Volumes = append(result.Volumes, volume)
	}
	return result, nil
}
