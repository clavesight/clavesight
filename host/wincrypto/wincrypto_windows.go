package wincrypto

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemFiles are the files described, under System32 (cng.sys under
// System32\drivers), with what each does.
var systemFiles = []struct {
	path, role string
}{
	{`bcrypt.dll`, "CNG: the cryptography functions programs call"},
	{`bcryptprimitives.dll`, "CNG: the algorithms themselves (Microsoft's FIPS 140 validated module)"},
	{`drivers\cng.sys`, "CNG for the Windows kernel and drivers"},
	{`ncrypt.dll`, "CNG key storage (certificates' private keys, smart cards, TPM)"},
	{`schannel.dll`, "SChannel: Windows' TLS"},
	{`ncryptsslp.dll`, "SChannel's TLS calculations, through CNG"},
	{`rsaenh.dll`, "CryptoAPI (older programs): RSA and AES provider"},
	{`dssenh.dll`, "CryptoAPI (older programs): DSA and Diffie-Hellman provider"},
	{`crypt32.dll`, "certificates: checking chains, the certificate stores"},
}

// kindNames name CNG's algorithm classes (the "interface" numbers in
// bcrypt.h).
var kindNames = map[uint32]string{
	3: "encryption", // BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE
	4: "key agreement",
	5: "signature",
	8: "key encapsulation", // BCRYPT_KEY_ENCAPSULATION_INTERFACE (seen on Windows Server 2025)
}

// kindName names an algorithm class, or gives its number.
func kindName(class uint32) string {
	if name, known := kindNames[class]; known {
		return name
	}
	return fmt.Sprintf("other (CNG class %d)", class)
}

// SystemFiles describes Windows' cryptography files. Files that are
// missing are left out; files whose version cannot be read are listed
// without one, with a problem.
func SystemFiles() (files []SystemFile, problems []string) {
	files = []SystemFile{}
	folder := systemFolder()
	for _, f := range systemFiles {
		path := filepath.Join(folder, f.path)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		file := SystemFile{Name: filepath.Base(f.path), Path: displayPath(path), Role: f.role}
		version, description, err := fileVersion(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("could not read the version of %s: %v", file.Path, err))
		}
		file.Version, file.Description = version, description
		files = append(files, file)
	}
	return files, problems
}

// systemFolder is System32. A 32-bit clavesight asking for System32 would
// be shown SysWOW64 instead, so it uses "Sysnative", which reaches the
// real one.
func systemFolder() string {
	windowsFolder := systemRoot()
	if runtime.GOARCH == "386" {
		if info, err := os.Stat(filepath.Join(windowsFolder, "Sysnative")); err == nil && info.IsDir() {
			return filepath.Join(windowsFolder, "Sysnative")
		}
	}
	return filepath.Join(windowsFolder, "System32")
}

// displayPath shows a Sysnative path as the System32 path people know.
func displayPath(path string) string {
	windowsFolder := systemRoot()
	sysnative := filepath.Join(windowsFolder, "Sysnative")
	if len(path) >= len(sysnative) && path[:len(sysnative)] == sysnative {
		return filepath.Join(windowsFolder, "System32") + path[len(sysnative):]
	}
	return path
}

// fileVersion reads a file's version resource: the numeric file version
// ("10.0.26100.33648") and its description.
func fileVersion(path string) (version, description string, err error) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil {
		return "", "", err
	}
	data := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])); err != nil {
		return "", "", err
	}

	var fixed *windows.VS_FIXEDFILEINFO
	var length uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&data[0]), `\`, unsafe.Pointer(&fixed), &length); err != nil {
		return "", "", err
	}
	version = fmt.Sprintf("%d.%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff)

	// The description is text, stored per language: take the first
	// language listed.
	var translation *[2]uint16
	if err := windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&translation), &length); err == nil && length >= 4 {
		var text *uint16
		name := fmt.Sprintf(`\StringFileInfo\%04x%04x\FileDescription`, translation[0], translation[1])
		if err := windows.VerQueryValue(unsafe.Pointer(&data[0]), name, unsafe.Pointer(&text), &length); err == nil && length > 0 {
			description = windows.UTF16PtrToString(text)
		}
	}
	return version, description, nil
}

// CNG's functions, from bcrypt.dll (always present).
var (
	bcrypt               = windows.NewLazySystemDLL("bcrypt.dll")
	procEnumAlgorithms   = bcrypt.NewProc("BCryptEnumAlgorithms")
	procBCryptFreeBuffer = bcrypt.NewProc("BCryptFreeBuffer")
)

// The operation kinds asked for (bcrypt.h).
const (
	operationAsymmetricEncryption = 0x04
	operationSecretAgreement      = 0x08
	operationSignature            = 0x10
	operationKeyEncapsulation     = 0x80 // only in Windows versions with ML-KEM
)

// algorithmIdentifier is CNG's BCRYPT_ALGORITHM_IDENTIFIER.
type algorithmIdentifier struct {
	name  *uint16
	class uint32
	flags uint32
}

// Algorithms asks CNG for its public-key algorithms (encryption, key
// agreement, signature and, where Windows has it, key encapsulation),
// sorted by name.
func Algorithms() ([]Algorithm, error) {
	if err := procEnumAlgorithms.Find(); err != nil {
		return nil, err
	}
	operations := uint32(operationAsymmetricEncryption | operationSecretAgreement | operationSignature)
	list, err := enumAlgorithms(operations | operationKeyEncapsulation)
	if err != nil {
		// Older Windows does not know the key encapsulation kind and
		// refuses the whole request: ask again without it.
		list, err = enumAlgorithms(operations)
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// enumAlgorithms makes one BCryptEnumAlgorithms call.
func enumAlgorithms(operations uint32) ([]Algorithm, error) {
	var count uint32
	var first *algorithmIdentifier
	status, _, _ := procEnumAlgorithms.Call(uintptr(operations), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&first)), 0)
	if status != 0 {
		return nil, fmt.Errorf("CNG refused to list its algorithms (status 0x%08x)", uint32(status))
	}
	defer procBCryptFreeBuffer.Call(uintptr(unsafe.Pointer(first)))

	algorithms := []Algorithm{}
	for _, id := range unsafe.Slice(first, count) {
		algorithms = append(algorithms, Algorithm{Name: windows.UTF16PtrToString(id.name), Kind: kindName(id.class)})
	}
	return algorithms, nil
}

// systemRoot is the Windows folder, spelt as on the disk ("C:\\Windows",
// though the SystemRoot variable may say "C:\\WINDOWS"), so paths are the
// same in every report and CBOM.
func systemRoot() string {
	folder := os.Getenv("SystemRoot")
	if folder == "" {
		folder = `C:\Windows`
	}
	if real, err := filepath.EvalSymlinks(folder); err == nil {
		return real
	}
	return folder
}
