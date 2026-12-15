package hostscan

// This file collects Windows' own cryptography: what SChannel, Windows' TLS, allows (package
// sysconfig reads it from the registry), and Windows' cryptography files
// and CNG's algorithms (package wincrypto). On other systems both readers
// return nothing and the report has neither part.

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/scan/host/wincrypto"
)

// collectWindows adds SChannel's settings and Windows' cryptography to
// the report.
func collectWindows(report *hostreport.Report) {
	if runtime.GOOS != "windows" {
		return
	}
	if s := sysconfig.ReadSystemSChannel(windowsBuild(report.Machine.OSVersion)); s != nil {
		report.SChannel = describeSChannel(s)
		// Programs use SChannel by loading its DLL.
		if root := os.Getenv("SystemRoot"); root != "" {
			report.SChannel.DLL = filepath.Join(root, "System32", "schannel.dll")
		}
		report.Notes = append(report.Notes,
			"SChannel's settings are what Windows allows; a program can still ask for less (some older .NET Framework programs ask for TLS 1.0 only). A network scan of a Windows service (Remote Desktop on port 3389, IIS on 443) shows what it really offers.")
	}

	files, problems := wincrypto.SystemFiles()
	report.Problems = append(report.Problems, problems...)
	windowsCrypto := &hostreport.WindowsCrypto{SystemFiles: []hostreport.WindowsFile{}, CNGAlgorithms: []hostreport.CNGAlgorithm{}, Capabilities: []string{}}
	for _, f := range files {
		windowsCrypto.SystemFiles = append(windowsCrypto.SystemFiles, hostreport.WindowsFile{
			Name: f.Name, Path: f.Path, Version: f.Version, Description: f.Description, Role: f.Role})
	}
	algorithms, err := wincrypto.Algorithms()
	if err != nil {
		report.Problems = append(report.Problems, "could not list CNG's algorithms: "+err.Error())
	}
	for _, a := range algorithms {
		windowsCrypto.CNGAlgorithms = append(windowsCrypto.CNGAlgorithms, hostreport.CNGAlgorithm{Name: a.Name, Kind: a.Kind})
	}
	windowsCrypto.Capabilities = wincrypto.Capabilities(algorithms)
	report.WindowsCrypto = windowsCrypto
}

// windowsBuild reads the build number from the Windows version
// ("26100.33650" gives 26100); 0 if it cannot be read.
func windowsBuild(version string) int {
	digits := 0
	for digits < len(version) && version[digits] >= '0' && version[digits] <= '9' {
		digits++
	}
	build, _ := strconv.Atoi(version[:digits])
	return build
}

// describeSChannel turns SChannel's settings into the report's form,
// with the network scan's names and primitives (classified later, with
// everything else).
func describeSChannel(s *sysconfig.SChannel) *hostreport.SChannel {
	described := &hostreport.SChannel{
		WindowsBuild: s.Build, Protocols: []hostreport.SChannelEntry{},
		CipherSuites: []hostreport.SChannelEntry{}, CipherSuitesFrom: s.CipherSuitesFrom,
		Groups: []hostreport.SChannelEntry{}, GroupsFrom: s.GroupsFrom,
		SignatureSchemes: []hostreport.SChannelEntry{}, SignatureSchemesFrom: s.SignatureSchemesFrom,
		KeySizes: []hostreport.SChannelKeySize{}, OtherSettings: s.OtherSettings, RegistryKeys: s.Keys,
	}
	entry := func(setting sysconfig.SChannelSetting, name string, primitives []string) hostreport.SChannelEntry {
		e := hostreport.SChannelEntry{Name: name, Side: setting.Side, Status: setting.Status, Setting: setting.Setting, Primitives: orEmpty(primitives)}
		if name != setting.Name {
			e.WindowsName = setting.Name
		}
		return e
	}
	for _, p := range s.Protocols {
		described.Protocols = append(described.Protocols, entry(p, p.Name, p.Primitives))
	}
	for _, suite := range s.CipherSuites {
		name, _, primitives, _ := tlsreport.CipherSuiteByName(suite.Name)
		described.CipherSuites = append(described.CipherSuites, entry(suite, name, primitives))
	}
	for _, group := range s.Groups {
		name, primitives, _ := tlsreport.WindowsGroupByName(group.Name)
		described.Groups = append(described.Groups, entry(group, name, primitives))
	}
	for _, scheme := range s.SignatureSchemes {
		name, primitives, _ := tlsreport.SignatureSchemeByName(scheme.Name)
		described.SignatureSchemes = append(described.SignatureSchemes, entry(scheme, name, primitives))
	}

	// Key sizes get primitives only when suites that use them can be
	// used: with no Diffie-Hellman suite on, the Diffie-Hellman minimum
	// does not matter.
	usable := func(prefix string) bool {
		for _, suite := range s.CipherSuites {
			if strings.HasPrefix(strings.ToUpper(suite.Name), prefix) && suite.Status != sysconfig.StatusDisabled {
				return true
			}
		}
		return false
	}
	for _, size := range s.KeySizes {
		keySize := hostreport.SChannelKeySize{Name: size.Name, Bits: size.Bits, Setting: size.Setting, Primitives: []string{}}
		switch {
		case strings.HasPrefix(size.Name, "Diffie-Hellman") && usable("TLS_DHE_"):
			keySize.Primitives = []string{tlsreport.FFDHPrimitive(size.Bits)}
		case strings.HasPrefix(size.Name, "RSA") && usable("TLS_RSA_"):
			keySize.Primitives = certinfo.KeyPrimitives("RSA", size.Bits, "")
		}
		described.KeySizes = append(described.KeySizes, keySize)
	}
	return described
}
