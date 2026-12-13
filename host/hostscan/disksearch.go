package hostscan

// This file runs the disk search: it walks the machine's local
// disks (package disksearch) and hands each file to the reader that knows
// it, by name:
//
//   - library file names (libcrypto.so.*, libcrypto-3-x64.dll, …): the
//     library table (package libfiles); anything in a folder called
//     ossl-modules is an OpenSSL provider;
//   - Node.js and Python's cryptography package: an OpenSSL built into
//     the file;
//   - "java" or "java.exe" in a "bin" folder: a Java installation
//     (package java), such as one bundled inside an application;
//   - .jar, .war and .ear files: the libraries inside (package java);
//   - programs (executable files of a megabyte or more): Go programs
//     (package goprog);
//   - files named like a CA bundle (cacert.pem, ca-bundle.crt...): the
//     lists of trusted CAs that programs carry, such as Python's certifi
//     (package truststore);
//   - certificate and private key files (.pem, .crt, .p12, .key, id_rsa...):
//     the inventory of certificates and keys on disk (diskcerts.go).
//
// Every program and library is also read for the libraries it needs
// (package linking), to say which programs use each cryptography library.
//
// What was already found in the usual places is not repeated.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/clavesight/clavesight/host/containers"
	"github.com/clavesight/clavesight/host/disksearch"
	"github.com/clavesight/clavesight/host/dotnetprog"
	"github.com/clavesight/clavesight/host/goprog"
	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/host/libfiles"
	"github.com/clavesight/clavesight/host/linking"
	"github.com/clavesight/clavesight/host/sysconfig"
	"github.com/clavesight/clavesight/host/truststore"
)

// collectDisk runs the disk search and adds what it finds to the report.
func collectDisk(report *Report, root string, starts, exclude []string, includeCaches bool) {
	for _, path := range exclude {
		if _, err := os.Stat(inRoot(root, path)); errors.Is(err, fs.ErrNotExist) {
			report.Notes = append(report.Notes, "-skip-path: "+path+" does not exist on this machine.")
		}
	}

	fipsOn := report.FIPSMode == sysconfig.FIPSOn

	// Real paths already reported, so nothing is listed twice.
	seenLibraries := map[string]bool{}
	for _, library := range report.Libraries {
		seenLibraries[realPath(library.Path)] = true
	}
	seenJava := map[string]bool{}
	for _, j := range report.Java {
		seenJava[j.Path] = true
	}
	providerFolders := map[string]bool{}
	archivesNotRead := 0

	// clavesight does not report itself.
	var self fs.FileInfo
	if program, err := os.Executable(); err == nil {
		self, _ = os.Stat(program)
	}

	names := containers.Read(root) // for Java inside containers
	links := linking.New(root, libfiles.Folders(root), isCryptoFamily)

	visit := func(path string, entry fs.DirEntry) {
		full := inRoot(root, path)
		if self != nil && entry.Type().IsRegular() {
			if info, err := entry.Info(); err == nil && os.SameFile(info, self) {
				return
			}
		}
		name := entry.Name()
		folder := filepath.Dir(path)

		// A link inside a container may be absolute, and would then lead to
		// this machine's files. Its target in the container is searched
		// anyway, so the link is passed over.
		if entry.Type()&fs.ModeSymlink != 0 && containers.Top(path) != "" {
			return
		}

		switch {
		case filepath.Base(folder) == "ossl-modules":
			if !providerFolders[folder] {
				providerFolders[folder] = true
				found, problems := libfiles.IdentifyProviders(filepath.Dir(full), seenLibraries)
				report.Problems = append(report.Problems, problems...)
				for _, f := range found {
					report.Libraries = append(report.Libraries, diskLibrary(f))
				}
			}

		case libfiles.MatchesName(name):
			real := realPath(full)
			if seenLibraries[real] {
				return
			}
			f, found, err := libfiles.Identify(real)
			if err != nil {
				report.Problems = append(report.Problems, "could not read "+path+": "+err.Error())
				return
			}
			if found {
				seenLibraries[real] = true
				report.Libraries = append(report.Libraries, diskLibrary(f))
			}

		case mayEmbed(path):
			// OpenSSL built into Node.js or Python's cryptography package
			// (libfiles/embedded.go).
			real := realPath(full)
			if seenLibraries[real] {
				return
			}
			inside, _ := libfiles.MayEmbed(path)
			if inside == libfiles.InsideNode && containers.Top(path) == "" && !seenLibraries["node-list:"+real] {
				seenLibraries["node-list:"+real] = true
				report.nodeLists = append(report.nodeLists, path)
			}
			f, found, err := libfiles.IdentifyEmbedded(real, inside)
			if err != nil {
				report.Problems = append(report.Problems, "could not read "+path+": "+err.Error())
				return
			}
			if found {
				seenLibraries[real] = true
				report.Libraries = append(report.Libraries, diskLibrary(f))
			}

		case (name == "java" || name == "java.exe") && filepath.Base(folder) == "bin":
			locate := inContainer(names, root, filepath.Dir(folder))
			installation, found, problem := java.ReadHome(root, filepath.Dir(folder), fipsOn, locate)
			if locate != nil {
				// Show where each settings file really is, so the
				// container's /etc is not mistaken for this machine's.
				for i, file := range installation.SettingsFiles {
					if relative, err := filepath.Rel(root, locate(file)); err == nil {
						installation.SettingsFiles[i] = filepath.Join("/", relative)
					}
				}
			}
			if problem != "" {
				report.Problems = append(report.Problems, problem)
			}
			if found && !seenJava[installation.Path] {
				seenJava[installation.Path] = true
				report.Java = append(report.Java, javaFromInstallation(installation))
			}

		case java.IsArchive(name):
			libraries, err := java.ScanArchive(path, full)
			if err != nil {
				archivesNotRead++ // damaged, or not really an archive
				return
			}
			for _, l := range libraries {
				report.JavaLibraries = append(report.JavaLibraries, javaLibraryFrom(l))
			}

		case mayBeProgram(name, entry):
			// .NET Framework exists on Windows only.
			if runtime.GOOS == "windows" {
				if program, found := dotnetprog.Read(full); found {
					if below, why := program.StaysBelowTLS13(dotNetSystemDefault(report.DotNet)); below && !underSystemRoot(full) {
						report.DotNetPrograms = append(report.DotNetPrograms, DotNetProgram{
							Path: path, Target: program.Target, Config: program.Config, Why: why,
							Primitives: []string{dotnetprog.PrimitiveBelowTLS13}})
					}
					return
				}
			}
			if program, isGo := goprog.Read(full); isGo {
				program.Path = path
				report.GoPrograms = append(report.GoPrograms, goProgramFrom(program))
				if program.RootList && containers.Top(path) == "" {
					report.goRootLists = append(report.goRootLists, path)
				}
			}
		}

		// The libraries each program and library needs (package linking).
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() &&
			linking.MayLink(name, info.Mode().Perm()&0o111 != 0) && !ownLibraries(path) {
			links.Add(full)
		}

		// CA bundles that programs carry (truststore.AddBundles). Those in
		// containers are not read.
		if entry.Type().IsRegular() && truststore.MayBeBundle(path) && containers.Top(path) == "" {
			report.caBundles = append(report.caBundles, path)
		}

		// Certificate and private key files, for the inventory
		// (diskcerts.go): read once the trust stores are known.
		if entry.Type().IsRegular() && mayBeInventoryFile(path) {
			addInventoryFile(report, path)
		}

		// RubyGems' own certificates for rubygems.org, one file each.
		if entry.Type().IsRegular() && truststore.IsRubyGemsCertificate(path) && containers.Top(path) == "" {
			report.rubyCerts = append(report.rubyCerts, path)
		}

		// SSH clients with their own cryptography (libfiles/sshclients.go).
		if entry.Type().IsRegular() && libfiles.MayBeSSHClient(path) {
			f, found, err := libfiles.IdentifySSHClient(full)
			if err != nil {
				report.Problems = append(report.Problems, "could not read "+path+": "+err.Error())
			}
			if found {
				f.Path = path
				report.Libraries = append(report.Libraries, diskLibrary(f))
			}
		}

		// OpenSSL, rustls or Chromium's BoringSSL compiled into a program or
		// library (libfiles/builtin.go), whatever else the file is.
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() &&
			libfiles.MayHaveBuiltIn(path, info.Size(), info.Mode().Perm()&0o111 != 0) {
			// Not OpenSSL again where the file is OpenSSL itself, one of
			// its providers or Node.js.
			openSSL := !libfiles.MatchesName(name) && !mayEmbed(path) &&
				filepath.Base(folder) != "ossl-modules" && !seenLibraries[realPath(full)]
			found, err := libfiles.IdentifyBuiltIn(full, openSSL)
			if err != nil {
				report.Problems = append(report.Problems, "could not read "+path+": "+err.Error())
			}
			// Another copy of clavesight (a download for another machine,
			// say) holds the very texts these libraries are recognised by,
			// as its search patterns, but none of the libraries: it is
			// written in Go and uses Go's own TLS.
			if len(found) > 0 && isClavesight(full) {
				found = nil
			}
			for _, f := range found {
				f.Path = path
				report.Libraries = append(report.Libraries, diskLibrary(f))
				if f.Description == libfiles.InsideChromium && containers.Top(path) == "" {
					report.chromiumLists = append(report.chromiumLists, path)
				}
			}
		}
	}

	if libfiles.Uses32BitView() {
		report.Notes = append(report.Notes,
			"This is the 32-bit clavesight on 64-bit Windows: during the disk search Windows shows it SysWOW64 in place of System32, so System32 is not searched. Use the 64-bit clavesight.exe for a complete disk search.")
	}
	summary := disksearch.Walk(root, starts, exclude, includeCaches, visit)
	linkStarted := time.Now()
	links.Finish()
	for i, library := range report.Libraries {
		if library.Path != "" {
			report.Libraries[i].LinkedBy = links.LinkedBy(library.Path)
		}
	}
	linkSeconds := time.Since(linkStarted).Seconds()
	report.DiskSearch = &DiskSearch{
		Started: summary.Started, Skipped: summary.Skipped,
		Folders: summary.Folders, Files: summary.Files, Seconds: summary.Seconds,
		FoldersNotRead: summary.NotRead, NotReadExamples: summary.Examples, ArchivesNotRead: archivesNotRead,
		LinkFiles: links.Files, LinkSeconds: linkSeconds,
	}
	if summary.NotRead > 0 {
		report.Notes = append(report.Notes,
			"The disk search could not read some folders (see DISK SEARCH); run as administrator (root) for a complete search.")
	}
}

// inContainer gives how to read files for something at path inside a
// container, or nil if it is not in one.
func inContainer(names *containers.Names, root, path string) func(string) string {
	if view := names.View(root, path); view != nil {
		return view.Locate
	}
	return nil
}

// companionLibraries are the other files of the cryptography libraries
// that come with them, by the start of their names: OpenSSL's libssl,
// NSS's libssl3, libsmime3 and the rest, GnuTLS's extras, Mbed TLS's TLS
// and certificate parts. They need their library, but are part of it, not
// a separate user of it.
var companionLibraries = []string{"libssl", "libsmime3", "libnssutil3", "libsoftokn3", "libfreebl", "libnssdbm3",
	"libnssckbi", "libgnutls", "libmbedtls", "libmbedx509", "libwolfssl", "libssh"}

// isCryptoFamily says whether a file name is a cryptography library or one
// of its companions (package linking does not count these as users).
func isCryptoFamily(name string) bool {
	if libfiles.MatchesName(name) {
		return true
	}
	for _, prefix := range companionLibraries {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ownLibraries says whether a file is in a place with its own set of
// libraries, which the machine's loader does not see: containers, snaps
// and Flatpak applications. A program there that needs libcrypto.so.3
// gets its own copy, so linking it to this machine's would be wrong;
// such files are not read for links.
func ownLibraries(path string) bool {
	slashed := filepath.ToSlash(path)
	return containers.Top(path) != "" || strings.HasPrefix(slashed, "/snap/") ||
		strings.Contains(slashed, "/flatpak/")
}

// mayEmbed says whether a file may have OpenSSL built in.
func mayEmbed(path string) bool {
	_, ok := libfiles.MayEmbed(path)
	return ok
}

// mayBeProgram says whether a file is worth checking for a Go program:
// on Windows a .exe, elsewhere a file marked executable.
func mayBeProgram(name string, entry fs.DirEntry) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Ext(name), ".exe")
	}
	info, err := entry.Info()
	return err == nil && info.Mode().Perm()&0o111 != 0
}

// diskLibrary turns a library found by the disk search into the report's
// form.
func diskLibrary(f libfiles.Found) Library {
	return Library{
		Name: f.Name, UpstreamVersion: f.Version, Path: f.Path, Description: f.Description,
		FoundBy: "disk search", Capabilities: orEmpty(f.Capabilities), Primitives: orEmpty(f.Primitives),
	}
}

// underSystemRoot says whether a file is in the Windows folder: its .NET
// programs follow the installed framework and are not the machine's own
// software.
func underSystemRoot(path string) bool {
	root := os.Getenv("SystemRoot")
	return root != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(root)+string(filepath.Separator))
}

// dotNetSystemDefault says whether the registry makes every .NET Framework
// program use the system's TLS versions (SystemDefaultTlsVersions is 1 for
// 64-bit and 32-bit programs alike).
func dotNetSystemDefault(d *DotNetFramework) bool {
	if d == nil {
		return false
	}
	seen := false
	for _, s := range d.Settings {
		if s.Runtime != "v4.0.30319" {
			continue
		}
		seen = true
		if s.SystemDefaultTLSVersions != "1" {
			return false
		}
	}
	return seen
}

// goProgramFrom turns a Go program into the report's form.
// clavesightModule is the Go module clavesight is built from.
const clavesightModule = "github.com/clavesight/clavesight"

// isClavesight says whether a file is a copy of clavesight, of any version
// and for any machine, by the module Go records in every program it builds.
func isClavesight(full string) bool {
	program, isGo := goprog.Read(full)
	return isGo && program.MainModule == clavesightModule
}

func goProgramFrom(p goprog.Program) GoProgram {
	program := GoProgram{
		Path: p.Path, GoVersion: p.GoVersion, MainModule: p.MainModule, Version: p.Version,
		UsesTLS: p.UsesTLS, DefaultGODEBUG: p.DefaultGODEBUG, CryptoModules: p.CryptoModules,
		Capabilities: p.Capabilities, Primitives: p.Primitives, Checks: []GoCheck{},
	}
	for _, c := range p.Checks {
		program.Checks = append(program.Checks, GoCheck{Name: c.Name, Setting: c.Setting, Status: c.Status, Primitives: c.Primitives})
	}
	return program
}

// javaLibraryFrom turns a library found in an archive into the report's
// form.
func javaLibraryFrom(l java.ArchiveLibrary) JavaLibrary {
	library := JavaLibrary{
		Name: l.Name, Artifact: l.Artifact, Version: l.Version, Group: l.Group, MavenArtifact: l.MavenArtifact,
		Archive: l.Archive, Inside: l.Inside, IdentifiedBy: l.IdentifiedBy, Capabilities: orEmpty(l.Capabilities),
	}
	if l.Group != "" && l.MavenArtifact != "" && l.Version != "" {
		library.PURL = "pkg:maven/" + l.Group + "/" + l.MavenArtifact + "@" + l.Version
	}
	return library
}

// realPath follows symbolic links; a path that cannot be followed is kept.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// inRoot gives where a system path is found (see package java).
func inRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return filepath.Join(root, path)
}
