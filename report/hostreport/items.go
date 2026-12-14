package hostreport

// This file names the report's items as the findings, the reports and the
// readiness summary show them ("Library: OpenSSL 3.5.9 (/usr/lib/...)"), so
// each item reads the same everywhere.

import (
	"slices"
	"strings"
)

// LibraryItem names a library in the findings.
func LibraryItem(l Library) string {
	return "Library: " + strings.TrimSpace(l.Name+" "+l.UpstreamVersion) + " (" + l.Path + ")"
}

// JavaItem names a Java installation in the findings.
func JavaItem(j Java) string {
	return strings.TrimSpace("Java "+j.Version) + " (" + j.Path + ")"
}

// OpenSSHServerItem names an OpenSSH server in the findings, by its
// sshd_config.
func OpenSSHServerItem(s SSHServer) string {
	return VersionText("OpenSSH server", s.Version) + " (" + s.Path + ")"
}

// OpenSSHClientItem names an OpenSSH client in the findings, by its
// ssh_config.
func OpenSSHClientItem(c SSHClient) string {
	return VersionText("OpenSSH client", c.Version) + " (" + c.Path + ")"
}

// JavaLibraryPart gives an archive library's part as people call it:
// "org.bouncycastle:bcprov-jdk18on" (from pom.properties) and
// "bcprov-jdk15on" become "bcprov"; "bcprov" stays as it is.
func JavaLibraryPart(l JavaLibrary) string {
	part := l.Artifact
	if at := strings.LastIndex(part, ":"); at >= 0 {
		part = part[at+1:]
	}
	if at := strings.Index(part, "-jdk"); at > 0 {
		part = part[:at]
	}
	return part
}

// JavaLibraryPath gives where a library inside a Java archive is: the
// archive on disk, then "!" and the path within it, if it is inside
// another archive ("/opt/shop.war!WEB-INF/lib/bctls.jar").
func JavaLibraryPath(l JavaLibrary) string {
	if l.Inside != "" {
		return l.Archive + "!" + l.Inside
	}
	return l.Archive
}

// JavaLibraryItem names a library inside a Java archive in the findings.
func JavaLibraryItem(l JavaLibrary) string {
	return strings.TrimSpace(l.Name+" "+l.Version) + " (" + JavaLibraryPart(l) + ", " + JavaLibraryPath(l) + ")"
}

// IsBouncyCastleTLS says whether a library inside a Java archive is
// Bouncy Castle's TLS part (bctls, bctls-fips, or a bundle or shaded copy
// that holds its TLS code): a TLS stack, counted in the TLS answer.
func IsBouncyCastleTLS(l JavaLibrary) bool {
	return l.Name == "Bouncy Castle" && slices.Contains(l.Capabilities, JavaBouncyCastleTLS)
}

// GoItem names a Go program in the findings.
func GoItem(g GoProgram) string {
	return "Go program " + g.Path + " (" + g.GoVersion + ")"
}

// DotNetItem names a .NET Framework program in the findings.
func DotNetItem(d DotNetProgram) string {
	return ".NET Framework program " + d.Path + " (" + d.Why + ")"
}
