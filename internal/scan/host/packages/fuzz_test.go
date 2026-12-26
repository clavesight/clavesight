package packages

import "testing"

// The package managers' output is read without trusting its shape.
func FuzzManagerOutput(f *testing.F) {
	f.Add("openssl\t(none)\t3.5.9\t1.el9\tx86_64\n")
	f.Add("openssl\t3.5.4-1~deb13u1\tamd64\tinstall ok installed\n")
	f.Add("diversion by x from: /usr/lib/a\nlibssl3:amd64, openssl: /usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	f.Add("P:libssl3\nV:3.5.4-r0\nA:x86_64\n\n/usr/lib/libssl.so.3 is owned by libssl3-3.5.4-r0\n")
	f.Add("openssl 3.5.4,1 FreeBSD:15:amd64\n")
	f.Add("%NAME%\nopenssl\n\n%VERSION%\n1:4.1.1-1\n\n%ARCH%\nx86_64\n")
	f.Fuzz(func(t *testing.T, output string) {
		parseRPMList(output, "redhat")
		parseDpkgList(output, "debian")
		parseDpkgOwners(output)
		parseAPKList(output, "alpine")
		parseAPKOwner(output)
		parsePkgList(output)
		parsePacmanDesc(output, "arch")
	})
}
