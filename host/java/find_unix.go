//go:build !windows

package java

import "os"

// places lists where Java is looked for on Linux, macOS and the BSDs.
func places() []place {
	list := []place{}
	if home := os.Getenv("JAVA_HOME"); home != "" {
		list = append(list, place{path: home, depth: 0, foundBy: "JAVA_HOME"})
	}
	return append(list,
		place{path: "/usr/lib/jvm", depth: 1, foundBy: "Java folder"},   // Linux packages (RHEL, Debian)
		place{path: "/usr/lib64/jvm", depth: 1, foundBy: "Java folder"}, // some older RPM systems
		place{path: "/usr/java", depth: 1, foundBy: "Java folder"},      // Oracle's own RPMs
		place{path: "/opt", depth: 2, foundBy: "Java folder"},           // unpacked downloads, /opt/java/openjdk
		place{path: "/usr/local", depth: 1, foundBy: "Java folder"},     // FreeBSD packages, /usr/local/openjdk21
		place{path: "/Library/Java/JavaVirtualMachines", depth: 1, foundBy: "Java folder"},
	)
}
