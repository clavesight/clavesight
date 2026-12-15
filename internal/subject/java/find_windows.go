package java

import (
	"os"

	"golang.org/x/sys/windows/registry"
)

// places lists where Java is looked for on Windows: JAVA_HOME, the
// Program Files folders two deep ("C:\Program Files\Java\jdk-21",
// "C:\Program Files\Eclipse Adoptium\jdk-21.0.5.11-hotspot"), and the
// folders Java's own installers record in the registry.
func places() []place {
	list := []place{}
	if home := os.Getenv("JAVA_HOME"); home != "" {
		list = append(list, place{path: home, depth: 0, foundBy: "JAVA_HOME"})
	}
	for _, variable := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if folder := os.Getenv(variable); folder != "" {
			list = append(list, place{path: folder, depth: 2, foundBy: "Java folder"})
		}
	}
	for _, home := range registryHomes() {
		list = append(list, place{path: home, depth: 0, foundBy: "registry"})
	}
	return list
}

// javaSoftKeys are where Oracle's installers (and some others) record
// each installed version, as SOFTWARE\JavaSoft\<key>\<version>, value
// JavaHome.
var javaSoftKeys = []string{"JDK", "JRE", "Java Development Kit", "Java Runtime Environment"}

// registryHomes reads every JavaHome under SOFTWARE\JavaSoft, in both the
// 64-bit and the 32-bit view of the registry.
func registryHomes() []string {
	homes := []string{}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		for _, name := range javaSoftKeys {
			key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\JavaSoft\`+name,
				registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|view)
			if err != nil {
				continue
			}
			versions, _ := key.ReadSubKeyNames(-1)
			for _, version := range versions {
				sub, err := registry.OpenKey(key, version, registry.QUERY_VALUE|view)
				if err != nil {
					continue
				}
				if home, _, err := sub.GetStringValue("JavaHome"); err == nil && home != "" {
					homes = append(homes, home)
				}
				sub.Close()
			}
			key.Close()
		}
	}
	return homes
}
