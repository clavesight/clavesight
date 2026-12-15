package hostscan

import (
	"strconv"

	"golang.org/x/sys/windows/registry"
)

// operatingSystem reads the Windows name, release and build number from
// the registry (the same values the "winver" dialog shows), for example
// "Windows Server 2022 Standard 21H2 (build 20348.2700)". The build
// number matters later: it decides which version of Windows's
// own cryptography (CNG, SChannel) is installed.
func operatingSystem() (osInfo, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return osInfo{}, err
	}
	defer key.Close()

	text := func(name string) string {
		value, _, _ := key.GetStringValue(name)
		return value
	}
	product := text("ProductName")               // "Windows Server 2022 Standard"
	release := text("DisplayVersion")            // "21H2" (Windows 10 20H2 and later)
	build := text("CurrentBuildNumber")          // "20348"
	revision, _, _ := key.GetIntegerValue("UBR") // the monthly update number, "2700"

	version := build
	if revision > 0 {
		version += "." + strconv.FormatUint(revision, 10)
	}
	name := product
	if release != "" {
		name += " " + release
	}
	name += " (build " + version + ")"
	// Windows 11 still says "Windows 10" in ProductName; the build number
	// (22000 and later) is what tells them apart.
	if n, err := strconv.Atoi(build); err == nil && n >= 22000 && len(product) >= 10 && product[:10] == "Windows 10" {
		name = "Windows 11" + name[10:]
	}
	return osInfo{name: name, id: "windows", version: version}, nil
}
