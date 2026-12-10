package hostscan

import (
	"os"
	"regexp"
)

// plistValue finds <key>NAME</key><string>VALUE</string> in a property
// list file.
func plistValue(plist, key string) string {
	match := regexp.MustCompile(`<key>` + regexp.QuoteMeta(key) + `</key>\s*<string>([^<]*)</string>`).FindStringSubmatch(plist)
	if match == nil {
		return ""
	}
	return match[1]
}

// operatingSystem reads the macOS version from SystemVersion.plist, a
// plain-text file that every Mac has, rather than running sw_vers.
func operatingSystem() (osInfo, error) {
	data, err := os.ReadFile("/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		return osInfo{}, err
	}
	plist := string(data)
	name := plistValue(plist, "ProductName") // "macOS"
	version := plistValue(plist, "ProductVersion")
	return osInfo{name: name + " " + version, id: "macos", version: version}, nil
}
