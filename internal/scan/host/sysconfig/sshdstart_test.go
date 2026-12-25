package sysconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
)

const (
	yes, no = opensshreport.StartsYes, opensshreport.StartsNo
	sshd    = "/usr/sbin/sshd"
)

// The states are those of Ubuntu 26.04 and AlmaLinux 10 with their SSH service
// switched off and on, but for the ones with made-up names.
func TestSystemdStarts(t *testing.T) {
	const lib, etc = "/usr/lib/systemd/system/", "/etc/systemd/system/"
	service := map[string]string{lib + "sshd.service": "[Service]\nExecStart=/usr/sbin/sshd -D $OPTIONS\n",
		lib + "sshd@.service":        "[Service]\nExecStart=-/usr/sbin/sshd -i $OPTIONS\n",
		lib + "sshd.socket":          "[Socket]\nListenStream=22\nAccept=yes\n",
		lib + "other.service":        "[Service]\nExecStart=/usr/bin/other --with /usr/sbin/sshdx\n",
		lib + "sshd-keygen.service":  "[Service]\nExecStart=/usr/libexec/openssh/sshd-keygen ed25519\n",
		"/run/systemd/system/README": ""}
	for name, test := range map[string]struct {
		files   map[string]string
		links   []string // enabled, by the folder of the target
		program string
		want    string
	}{
		"off":                 {links: []string{"multi-user.target.wants/other.service"}, want: no},
		"service":             {links: []string{"multi-user.target.wants/sshd.service"}, want: yes},
		"socket":              {links: []string{"sockets.target.wants/sshd.socket"}, want: yes},
		"key maker only":      {links: []string{"sshd.service.wants/sshd-keygen.service", "multi-user.target.wants/sshd-keygen.service"}, want: no},
		"another program":     {links: []string{"multi-user.target.wants/sshd.service"}, program: "/usr/local/sbin/sshd", want: no},
		"required":            {links: []string{"multi-user.target.requires/sshd.service"}, want: yes},
		"changed to another":  {files: map[string]string{etc + "sshd.service": "ExecStart=/opt/sshd\n"}, links: []string{"multi-user.target.wants/sshd.service"}, want: no},
		"by an addition":      {files: map[string]string{etc + "other.service.d/a.conf": "ExecStart=\nExecStart=@/usr/sbin/sshd sshd\n"}, links: []string{"multi-user.target.wants/other.service"}, want: yes},
		"an instance":         {links: []string{"multi-user.target.wants/sshd@one.service"}, want: yes},
		"socket names it":     {files: map[string]string{lib + "door.socket": "[Socket]\nService=sshd.service\n"}, links: []string{"sockets.target.wants/door.socket"}, want: yes},
		"systemd's own local": {files: map[string]string{"/run/systemd/generator/sockets.target.wants/sshd-unix-local.socket": ""}, want: no},
		"merged folders":      {files: map[string]string{lib + "sshd.service": "ExecStart=/usr/bin/sshd -D\n"}, links: []string{"multi-user.target.wants/sshd.service"}, want: yes},
	} {
		root := t.TempDir()
		for path, text := range service {
			write(t, root, path, text)
		}
		for path, text := range test.files {
			write(t, root, path, text)
		}
		for _, link := range test.links {
			write(t, root, etc+link, "")
		}
		if test.program == "" {
			test.program = sshd
		}
		if got := SSHDStarts(root, "linux", test.program); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
	root := t.TempDir()
	write(t, root, etc+"multi-user.target.wants/sshd.service", "")
	if got := SSHDStarts(root, "linux", sshd); got != "" {
		t.Errorf("without systemd: %q", got)
	}
	if got := SSHDStarts(root, "plan9", sshd); got != "" {
		t.Errorf("another system: %q", got)
	}
}

func TestRCConfStarts(t *testing.T) {
	const port = "/usr/local/sbin/sshd"
	for name, test := range map[string]struct {
		files      map[string]string
		base, port string
	}{
		"nothing set":     {nil, no, no},
		"base":            {map[string]string{"/etc/rc.conf": "sshd_enable=\"YES\"\n"}, yes, no},
		"port":            {map[string]string{"/etc/rc.conf": "openssh_enable=yes # new\n"}, no, yes},
		"the last wins":   {map[string]string{"/etc/rc.conf": "sshd_enable=YES\nsshd_enable='NO'\n"}, no, no},
		"later file":      {map[string]string{"/etc/rc.conf": "sshd_enable=YES\n", "/etc/rc.conf.local": "sshd_enable=NO\n"}, no, no},
		"file of its own": {map[string]string{"/etc/defaults/rc.conf": "sshd_enable=NO\n", "/etc/rc.conf.d/sshd": "sshd_enable=on\n"}, yes, no},
		"in a comment":    {map[string]string{"/etc/rc.conf": "#sshd_enable=YES\nsshd_enable_x=YES\n"}, no, no},
	} {
		root := t.TempDir()
		for path, text := range test.files {
			write(t, root, path, text)
		}
		if got := SSHDStarts(root, "freebsd", sshd); got != test.base {
			t.Errorf("%s: base %q, want %q", name, got, test.base)
		}
		if got := SSHDStarts(root, "freebsd", port); got != test.port {
			t.Errorf("%s: port %q, want %q", name, got, test.port)
		}
	}
}

func TestLaunchdStarts(t *testing.T) {
	list := func(inside string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.ftpd</key>
	<true/>
` + inside + "</dict>\n</plist>\n"
	}
	for name, test := range map[string]struct{ text, want string }{
		"on":       {list("\t<key>com.openssh.sshd</key>\n\t<false/>\n"), yes},
		"off":      {list("\t<key>com.openssh.sshd</key>\n\t<true/>\n"), no},
		"not said": {list(""), no},
		"not XML":  {"<plist", ""},
	} {
		root := t.TempDir()
		write(t, root, "/private/var/db/com.apple.xpc.launchd/disabled.plist", test.text)
		if got := SSHDStarts(root, "darwin", sshd); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
	if got := SSHDStarts(t.TempDir(), "darwin", sshd); got != no {
		t.Errorf("no list: %q", got)
	}
	if got := SSHDStarts(t.TempDir(), "darwin", "/opt/homebrew/sbin/sshd"); got != "" {
		t.Errorf("not the system's: %q", got)
	}
}

// TestMaskedUnit: a unit linked to /dev/null does not start, though it is wanted.
func TestMaskedUnit(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip("no /dev/null here")
	}
	root := t.TempDir()
	write(t, root, "/run/systemd/system/README", "")
	write(t, root, "/etc/systemd/system/multi-user.target.wants/sshd.service", "")
	write(t, root, "/usr/lib/systemd/system/sshd.service", "ExecStart=/usr/sbin/sshd\n")
	write(t, root, "/dev/null", "") // links are followed inside the root
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system/sshd.service")); err != nil {
		t.Skip(err)
	}
	if got := SSHDStarts(root, "linux", sshd); got != no {
		t.Errorf("masked: %q", got)
	}
}

func TestSSHDPorts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssh/sshd_config", "Port 2222\nPort 22\nPort 2222\nPort none\nListenAddress 0.0.0.0:2200\nListenAddress [::]:2201 rdomain x\nListenAddress ::1\nMatch all\nPort 9\n")
	got := ReadSSHDConfig(root, "/etc/ssh/sshd_config").Ports
	want := []int{2222, 22, 2200, 2201}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}
