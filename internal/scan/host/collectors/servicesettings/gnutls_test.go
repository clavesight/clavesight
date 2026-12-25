package servicesettings

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

// needing makes a Linux program that needs the libraries named and does
// nothing else: a header, and the three sections that list them.
func needing(libraries ...string) string {
	names := []byte{0}
	entries := []elf.Dyn64{}
	for _, library := range libraries {
		entries = append(entries, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(len(names))})
		names = append(append(names, library...), 0)
	}
	entries = append(entries, elf.Dyn64{Tag: int64(elf.DT_NULL)})

	var dynamic bytes.Buffer
	_ = binary.Write(&dynamic, binary.LittleEndian, entries)
	const header, section = 64, 64
	start := uint64(header + 3*section)
	sections := []elf.Section64{
		{},
		{Type: uint32(elf.SHT_STRTAB), Off: start, Size: uint64(len(names))},
		{Type: uint32(elf.SHT_DYNAMIC), Off: start + uint64(len(names)), Size: uint64(dynamic.Len()), Link: 1, Entsize: 16},
	}
	file := elf.Header64{Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1,
		Shoff: header, Ehsize: header, Shentsize: section, Shnum: 3, Shstrndx: 1}
	copy(file.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, file)
	_ = binary.Write(&out, binary.LittleEndian, sections)
	out.Write(names)
	out.Write(dynamic.Bytes())
	return out.String()
}

// An Exim or OpenLDAP built with GnuTLS ignores the curve settings, so they
// hold nothing back. Debian's Exim is such a one.
func TestBuiltWithGnuTLS(t *testing.T) {
	gnu, open := needing("libc.so.6", "libgnutls.so.30"), needing("libssl.so.3", "libc.so.6")
	const exim, eximConfig = "/usr/sbin/exim4", "/etc/exim4/exim4.conf"
	expect(t, "Exim with GnuTLS", map[string]string{exim: gnu, eximConfig: "tls_eccurve = prime256v1\n"},
		"tls_require_ciphers NORMAL default restricts")
	expect(t, "Exim with OpenSSL", map[string]string{exim: open, eximConfig: "tls_eccurve = prime256v1\n"},
		"tls_eccurve prime256v1 restricts")
	expect(t, "Exim that cannot be read", map[string]string{exim: "not a program", eximConfig: "tls_eccurve = prime256v1\n"},
		"tls_eccurve prime256v1 restricts")

	// OpenLDAP's TLS is in its library.
	const slapd, slapdConfig = "/usr/sbin/slapd", "/etc/ldap/slapd.conf"
	const settings = "TLSCertificateFile /x.pem\nTLSECName prime256v1\nTLSProtocolMin 3.3\n"
	expect(t, "OpenLDAP with GnuTLS", map[string]string{slapd: open, "/usr/lib/x86_64-linux-gnu/libldap.so.2": gnu, slapdConfig: settings},
		"tlsprotocolmin 3.3")
	expect(t, "OpenLDAP with OpenSSL", map[string]string{slapd: open, "/usr/lib64/libldap.so.2": open, slapdConfig: settings},
		"tlsecname prime256v1 restricts", "tlsprotocolmin 3.3")
}
