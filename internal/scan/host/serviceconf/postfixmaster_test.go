package serviceconf

import (
	"fmt"
	"reflect"
	"testing"
)

// The forms of master.cf that Postfix 3.10.6 was seen to take.
func TestPostfixMaster(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/postfix/master.cf", `# service type ...
smtp      inet  n       -       n       -       -       smtpd
#submission inet n - n - - smtpd
#  -o commented=out
submission inet n - n - - smtpd -v -o first=1
# a comment between
   # and an indented one

  -o A_Name=x=y,z -oattached=2
  -o { spaced = one two } -o {tight=3}
	-o { split = one
	  two } -o last=$other
127.0.0.1:26 inet n - n - - smtpd
[::1]:26 inet n - n - - smtpd -o empty=
localhost:27 inet n - n - - smtpd -o
192.0.2.1:28 inet n - n - - smtpd
relay unix - - n - - smtp
  -o syslog_name=${multi_instance_name?{$multi_instance_name}:{postfix}}/$service_name -o after=1
short unix -
`)
	file, programs := PostfixMaster(root, "/etc/postfix/main.cf")
	got := []string{}
	for _, p := range programs {
		line := fmt.Sprintf("%s %t", p.Command, p.LocalOnly)
		for _, o := range p.Options {
			line += fmt.Sprintf(" %d:%s=%s", o.Number, o.Word, o.Values[0])
		}
		got = append(got, line)
	}
	want := []string{"smtpd false",
		"smtpd false 5:first=1 9:a_name=x=y,z 9:attached=2 10:spaced=one two 10:tight=3 11:split=one two 12:last=$other",
		"smtpd true", "smtpd true 14:empty=", "smtpd true", "smtpd false",
		"smtp false 18:syslog_name=${multi_instance_name?{$multi_instance_name}:{postfix}}/$service_name 18:after=1"}
	if file != "/etc/postfix/master.cf" || !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\ngot  %q\nwant %q", file, got, want)
	}
	if _, programs := PostfixMaster(root, "/nowhere/main.cf"); programs != nil {
		t.Errorf("no file: %+v", programs)
	}
}

func TestPostfixCertificates(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/postfix/main.cf", "smtpd_tls_cert_file = /main.pem\n")
	write(t, root, "/etc/postfix/master.cf", `465 inet n - n - - smtpd
  -o smtpd_tls_cert_file=/old.pem -o smtpd_tls_cert_file=/a.pem -o smtpd_tls_key_file=/a.key
587 inet n - n - - smtpd -o smtpd_tls_chain_files=/b.pem,/c.pem -o smtpd_tls_cert_file=$other
`)
	const file = "/etc/postfix/master.cf"
	want := []NamedCertificate{{file, "/a.pem", "/a.key"}, {file, "/b.pem", ""}, {file, "/c.pem", ""}}
	if got := PostfixCertificates(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}
