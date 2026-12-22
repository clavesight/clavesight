package output

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// The heading of a client's summary says it is a client, whatever was read.
func TestBriefClientHeading(t *testing.T) {
	for want, client := range map[string]netreport.Client{
		"TLS client":                             {Protocol: "tls"},
		"SSH client":                             {Protocol: "ssh"},
		"TLS client (after SMTP STARTTLS)":       {Protocol: "tls", StartTLS: "smtp"},
		"SMTP STARTTLS client (TLS not reached)": {StartTLS: "smtp"},
	} {
		if got := BriefClient(list.All(), &client).Heading(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
