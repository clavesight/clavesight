package httpcheck

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
)

func TestFindPageRedirect(t *testing.T) {
	tests := []struct {
		page, target, source string
	}{
		// Meta refresh tags, in their usual variations.
		{`<html><head><meta http-equiv="refresh" content="0; url=/portal/"></head></html>`, "/portal/", httpreport.SourceMetaRefresh},
		{`<META HTTP-EQUIV=Refresh CONTENT="5;URL='https://gw.example.com/'">`, "https://gw.example.com/", httpreport.SourceMetaRefresh},
		{`<meta content="0;url=https://gw.example.com/x" http-equiv="refresh" />`, "https://gw.example.com/x", httpreport.SourceMetaRefresh},
		{`<meta http-equiv="refresh" content="30">`, "", ""}, // reloads the same page
		{`<meta name="description" content="url=/nope">`, "", ""},

		// JavaScript.
		{`<script>window.location = "/portal/";</script>`, "/portal/", httpreport.SourceJavaScript},
		{`<script type="text/javascript">document.location.replace("/+CSCOE+/logon.html");</script>`, "/+CSCOE+/logon.html", httpreport.SourceJavaScript},
		{"<script>\n  location.href='https://gw.example.com/'\n</script>", "https://gw.example.com/", httpreport.SourceJavaScript},
		{`<script>top.location.assign('https://gw.example.com/')</script>`, "https://gw.example.com/", httpreport.SourceJavaScript},
		{`<script>if (location.href == "https://x/") {}</script>`, "", ""},     // a comparison
		{`<script>window.location = base + "/portal";</script>`, "", ""},       // built from pieces
		{`<script>window.location = "/start" + path;</script>`, "", ""},        // built from pieces
		{`<script>window.location.href = "#";</script>`, "", ""},               // a placeholder
		{`<button onclick="location.href='/logout'">Log out</button>`, "", ""}, // only on a click
		{`<script>var mylocation = "/nope";</script>`, "", ""},                 // a different variable

		// A meta refresh wins over JavaScript.
		{`<script>location = "/js";</script><meta http-equiv="refresh" content="0;url=/meta">`, "/meta", httpreport.SourceMetaRefresh},
		{`<html><body>Hello</body></html>`, "", ""},
	}
	for _, test := range tests {
		target, source := findPageRedirect(test.page)
		if target != test.target || source != test.source {
			t.Errorf("%s:\n  got %q (%s), want %q (%s)", test.page, target, source, test.target, test.source)
		}
	}
}

func TestPageRedirectMadeAbsolute(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><script>document.location.replace("/+CSCOE+/logon.html");</script></html>`))
	}))
	defer server.Close()

	checker := checkerFor(t, server.Listener.Addr().String())
	report := checker.Check()
	want := "https://www.example.test:" + checker.Port + "/+CSCOE+/logon.html"
	if report.Status != "200 OK" || report.Location != want || report.LocationSource != httpreport.SourceJavaScript {
		t.Errorf("got %+v, want location %s from JavaScript", report, want)
	}
}

// TestAddressesInPages: what is a real address, and how it is made whole.
func TestAddressesInPages(t *testing.T) {
	for target, want := range map[string]bool{
		"/portal": true, " /portal ": true, "": false, "  ": false, "#top": false, " JavaScript:void(0)": false, "about:blank": false,
	} {
		if got := usable(target); got != want {
			t.Errorf("usable(%q) = %v", target, got)
		}
	}
	if got := absolute("https://a.test/", " /portal "); got != "https://a.test/portal" {
		t.Errorf("spaces round an address: %q", got)
	}
	if target, _ := findPageRedirect(`<meta http-equiv="refresh" content="0; url=#"><script>location.href="/next"</script>`); target != "/next" {
		t.Errorf("a placeholder hid the real address: %q", target)
	}
}
