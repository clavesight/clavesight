package serviceconf

import (
	"strings"
	"testing"
)

// shown writes a term again, in one form.
func shown(t erlangTerm) string {
	parts := []string{}
	for _, item := range t.items {
		parts = append(parts, shown(item))
	}
	switch t.kind {
	case erlangTuple:
		return "{" + strings.Join(parts, ",") + "}"
	case erlangList:
		return "[" + strings.Join(parts, ",") + "]"
	case erlangMap:
		return "#{" + strings.Join(parts, ",") + "}"
	case erlangText:
		return `"` + t.text + `"`
	}
	return t.text
}

func TestParseErlang(t *testing.T) {
	for text, want := range map[string]string{
		"[]. ":                        "[]",
		"[{a, [1, -2, 1.5]}].":        "[{a,[1,-2,1.5]}]",
		"5.":                          "5",
		"% a, {\n [ a % b\n , c ]":    "[a,c]",
		`['tlsv1.3', 'it\'s']`:        "[tlsv1.3,it's]",
		`["a\\b" "c", <<"d">>, <<>>]`: `["a\bc","d",""]`,
		"#{a => 1, b=>[x]}":           "#{a,1,b,[x]}",
		"16#ff":                       "16#ff",
		"":                            "not read",
		"[a":                          "not read",
		"[a b]":                       "not read",
		"[a,]":                        "not read",
		"{a]":                         "not read",
		`"no end`:                     "not read",
		"<<5>>":                       "not read",
		"[&]":                         "not read",
		strings.Repeat("[", 5000):     "not read",
	} {
		term, ok := parseErlang(text)
		got := shown(term)
		if !ok {
			got = "not read"
		}
		if got != want {
			t.Errorf("%.40q: %s, want %s", text, got, want)
		}
	}
	term, _ := parseErlang("[{a, 1},\n% x\n {b,\n \"x\ny\"}, c, {c}, {\"d\", 5}]")
	if b, there := term.setting("b"); !there || b.line != 4 || b.text != "x\ny" {
		t.Errorf("b: %+v", b)
	}
	for _, name := range []string{"c", "d", "none"} {
		if _, there := term.setting(name); there {
			t.Errorf("%s is there", name)
		}
	}
}

func FuzzRabbitErlang(f *testing.F) {
	f.Add(`[{rabbit, [{ssl_listeners, [5671, {"::1", 5672}, {{127,0,0,1}, 1}]}, {ssl_options, [{certfile, <<"/c.pem">>}, {versions, ['tlsv1.3']}]}]}, {rabbitmq_management, [{listener, [{port, 1}, {ssl, true}, {ssl_opts, []}]}]}].`)
	f.Fuzz(func(t *testing.T, text string) {
		rabbitErlang("f", text)
	})
}
