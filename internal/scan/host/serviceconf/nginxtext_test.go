package serviceconf

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// nginxLines gives each setting as "line: word|value|value".
func nginxLines(text string) []string {
	got := []string{}
	for _, s := range nginxSettings(text) {
		got = append(got, fmt.Sprintf("%d: %s", s.number, strings.Join(append([]string{s.word}, s.values...), "|")))
	}
	return got
}

func TestNginxSettings(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"several on a line": {"server { listen 443 ssl; SSL_Protocols TLSv1.2;}server{}",
			[]string{"1: server|{", "1: listen|443|ssl", "1: ssl_protocols|TLSv1.2", "1: }", "1: server|{", "1: }"}},
		"over several lines": {"server\n{\r\n  ssl_protocols # the versions\n\tTLSv1.2\n\tTLSv1.3; # both\nafter 1;\n}",
			[]string{"1: server|{", "3: ssl_protocols|TLSv1.2|TLSv1.3", "6: after|1", "7: }"}},
		"comments":    {"a 1;# x; y\nb#c 2;\n#d;\ne 3;\t#", []string{"1: a|1", "2: b#c|2", "4: e|3"}},
		"quotes":      {"a \"1; 2 # {\n\" 'b\\'; c';\nd \"\";", []string{"1: a|1; 2 # {\n|b\\'; c", "3: d|"}},
		"variables":   {"map ${a}b {x\\ y ${c;d};}", []string{"1: map|${a}b|{", "1: x\\ y|${c;d}", "1: }"}},
		"never ended": {"a 1", []string{"1: a|1"}}, "an open quote": {"a \"1;", []string{"1: a|1;"}}, "an open variable": {"a ${b", []string{"1: a|${b"}},
		"a stray brace": {"{\n}\n}", []string{"1: {", "2: }", "3: }"}},
		"Lua": {"content_by_lua_block {\n -- don't }\n t = {1, '}\\'', \"}\"}\n x = 5 - 3\n}\nlisten 443;",
			[]string{"1: content_by_lua_block|{", "5: }", "6: listen|443"}},
		"Lua without an end": {"x_by_lua_block { '", []string{"1: x_by_lua_block|{"}},
	} {
		if got := nginxLines(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, c.want)
		}
	}
}
