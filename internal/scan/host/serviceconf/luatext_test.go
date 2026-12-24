package serviceconf

import (
	"fmt"
	"strings"
	"testing"
)

// luaLines gives the settings of a Lua text as "line table.name values".
func luaLines(text string) string {
	lines := []string{}
	for _, s := range luaSettings(text) {
		name := s.word
		for table := s.table; table != nil; table = table.Parent {
			name = table.Name + "." + name
		}
		lines = append(lines, fmt.Sprintf("%d %s %s", s.number, name, strings.Join(s.values, "|")))
	}
	return strings.Join(lines, "; ")
}

func TestLuaSettings(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"plain":              {"admins = { }\ndaemonize = false\nlog = \"*syslog\"", "1 admins ; 2 daemonize false; 3 log *syslog"},
		"one line":           {`ssl = { certificate = "a.crt"; curveslist = { "X25519", 'P-256' } }`, "1 ssl.certificate a.crt; 1 ssl.curveslist X25519|P-256"},
		"several lines":      {"ssl = {\n  protocol = \"tlsv1_2+\",\n  options = {\n    \"no_ticket\",\n    no_tlsv1_3 = true, no_x = false },\n}\nx = 1", "2 ssl.protocol tlsv1_2+; 5 ssl.options.no_tlsv1_3 true; 5 ssl.options.no_x false; 3 ssl.options no_ticket|no_tlsv1_3; 7 x 1"},
		"comments":           {"-- ssl = { a = \"b\" }\n--[[ c = \"d\"\n ]] e = \"f\" -- g\n--[==[ ]] h = 1 ]==] i = \"j\"", "3 e f; 4 i j"},
		"hosts and includes": {"VirtualHost \"a.example\"\nssl = { key = \"k\" }\nComponent \"b\" \"muc\"\nInclude \"conf.d/*.cfg.lua\"\nInclude('x')", "1 virtualhost a.example; 2 ssl.key k; 3 component b; 4 include conf.d/*.cfg.lua; 5 include x"},
		"worked out":         {"a = base .. \"/x\"\nb = \"x\" .. y\nc = { \"x\" .. y, \"z\", w }\nd = os.getenv(\"P\")\ne = nil\nf = \"g\"", "1 a $base; 2 b $; 3 c $|z|$w; 4 d $os; 6 f g"},
		"named in brackets":  {`ssl = { ["protocol"] = "tlsv1_2"; [1] = "x"; ["y"] = { z = "1" } }`, "1 ssl.protocol tlsv1_2; 1 ssl.1 x; 1 ssl.y.z 1"},
		"texts":              {"a = \"b\\\"c\"\nd = [[e\nf]]\ng = [=[h]]]=]\ni = 5.5", "1 a b\"c; 2 d e\nf; 4 g h]]; 5 i 5.5"},
		"never ends":         {"a = \"b\"\nssl = { c = \"d\"; e = \"f", "1 a b; 2 ssl.c d"},
		"functions":          {"f = { g = function() return { 1, 2 } end, h = \"i\" }\nj = \"k\"", "1 f.g $function; 1 f.h i; 2 j k"},
	} {
		if got := luaLines(c.text); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

// Settings of one table share its Block, and two tables do not.
func TestLuaTables(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/prosody/prosody.cfg.lua", "ssl = { key = \"a\"; certificate = \"b\" }\nInclude \"conf.d/*.cfg.lua\"\n")
	write(t, root, "/etc/prosody/conf.d/a.cfg.lua", "ssl = { key = \"c\" }\nz = \"1\"\n")
	lines := Prosody.Open(root)[0].InOrder()
	if len(lines) != 4 {
		t.Fatalf("%+v", lines)
	}
	if a, b, c := lines[0].Block, lines[1].Block, lines[2].Block; a == nil || a != b || c == nil || a.ID == c.ID || a.Name != "ssl" || lines[3].Block != nil {
		t.Errorf("%+v %+v %+v %+v", a, b, c, lines[3].Block)
	}
}

func FuzzLua(f *testing.F) {
	f.Add("ssl = { a = { \"b\", c = true }; [\"d\"] = [==[e]==] .. f }\nInclude (\"x\") --[[ y ]]\n")
	f.Add("A0={[\"\"0=00")
	f.Add("a = {{{{[\"\\")
	f.Add("a = [=[")
	f.Fuzz(func(t *testing.T, text string) {
		for _, s := range luaSettings(text) {
			if s.word == "" || s.number < 1 || s.number > strings.Count(text, "\n")+1 {
				t.Errorf("%+v", s)
			}
		}
	})
}
