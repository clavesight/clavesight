package serviceconf

import (
	"reflect"
	"testing"
)

func TestLighttpdSettings(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		text string
		want []setting
	}{
		"a text":             {`Server.Bind = "::1" # here`, []setting{{"server.bind", []string{"::1"}, 1, nil}}},
		"a list":             {"\na = (\"x\" => \"y\",\n # why\n \"z\" => 'w')\nb = 1", []setting{{"a", []string{"x", "y", "z", "w"}, 2, nil}, {"b", []string{"1"}, 5, nil}}},
		"added to":           {`a += ("x")`, []setting{{"a", []string{"x"}, 1, nil}}},
		"variables":          {"var.d = \"/etc\"\na = d + \"/x\" + \".conf\"\nb = var.d", []setting{{"var.d", []string{"/etc"}, 1, nil}, {"a", []string{"/etc/x.conf"}, 2, nil}, {"b", []string{"/etc"}, 3, nil}}},
		"joined to the next": {"a = \"x\" +\n\"y\"\nb = 1", []setting{{"a", []string{"xy"}, 1, nil}, {"b", []string{"1"}, 3, nil}}},
		"a condition":        {"$SERVER[\"socket\"] == \":443\" { a = \"1\" }\nb = 2", []setting{{`$server["socket"]`, []string{":443"}, 1, nil}, {"a", []string{"1"}, 1, nil}, {"b", []string{"2"}, 2, nil}}},
		"never ending":       {"a = 1\nb = \"x\nc = 2", []setting{{"a", []string{"1"}, 1, nil}, {"b", nil, 2, nil}}},
		"brackets left open": {"a = (\"x\"\nb", []setting{{"a", []string{"x", "b"}, 1, nil}}},
		"a stray bracket":    {"a = 1)\nb = 2", []setting{{"a", []string{"1"}, 1, nil}, {"b", []string{"2"}, 2, nil}}},
		"nothing":            {"# only this\n\n", []setting{}},
		"a socket left open": {"$SERVER[\"socket == 1\nb = 2", []setting{{"$server[", nil, 1, nil}}},
	} {
		if got := lighttpdSettings(test.text, map[string]string{}); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %+v\nwant %+v", name, got, test.want)
		}
	}
}

// FuzzLighttpd: any text is read to its end.
func FuzzLighttpd(f *testing.F) {
	f.Add("a = (\"x\" => \"y\" +\n) + { $S[\"\n[]")
	f.Fuzz(func(t *testing.T, text string) {
		for _, s := range lighttpdSettings(text, map[string]string{}) {
			if s.word == "" || s.number < 1 {
				t.Errorf("%q gave %+v", text, s)
			}
		}
	})
}
