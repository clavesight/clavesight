package dotnet

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// drawn is a Drawing that keeps what the section writes. Whatever it does not
// use is left to the embedded nil interface.
type drawn struct {
	subject.Drawing
	text *strings.Builder
}

func (d drawn) Heading(title string) { d.text.WriteString(title + "\n") }
func (d drawn) Explain(string)       {}
func (d drawn) Table(_ int, rows [][]string) {
	for _, row := range rows {
		d.text.WriteString(strings.Join(row, "|") + "\n")
	}
}
func (d drawn) HeadedTable(indent int, rows [][]string) { d.Table(indent, rows) }

// TestDraw checks the section, with a value that is set and some that are not.
func TestDraw(t *testing.T) {
	const head = "RUNTIME|PROGRAMS|SYSTEMDEFAULTTLSVERSIONS|SCHUSESTRONGCRYPTO\n"
	for _, test := range []struct {
		framework dotnetreport.Framework
		want      string
	}{
		{dotnetreport.Framework{Version: "4.8", Version35: true, Settings: []dotnetreport.Setting{{Runtime: "v4.0.30319", Programs: "64-bit", SchUseStrongCrypto: "0"}}},
			".NET FRAMEWORK\nInstalled:|4.8, 3.5\n" + head + "v4.0.30319|64-bit|not set|0\n"},
		{dotnetreport.Framework{Version35: true}, ".NET FRAMEWORK\nInstalled:|3.5\n" + head},
		{dotnetreport.Framework{Version: "4.8"}, ".NET FRAMEWORK\nInstalled:|4.8\n" + head},
	} {
		d := drawn{text: &strings.Builder{}}
		Subject{}.Draw(&hostreport.Report{DotNet: &test.framework}, nil, nil, d)
		if got := d.text.String(); got != test.want {
			t.Errorf("got\n%s\nwant\n%s", got, test.want)
		}
	}
}
