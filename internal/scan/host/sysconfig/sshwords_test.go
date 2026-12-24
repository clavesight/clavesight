package sysconfig

import (
	"slices"
	"testing"
)

// The first six are lines that sshd itself was given.
func TestSSHWords(t *testing.T) {
	for text, want := range map[string][]string{
		`".ssh/a b" .ssh/c`:        {".ssh/a b", ".ssh/c"},
		`.ssh/c\ d "x"y`:           {".ssh/c d", "xy"},
		`'.ssh/a b' z`:             {".ssh/a b", "z"},
		`".ssh/a" .ssh/b`:          {".ssh/a", ".ssh/b"},
		`.ssh/a # note`:            {".ssh/a"},
		`".ssh/a # b"`:             {".ssh/a # b"},
		`C:\ProgramData\ssh\x a#b`: {`C:\ProgramData\ssh\x`, "a#b"},
		`"a\"b" ""`:                {`a"b`, ""},
		`"not closed`:              {"not closed"}, // sshd refuses it; here it is only read
		"a\tb\r":                   {"a", "b"},
		"":                         {},
	} {
		if got := SSHWords(text); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

// What sshList writes is split into the same words again.
func FuzzSSHWords(f *testing.F) {
	f.Add(`"a b" 'c' d\ e \\server\x "\\" #z`)
	f.Fuzz(func(t *testing.T, text string) {
		words := SSHWords(text)
		if again := SSHWords(sshList(words)); !slices.Equal(again, words) {
			t.Errorf("%q: %q, then %q", text, words, again)
		}
	})
}
