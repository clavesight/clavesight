package cryptopolicy

import "testing"

func TestSentence(t *testing.T) {
	for words, want := range map[string]string{"": "", "not set": "Not set.", "Not set.": "Not set."} {
		if got := sentence(words); got != want {
			t.Errorf("%q: %q, want %q", words, got, want)
		}
	}
}
