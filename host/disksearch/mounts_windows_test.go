package disksearch

import "testing"

// Windows.old (the previous system kept after an upgrade) is left out of
// the search, with a reason that appears in the report.
func TestWindowsOldIsSkipped(t *testing.T) {
	skips := skipFolders(`C:\`)
	if reason := skips[`C:\Windows.old`]; reason == "" {
		t.Errorf(`C:\Windows.old is not skipped; skips = %v`, skips)
	}
}
