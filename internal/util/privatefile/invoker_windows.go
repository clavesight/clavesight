package privatefile

// ElevationFor is "": an elevated run on Windows is the same user, who can
// read what it makes.
func ElevationFor(string) string { return "" }
