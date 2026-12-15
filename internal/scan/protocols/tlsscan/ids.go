package tlsscan

// Small helpers for lists of TLS numbers (versions, cipher suites, groups).

// containsID reports whether a list of numbers contains the given number.
func containsID(list []uint16, id uint16) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

// removeID returns the list without the given number.
func removeID(list []uint16, id uint16) []uint16 {
	result := []uint16{}
	for _, item := range list {
		if item != id {
			result = append(result, item)
		}
	}
	return result
}
