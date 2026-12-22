package hostreport

// This file groups repeated readiness parts for people to read. A machine
// can hold many copies of one program (Windows keeps several of Edge), and
// listing each buries everything else. Only the summaries are grouped: the
// report's own lists, the JSON and the CBOM keep every file.

import (
	"fmt"
	"strings"
)

// PartGroup is a part, and the paths of other copies that say the same.
type PartGroup struct {
	PQPart
	Others []string
}

// Copies is what else the part stands for: " (and 3 more copies)",
// " (and 148 more names)", both, or "" for a part on its own.
func (g PartGroup) Copies() string {
	more := []string{}
	add := func(count int, one, several string) {
		switch {
		case count == 1:
			more = append(more, "1 more "+one)
		case count > 1:
			more = append(more, fmt.Sprintf("%d more %s", count, several))
		}
	}
	add(len(g.Others), "copy", "copies")
	add(g.OtherNames, "name", "names")
	if len(more) == 0 {
		return ""
	}
	return " (and " + strings.Join(more, " and ") + ")"
}

// GroupParts merges parts that differ only in the folder they are in: the
// same file name, software and version, answer, reason and running state.
// The order is kept.
func GroupParts(parts []PQPart) []PartGroup {
	type key struct{ protocol, what, file, answer, why, use, usedBy, in string }
	groups := []PartGroup{}
	at := map[key]int{}
	for _, part := range parts {
		// The report may come from Windows and be read elsewhere, so both
		// kinds of slash end a folder. Disks are never merged.
		file := part.Path[strings.LastIndexAny(part.Path, `/\`)+1:]
		if part.Protocol == AnswerDisk {
			file = part.Path
		}
		k := key{part.Protocol, part.Title(), strings.ToLower(file), part.PostQuantum, part.Why, part.Use, strings.Join(part.Programs, ", ") + "; " + fmt.Sprint(part.Ports, part.UDPPorts), part.In}
		if i, seen := at[k]; seen && part.Path != "" {
			groups[i].Others = append(groups[i].Others, part.Path)
			continue
		}
		at[k] = len(groups)
		groups = append(groups, PartGroup{PQPart: part})
	}
	return groups
}
