package disk

// This file answers "data at rest": is any volume unlocked by a method that
// uses public-key cryptography, which a quantum computer could break?
//
// It is answered separately from TLS and SSH, and does not affect them.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// addNew adds a text to a list that does not have it yet: a volume can have two
// unlock methods of one kind (two Tang servers).
func addNew(list []string, text string) []string {
	if slices.Contains(list, text) {
		return list
	}
	return append(list, text)
}

// diskParts are the "data at rest" parts of the readiness summary.
func diskParts(d *diskreport.Encryption) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, v := range d.Volumes {
		part := hostreport.PQPart{Protocol: hostreport.AnswerDisk, Name: v.Format, What: v.Format + " volume", Path: v.Device, PostQuantum: hostreport.ReadyYes}
		if v.MappedAs != "" {
			part.What += " " + v.MappedAs
		}
		exposed, unknown := []string{}, []string{}
		for _, method := range v.Unlock {
			switch method.PublicKey {
			case scalar.Yes:
				exposed = addNew(exposed, method.Type)
			case scalar.Unknown:
				unknown = addNew(unknown, method.Detail)
			}
		}
		switch {
		case v.Unprotected:
			part.NotReady("protection is switched off, so the key is on the disk for anyone to read")
		case slices.Contains(v.Primitives, "NULL-cipher"):
			part.NotReady("its cipher is `NULL`, which encrypts nothing")
		case v.Unread != "":
			part.NotKnown(v.Unread)
		case len(exposed) > 0:
			part.NotReady("can be unlocked using public-key cryptography: " + strings.Join(exposed, ", "))
		case len(unknown) > 0:
			part.NotKnown(strings.Join(unknown, "; "))
		default:
			part.Why = "no unlock method uses public-key cryptography"
		}
		parts = append(parts, part)
	}
	if d.NotChecked != "" {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerDisk, What: "encrypted volumes", PostQuantum: hostreport.ReadyUnknown, Why: d.NotChecked})
	}
	if d.DisksNotReadable > 0 {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerDisk, What: wording.Count(d.DisksNotReadable, "disk") + " not readable",
			PostQuantum: hostreport.ReadyUnknown, Why: "run as root to look for encrypted volumes that are not open"})
	}
	return parts
}
