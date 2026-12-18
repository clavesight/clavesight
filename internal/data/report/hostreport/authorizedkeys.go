package hostreport

import (
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// AuthorizedKeys sums up the keys that can log in to an SSH server.
type AuthorizedKeys struct {
	// Files is AuthorizedKeysFile as in force (sshd's default if not
	// set); Command an AuthorizedKeysCommand, which is never run, so the
	// keys it gives are not known.
	Files   string `json:"files"`
	Command string `json:"command,omitempty"`

	// Users counts the users with at least one key, Keys the keys.
	Users int `json:"users"`
	Keys  int `json:"keys"`
	// Kinds counts the keys by kind, users not named.
	Kinds []AuthorizedKeyKind `json:"kinds"`
	// UserKeys is every key that can log in, by user, file and kind (not
	// the certificate authorities). Which of them are poor is the
	// policy's to say (see PoorKeys).
	UserKeys []UserKey `json:"user_keys"`
	// Poor is in results saved by earlier versions, which kept only the
	// keys their policy called poor. It is no longer written; read it
	// through ByUser.
	Poor []UserKey `json:"poor"`
	// Authorities are the lines that trust a certificate authority.
	Authorities []AuthorizedAuthority `json:"authorities"`
	// NotRead counts the users whose files could not be read (most
	// often: not run as root, as home folders are private).
	NotRead int `json:"not_read"`
}

// AuthorizedKeyKind is how many keys there are of one kind.
type AuthorizedKeyKind struct {
	Key       string      `json:"key"` // "RSA 3072 bits", "Ed25519"
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
	Count     int         `json:"count"`
}

// UserKey is one user's keys of one kind in one file.
type UserKey struct {
	User      string      `json:"user"`
	File      string      `json:"file"`
	Lines     []int       `json:"lines"`
	Key       string      `json:"key"`
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}

// ByUser gives the keys by user that the report holds: every one, or in a
// result saved by an earlier version only those that were poor then.
func (a *AuthorizedKeys) ByUser() []UserKey {
	if a.UserKeys != nil {
		return a.UserKeys
	}
	return a.Poor
}

// PoorKeys gives the keys the policy called poor: those of ByUser with a
// verdict under PartPoorAuthorized.
func (a *AuthorizedKeys) PoorKeys(v *judgement.Report) []UserKey {
	poor := []UserKey{}
	for _, k := range a.ByUser() {
		if v.Of(PartPoorAuthorized, k.Key).Classification != "" {
			poor = append(poor, k)
		}
	}
	return poor
}

// AuthorizedAuthority is a "cert-authority" line: the user lets in
// anyone with a certificate this authority signed. Classified as a root.
type AuthorizedAuthority struct {
	User      string      `json:"user"`
	File      string      `json:"file"`
	Line      int         `json:"line"`
	Key       string      `json:"key"`
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}
