package subject

// What the parts of one host scan leave for each other while it runs.

// Workspace holds what one part of a host scan finds for a later part to
// use. It lives only while the scan runs and is never part of the report: the
// report says what the machine has, this holds what is still to be read, such
// as the trusted roots that the certificates are checked against.
//
// Most of it is filled by the disk search, which walks the whole disk once
// and notes the files that other parts read later, once what they need is
// known: the trust store lists are read after every Java installation is
// found, and the certificate and key files after the trust stores and the
// machine's own certificates.
//
// Files are noted under a Topic, and any other value is kept in a Slot.
// Both are declared by the package that owns them, so whoever uses one
// imports that package, and the compiler checks what is passed.
type Workspace struct {
	notes map[Topic][]string
	kept  map[any]any // by Slot, whose type says what the value is
}

// NewWorkspace makes an empty workspace, for one scan.
func NewWorkspace() *Workspace {
	return &Workspace{notes: map[Topic][]string{}, kept: map[any]any{}}
}

// Topic is what files are noted under for a later part of the scan, such as
// the CA bundles for the trust stores. It is a type of its own so that a
// path cannot be given in its place.
type Topic string

// Note records a file under a topic.
func (w *Workspace) Note(topic Topic, path string) {
	w.notes[topic] = append(w.notes[topic], path)
}

// Notes are the files noted under a topic, in the order they were noted.
func (w *Workspace) Notes(topic Topic) []string { return w.notes[topic] }

// Slot is the place of one value of type T. The type is part of the
// slot, so what is got back is always what was kept: nobody has to convert it
// or can mistake it for something else.
type Slot[T any] struct{ name string }

// NewSlot makes a slot. The name says what is kept; two slots of the same type
// need different names.
func NewSlot[T any](name string) Slot[T] { return Slot[T]{name} }

// Keep leaves a value for a later part of the scan. A second one replaces
// the first.
func (s Slot[T]) Keep(work *Workspace, value T) { work.kept[s] = value }

// Kept gives the value back. kept is false, and the value T's zero value, if
// there is none: the part that leaves it did not run.
func (s Slot[T]) Kept(work *Workspace) (value T, kept bool) {
	value, kept = work.kept[s].(T)
	return value, kept
}
