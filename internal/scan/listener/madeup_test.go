package listener

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/subject"
)

// madeUpUDP is a protocol read over UDP; only what choosing it needs.
type madeUpUDP struct{ subject.DatagramListener }

func (madeUpUDP) Name() string        { return "tinc" }
func (madeUpUDP) UDPPorts() []string  { return []string{"655"} }
func (madeUpUDP) ClientsName() string { return "tinc" }

// TestAddedProtocolIsOffered: a protocol in the list is offered by -protocol
// and chosen by its port without a change to this package.
func TestAddedProtocolIsOffered(t *testing.T) {
	old := clientSubjects
	defer func() { clientSubjects = old }()
	clientSubjects = append(slices.Clone(old), subject.Client(madeUpUDP{}))

	if !slices.Contains(AllProtocols(), "tinc") {
		t.Errorf("-protocol does not offer it: %v", AllProtocols())
	}
	if !UsesUDP(ProtocolAuto, "655") || !UsesUDP("tinc", "1234") || UsesUDP("ssh", "655") {
		t.Error("it is not chosen by its name and port alone")
	}
	if got := ClientsName(ProtocolAuto, "655"); got != "tinc" {
		t.Errorf("clients are called %q", got)
	}
}
