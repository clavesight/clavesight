package subject

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// Made-up subjects, each with only the methods the set asks for.

type plainServer struct{ Server } // cannot be scanned

type scannedServer struct {
	Server
	Scannable
	name, greeting string
	tcp, udp       []string
}

func (s scannedServer) Protocol() string   { return s.name }
func (s scannedServer) Greeting() string   { return s.greeting }
func (s scannedServer) Ports() []string    { return s.tcp }
func (s scannedServer) UDPPorts() []string { return s.udp }

type madeUpCarrier struct {
	Carrier
	name            string
	fallback, probe []string
}

func (c madeUpCarrier) Protocol() string        { return c.name }
func (c madeUpCarrier) FallbackPorts() []string { return c.fallback }
func (c madeUpCarrier) ProbePorts() []string    { return c.probe }

type madeUpHost struct {
	Host
	answer MachineAnswer
}

func (h madeUpHost) ReadinessAnswer() MachineAnswer { return h.answer }

// TestFindingByPort: what a port or a greeting is taken for. One that no
// protocol claims gives nothing, not the first in the list.
func TestFindingByPort(t *testing.T) {
	set := Set{
		Servers: []Server{plainServer{}, scannedServer{name: "quiet", udp: []string{"500", "4500"}},
			scannedServer{name: "loud", greeting: "HELLO ", tcp: []string{"5900", "5901"}}},
		Carriers: []Carrier{madeUpCarrier{name: "first", fallback: []string{"443"}}, madeUpCarrier{name: "second", fallback: []string{"4433"}, probe: []string{"1194"}}},
	}
	protocol := func(s Scannable) string {
		if s == nil {
			return ""
		}
		return s.Protocol()
	}
	carrier := func(c Carrier) string {
		if c == nil {
			return ""
		}
		return c.Protocol()
	}
	for _, c := range []struct{ what, got, want string }{
		{"by name", protocol(set.Scannable("loud")), "loud"},
		{"by a name not there", protocol(set.Scannable("other")), ""},
		{"TCP 5901", protocol(set.ScannableOnPort("5901")), "loud"},
		{"TCP 500", protocol(set.ScannableOnPort("500")), ""},
		{"UDP 4500", protocol(set.ScannableOnUDPPort("4500")), "quiet"},
		{"UDP 5900", protocol(set.ScannableOnUDPPort("5900")), ""},
		{"greeting", protocol(set.ScannableByGreeting("HELLO there")), "loud"},
		{"another greeting", protocol(set.ScannableByGreeting("220 mail")), ""},
		{"no greeting", protocol(set.ScannableByGreeting("")), ""},
		{"carrier by name", carrier(set.Carrier("second")), "second"},
		{"fallback 4433", carrier(set.CarrierOnFallbackPort("4433")), "second"},
		{"fallback 1194", carrier(set.CarrierOnFallbackPort("1194")), ""},
		{"probe 1194", carrier(set.CarrierOnProbePort("1194")), "second"},
		{"probe 443", carrier(set.CarrierOnProbePort("443")), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
		}
	}
	if got := set.Scannables(); len(got) != 2 {
		t.Errorf("%d protocols can be scanned, want 2", len(got))
	}
}

// TestAnswersCounted: which of the machine's answers count, and their order.
func TestAnswersCounted(t *testing.T) {
	set := Set{Hosts: []Host{
		madeUpHost{answer: MachineAnswer{}},
		madeUpHost{answer: MachineAnswer{HarvestNow: true}}, // no protocol, so no answer
		madeUpHost{answer: MachineAnswer{Protocol: "disks"}},
		madeUpHost{answer: MachineAnswer{Protocol: "TLS", HarvestNow: true, FromStacks: true}},
		madeUpHost{answer: MachineAnswer{Protocol: "certificates", HarvestNow: true, Information: true}},
		madeUpHost{answer: MachineAnswer{Protocol: "VPN", HarvestNow: true}},
	}}
	names := func(answers []MachineAnswer) []string {
		found := []string{}
		for _, answer := range answers {
			found = append(found, answer.Protocol)
		}
		return found
	}
	if got := names(set.HarvestNowAnswers()); !slices.Equal(got, []string{"TLS", "VPN"}) {
		t.Errorf("harvest now: %q", got)
	}
	if got := names(set.MachineAnswers()); !slices.Equal(got, []string{"VPN", "disks"}) {
		t.Errorf("the machine's: %q", got)
	}
}

// TestNothingPresent: a report that no subject claims is unknown.
func TestNothingPresent(t *testing.T) {
	if got := (Set{}).ServerSummary(&netreport.Server{}).KeyExchange.State; got != judgement.Unknown {
		t.Errorf("server: %q", got)
	}
	if got := (Set{}).ClientSummary(&netreport.Client{}).KeyExchange.State; got != judgement.Unknown {
		t.Errorf("client: %q", got)
	}
}
