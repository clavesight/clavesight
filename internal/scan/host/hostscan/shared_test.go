package hostscan

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// A container on this machine's own network has the machine's ports: one is
// listed once, and as the container's if the machine's list does not know whose
// it is.
func TestAddTargetsOfSharedNetwork(t *testing.T) {
	service := func(port int, transport, program string) subject.ProbeTarget {
		return subject.ProbeTarget{ReportService: servicereport.Service{Port: port, Transport: transport, Address: "127.0.0.1", Programs: []string{program}}}
	}
	machine := []subject.ProbeTarget{service(22, "tcp", "sshd"), service(443, "tcp", processreport.UnknownProgram)}
	inside := []subject.ProbeTarget{service(443, "tcp", "nginx"), service(443, "udp", "nginx"), service(22, "tcp", "other")}
	describe := func(targets []subject.ProbeTarget, roots []string) []string {
		all := []string{}
		for i, target := range targets {
			all = append(all, target.Transport+" "+target.Programs[0]+" "+target.Container+" "+roots[i])
		}
		return all
	}
	targets, roots := addTargets(nil, nil, machine, "", "/", false)
	if got := describe(addTargets(slices.Clone(targets), slices.Clone(roots), inside, "web", "/proc/7/root", true)); !slices.Equal(got,
		[]string{"tcp sshd  /", "tcp nginx web /proc/7/root", "udp nginx web /proc/7/root"}) {
		t.Errorf("on the machine's network: %q", got)
	}
	if got := describe(addTargets(targets, roots, inside, "web", "/proc/7/root", false)); len(got) != 5 {
		t.Errorf("on a network of its own: %q", got)
	}
}
