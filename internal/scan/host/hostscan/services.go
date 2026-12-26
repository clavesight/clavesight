package hostscan

// This file connects to the services listening on this machine and in its
// running containers, with the network scanner, for the subjects that ask.
// Which ports is their collectors' business (subject.Probing), and what to make of the
// results is their own.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// probeTimeout is how long each connection and reply may take. The services
// are on this machine, so they answer at once or not at all.
const probeTimeout = 3 * time.Second

// probeServices connects to the listening services and records what each
// accepted. They are done one at a time, to be gentle with them.
//
// root is where the configuration files are read from, to learn the host
// names a web server answers to on each port.
func probeServices(report *hostreport.Report, root string, processes *processreport.Result) {
	if processes == nil {
		report.Problems = append(report.Problems, "services were not checked: the running programs could not be read")
		return
	}
	check := &servicereport.Check{Services: []servicereport.Service{}}
	roots := []string{}
	targets := []subject.ProbeTarget{}
	add := func(found []subject.ProbeTarget, container, folder string, shared bool) {
		targets, roots = addTargets(targets, roots, found, container, folder, shared)
	}
	add(targetsOf(*processes), "", root, false)
	inContainers, leave := containerTargets(root, report)
	defer leave()
	for _, container := range inContainers {
		add(container.services, container.name, container.root, container.shared)
	}
	// The settings files that running services were told of, as names has its keys.
	named := map[string]serviceconf.Named{root + "|": serviceconf.NamedIn(processes.Processes)}
	for _, container := range inContainers {
		named[container.root+"|"+container.name] = container.named
	}
	// The sites that containers' labels give to Traefik, wherever it runs itself.
	fromLabels := serviceconf.TraefikLabelNames(containers.RunningLabels(root, serviceconf.IsTraefikLabel))
	// Each folder's names are read once.
	names := map[string]map[int]*serviceconf.WebPort{}
	for i := range targets {
		service := &targets[i]
		if service.NotChecked != "" {
			continue
		}
		if names[roots[i]+"|"+service.Container] == nil {
			names[roots[i]+"|"+service.Container] = webNames(roots[i], report.Certificates, service.Container, named[roots[i]+"|"+service.Container], map[string][]string{
				"Tomcat":      javaHomes(targets, roots, roots[i], service.Container, "Tomcat"),
				"Jetty":       javaHomes(targets, roots, roots[i], service.Container, "Jetty"),
				"WildFly":     javaHomes(targets, roots, roots[i], service.Container, "WildFly"),
				"Spring Boot": javaHomes(targets, roots, roots[i], service.Container, "Spring Boot"),
				"Quarkus":     javaHomes(targets, roots, roots[i], service.Container, "Quarkus"),
			})
		}
		// What a service sends is another program's choice, so a fault in
		// reading it is that service's alone.
		before := service.ReportService
		what := "checking the service on " + net.JoinHostPort(service.Address, strconv.Itoa(service.Port))
		if !guard(report, what, func() {
			refused := probeService(service, report.Machine.HostName)
			ports := names[roots[i]+"|"+service.Container]
			if len(fromLabels) > 0 && slices.Contains(service.Programs, serviceconf.TraefikProgram) {
				if ports[service.Port] == nil {
					ports[service.Port] = &serviceconf.WebPort{Port: service.Port}
				}
				ports[service.Port].Add(fromLabels)
			}
			if web := ports[service.Port]; web != nil {
				service.NamesSkipped = web.Skipped
				probeSites(service, web.Names, report.Machine.HostName, refused)
			}
		}) {
			service.ReportService = before
			service.NotChecked = "an internal error stopped the check (see PROBLEMS)"
		}
	}
	for _, target := range targets {
		check.Services = append(check.Services, target.ReportService)
	}
	report.ServiceCheck = check
}

// addTargets adds the services found in a container (or on the machine itself,
// container "") to those to connect to. roots has, for each, the folder its
// configuration is read from.
//
// shared is set for a container on this machine's network: its ports are the
// machine's too, and one already in the list is not done twice. If the list
// does not say whose it is, it is the container's. (In a network of its own,
// the same address and port is another service.)
func addTargets(targets []subject.ProbeTarget, roots []string, found []subject.ProbeTarget, container, folder string, shared bool) ([]subject.ProbeTarget, []string) {
	for _, service := range found {
		service.Container = container
		same := -1
		if shared {
			same = slices.IndexFunc(targets, func(other subject.ProbeTarget) bool {
				return other.Via == nil && other.Address == service.Address && other.Port == service.Port && other.Transport == service.Transport
			})
		}
		switch {
		case same < 0:
			targets, roots = append(targets, service), append(roots, folder)
		case slices.Equal(targets[same].Programs, []string{processreport.UnknownProgram}):
			targets[same], roots[same] = service, folder
		}
	}
	return targets, roots
}

// javaHomes lists the folders the servers of one kind ("Tomcat", "Jetty")
// among the services were started with, for one root and container.
func javaHomes(services []subject.ProbeTarget, roots []string, root, container, application string) []string {
	homes := []string{}
	for i, service := range services {
		if service.Application == application && service.Home != "" && roots[i] == root && service.Container == container &&
			!slices.Contains(homes, service.Home) {
			homes = append(homes, service.Home)
		}
	}
	return homes
}

// targetsOf asks the collectors which of the programs' ports to connect to.
func targetsOf(processes processreport.Result) []subject.ProbeTarget {
	found := []subject.ProbeTarget{}
	for _, s := range subjects.Hosts {
		if probing, ok := collectors.Asked(s).(subject.Probing); ok {
			found = append(found, probing.Targets(processes)...)
		}
	}
	return found
}

// containerServices are the services found in one running container, and
// where its files are.
type containerServices struct {
	name     string
	root     string
	services []subject.ProbeTarget
	named    serviceconf.Named // the settings files its services were told of

	// shared is true if the container uses this machine's own network
	// (--network host), so that its ports are the machine's.
	shared bool
}

// containerTargets finds the services in the running containers (the
// machine's own scan only), and how to connect to each.
//
// A container usually has a network of its own, and its services are
// connected to from inside it (connect.Namespace): at its loopback for one
// open on every address, and at the address it listens on otherwise. They
// are not connected to from this machine, because the addresses in that
// network are the container's to choose: one that showed another machine's
// address would have the scan connect there, with this machine's reach, and
// record the answer as its own. From inside, a connection goes only where
// the container's own can. It also reaches containers this machine has no
// route to (Podman's without root, a network plugin's).
//
// A container whose network cannot be entered (which needs root) has its
// services listed as not checked. One on this machine's own network is
// connected to in the ordinary way.
//
// leave closes the networks that were opened; call it when the connecting
// is over.
func containerTargets(root string, report *hostreport.Report) (found []containerServices, leave func()) {
	opened := []*connect.Namespace{}
	leave = func() {
		for _, network := range opened {
			network.Close()
		}
	}
	if runtime.GOOS != "linux" || (root != "/" && root != "") {
		return nil, leave
	}
	for _, container := range containers.FindRunning() {
		processes, err := running.ReadContainer(container.Pid, serviceconf.NamedSettings())
		if err != nil {
			report.Problems = append(report.Problems, "the services of container "+container.Name+
				" were not checked: its programs could not be read: "+err.Error())
			continue
		}
		services := targetsOf(processes)
		if len(services) == 0 {
			continue
		}
		// A port open to the container only (127.0.0.1) is not in the list.
		inContainer := containerServices{name: container.Name, root: container.Root, services: services, named: serviceconf.NamedIn(processes.Processes)}
		network, err := connect.OpenNamespace("/proc/" + strconv.Itoa(container.Pid) + "/ns/net")
		switch {
		case err != nil:
			for i := range services {
				if services[i].NotChecked == "" { // a reason of the port's own says more
					services[i].NotChecked = notEntered(err)
				}
			}
		case network.IsOurs():
			network.Close()
			inContainer.shared = true
		default:
			opened = append(opened, network)
			for i := range services {
				services[i].Via = network
			}
		}
		found = append(found, inContainer)
	}
	return found, leave
}

// notEntered says why a container's services were not connected to, given
// the error from opening its network.
func notEntered(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "the container's network can only be entered as root"
	}
	return "the container's network could not be entered: " + err.Error()
}

// webNames gives what the configuration and the certificates say about each
// TLS port: the host names to try, and why others were left out. The
// configuration names come first (nginx and Apache say which port each is
// for). The names in the certificates the services use are added for the
// ports those services listen on: whatever the proxy, they are the names
// clients ask for.
func webNames(root string, certificates []certreport.MachineCertificate, container string, named serviceconf.Named, homes map[string][]string) map[int]*serviceconf.WebPort {
	names := map[int]*serviceconf.WebPort{}
	entry := func(port int) *serviceconf.WebPort {
		if names[port] == nil {
			names[port] = &serviceconf.WebPort{Port: port, Names: []string{}, Skipped: []string{}}
		}
		return names[port]
	}
	for _, port := range serviceconf.WebHosts(root, named) {
		port := port
		names[port.Port] = &port
	}
	for _, home := range homes["Tomcat"] { // read from the folder each was started with
		for _, port := range serviceconf.TomcatPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["WildFly"] { // standalone.xml: the HTTPS listeners and their keystores
		for _, port := range serviceconf.WildFlyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Spring Boot"] { // the jar: settings in it and next to it
		for _, port := range serviceconf.SpringBootPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Quarkus"] { // quarkus-run.jar: settings in it, beside it, and Keycloak's keycloak.conf
		for _, port := range serviceconf.QuarkusPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["Jetty"] { // and the names in each keystore its settings open
		for _, port := range serviceconf.JettyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, certificate := range certificates {
		if certificate.Container != container { // a container's ports are its own
			continue
		}
		for _, use := range certificate.UsedBy {
			if use.Use != hostreport.UseListening {
				continue
			}
			for _, port := range use.Ports {
				entry(port).Add(certificate.DNSNames)
				if use.Host != "" { // a binding made for one name
					entry(port).Add([]string{use.Host})
				}
			}
		}
	}
	return names
}

// probeSites connects to a port again for each name its web server answers
// to, and keeps the answers that differ from the default's. already is the
// name the default was asked with.
//
// A server that serves only the sites it has names for (IIS with only SNI
// bindings, nginx with ssl_reject_handshake) turns the default away. Then
// refused is set: the first name that is answered takes the default's place,
// and the others are compared with it. A port that did not answer for any
// other reason, such as one that does not speak TLS, is left alone.
func probeSites(service *subject.ProbeTarget, names []string, already string, refused bool) {
	if service.TLS == nil && !refused {
		return
	}
	original := service.NotChecked
	unanswered := []string{} // said, not dropped: such a site is not one that answers like the default
	for _, name := range names {
		if name == already { // the default was asked with this name
			continue
		}
		if service.TLS == nil {
			service.NotChecked = ""
			probeNamed(service, name)
			if service.TLS == nil {
				unanswered = append(unanswered, "no answer for "+name+": "+service.NotChecked)
			}
			continue
		}
		other := *service
		other.TLS, other.NotChecked = nil, ""
		probeNamed(&other, name)
		switch {
		case other.TLS == nil:
			unanswered = append(unanswered, "no answer for "+name+": "+other.NotChecked)
		case !sameAnswer(service.TLS, other.TLS):
			service.Sites = append(service.Sites, servicereport.SiteResult{Name: name, TLS: other.TLS})
		}
	}
	if service.TLS == nil { // no name got an answer either: the first reason stands
		service.NotChecked = original
		return
	}
	service.NamesSkipped = append(service.NamesSkipped, unanswered...)
}

// sameAnswer says whether two scans of one port found the same thing. The
// name sent and the session features are not compared: the first is the
// difference being tried, and the second is slow to read and not about the
// site.
func sameAnswer(a, b *tlsreport.Report) bool {
	plain := func(r *tlsreport.Report) string {
		copied := *r
		copied.ServerNameSent, copied.SessionFeatures = "", nil
		text, _ := json.Marshal(copied)
		return string(text)
	}
	return plain(a) == plain(b)
}

// probeService scans one port. The machine's name is sent as the server
// name first, as some servers answer only to a name, and if that gets
// nowhere the scan is made again without one. refused says the port did not
// answer either way (as opposed to answering, or not being TLS).
func probeService(service *subject.ProbeTarget, hostName string) (refused bool) {
	// failure is why the first attempt got nowhere: the second, without a
	// name, can fail only because it has none.
	var failure string
	for _, name := range []string{hostName, ""} {
		done, why := attempt(service, name)
		if done {
			return false
		}
		if failure == "" {
			failure = why
		}
	}
	service.NotChecked = failure
	return true
}

// probeNamed scans one port with one server name, and records what it
// accepted or why not.
func probeNamed(service *subject.ProbeTarget, name string) {
	if done, why := attempt(service, name); !done {
		service.NotChecked = why
	}
}

// attempt scans the port once with the given server name. It says whether
// that settled the matter (the service's result, or NotChecked, is set), and
// if not, why the attempt failed.
func attempt(service *subject.ProbeTarget, name string) (done bool, failure string) {
	protocol := service.Protocol
	if service.Speaks != "" {
		protocol = service.Speaks
	}
	result, err := scanner.Scan(scanner.Options{
		Host: service.Address, Port: strconv.Itoa(service.Port), Protocol: protocol, ServerName: name, OnlyThisName: true, // (see probeService and probeSites)
		Timeout: probeTimeout, Via: service.Via,
		// Only this port: no web request, and no QUIC.
		RedirectCheck: scanner.RedirectOff, QUICCheck: scanner.QUICCheckOff,
		// Anything that greets as MySQL is left alone, unless it is
		// the database server itself, on loopback. Once is enough for a
		// port: what listens there does not change with the name sent.
		StopAtMySQL: !service.IsMySQLServer && service.Speaks == "",
	})
	if err == nil { // after an error the port may not have been listened to
		service.Speaks = result.Protocol
		if result.StartTLS != "" {
			service.Speaks = result.StartTLS
		}
	}
	switch {
	case errors.Is(err, scanner.ErrMySQLLeftAlone):
		// Not a second try either: that is one more counted connection.
		service.NotChecked = err.Error()
		return true, ""
	case err != nil:
		return false, err.Error()
	case result.TLS == nil:
		service.NotChecked = "not TLS (" + result.Service + ")"
		return true, ""
	case !acceptedAVersion(result):
		return false, refused(result)
	}
	service.Service, service.TLS = result.Service, result.TLS
	return true, ""
}

// acceptedAVersion says whether the scan got as far as a TLS version.
func acceptedAVersion(result *netreport.Server) bool {
	for _, version := range result.TLS.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// refused says that no TLS version was accepted, with what the scan saw
// ("server replied 454 TLS currently unavailable").
func refused(result *netreport.Server) string {
	text := "no TLS connection was accepted"
	if len(result.TLS.Problems) == 0 {
		return text
	}
	seen := result.TLS.Problems[0]
	if _, after, found := strings.Cut(seen, "(results may be incomplete): "); found {
		return text + ": " + after
	}
	return text
}
