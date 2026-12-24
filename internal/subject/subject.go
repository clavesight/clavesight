package subject

import (
	"bufio"
	"io"
	"io/fs"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Server is a network protocol, one part of a server's report
// (netreport.Server), for example PPTP.
//
// A subject answers for its own part only: Present says whether the report
// holds it, and every other method is called only when it does. The
// callers go through the list of subjects in report order, so the order of
// that list is the order of the sections in a report.
type Server interface {
	// Name is the subject's short name: the key of its verdicts in the
	// JSON report ("pptp"), and what Verdicts.Of looks it up by. It never
	// changes, since saved results use it.
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *netreport.Server) bool

	// Judge records the policy's verdicts on the subject's part of the
	// report, using c to classify and f to record. It never changes the
	// report: the facts stay as the scan found them.
	Judge(report *netreport.Server, c Classifier, f ServerFindings)

	// Summary gives the two lines at the top of a report: whether traffic
	// recorded now is safe from a quantum computer later, and whether the
	// server is ready.
	Summary(report *netreport.Server) Summary

	// Readiness is the answer for the readiness report (clavesight report): ready or
	// not, and why.
	Readiness(report *netreport.Server) Answer

	// Draw writes the subject's sections of the report. v is the
	// subject's own verdicts, from Judge (never nil); all gives those of
	// every subject by name, for a subject that draws another's part of
	// the report inside its own (VNC draws its TLS report).
	Draw(report *netreport.Server, v *judgement.Report, all Verdicts, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM.
	AddToCBOM(report *netreport.Server, b CBOM)

	// Incomplete gives the words (package coverage) for what the scan of
	// the subject's part could not cover: none if it was covered, or the
	// report has no such part.
	Incomplete(report *netreport.Server) []string
}

// Verdicts gives the judgement of each subject of a server's report.
// judgement.Verdicts is one.
type Verdicts interface {
	// Of gives the judgement of the subject with this name, or an empty
	// one if it was not judged.
	Of(name string) *judgement.Report
}

// Embedding is a Server subject that draws and adds to the CBOM the parts
// of other subjects inside its own sections: VNC, whose summary and
// findings cover its TLS report, draws that report itself. Embeds gives
// the names of those subjects. They are still judged, and still answer for
// the summary and readiness when they come first; only their own Draw and
// AddToCBOM are not called (see list.Standalone).
type Embedding interface {
	Embeds() []string
}

// Certificated is a Server subject that holds certificates, for the
// environment-wide CBOM and the readiness report's certificate lists.
type Certificated interface {
	// Certificates are the certificates in the subject's part of the
	// report, not those of the reports nested in it (a redirect's).
	Certificates(report *netreport.Server) []tlsreport.CertificateReport
}

// Conditional is a Server subject that is present in a report without
// always having something to judge (SQL Server's second TLS report is not
// always there). The policy records a verdict for it only when Judges says
// so, so a report without the part has no empty verdict for it.
type Conditional interface {
	Judges(report *netreport.Server) bool
}

// Ranked is a Server subject whose findings are listed best first, in an
// order its scanner knows (the order of the names it gives), whatever
// order the server sent them in. The policy asks for it before it calls
// Judge; a subject without it keeps the order its findings were made in.
type Ranked interface {
	BestFirst() []string
}

// Scannable is the part of a Server subject that is a protocol clavesight
// can scan itself: a subject that is only a part of another's report would
// not have it. The scanner reads these to know the protocols, instead of
// having a list of its own.
type Scannable interface {
	// Protocol is the name given with --protocol and kept in the report's
	// Protocol field ("pptp"), and the name the policy file uses for it.
	Protocol() string

	// Service is the readable name of what was scanned ("PPTP VPN"); port
	// is the port scanned, for a protocol that is named differently on
	// another (IKE's NAT traversal).
	Service(port string) string

	// UDPPorts are the ports where the protocol runs over UDP. UDP cannot
	// be told apart by connecting, so a scan of one of these ports goes by
	// the number alone; nil for a protocol that uses TCP.
	UDPPorts() []string

	// Ports are the ports the protocol usually uses, on which a silent
	// server is taken to speak it; nil for none.
	Ports() []string

	// Greeting is how the server's first message starts ("SSH-"), if the
	// server speaks first and that tells it from the others; "" for none.
	Greeting() string

	// AlgorithmNames are the names the policy file may give rules for.
	AlgorithmNames() []string

	// Scan scans the server and puts the result in the subject's part
	// of the report.
	Scan(report *netreport.Server, target ScanTarget)
}

// ScanTarget says what a protocol is to scan (a Scannable or a Carrier): where the server is, and the
// names the user gave for it.
type ScanTarget struct {
	// Address is the "ip:port" to send to, and Port the port alone.
	Address string
	Port    string
	// Host is the host name or IP address the user asked for, and
	// ServerName the name to send in the handshake (empty to let the
	// scanner choose).
	Host       string
	ServerName string
	// Timeout is how long to wait for each step.
	Timeout time.Duration
	// Via is how the connections are to be opened (package connect): nil
	// for the ordinary way, from this machine's own network.
	Via connect.Way
	// Chosen is true when the user named the protocol (--protocol), false
	// when it was tried because of the port number.
	Chosen bool
	// Key is a secret the user gave for this protocol, whose type only
	// the carrier knows (OpenVPN's shared key); nil if none.
	Key any
}

// Carrier is a protocol clavesight scans whose result is a TLS report
// (report.TLS): QUIC, for example, carries TLS 1.3 inside it. A carrier
// has no part of the report of its own, so it is not a Server subject: the
// TLS subject judges, summarises and draws what it found. It only knows how
// to be found (--protocol) and scanned.
type Carrier interface {
	// Protocol is the name given with --protocol and kept in the report's
	// Protocol field ("quic").
	Protocol() string

	// Service is the readable name of what was scanned, used until the
	// scan has found out better ("QUIC"); port is the port scanned.
	// guess is true if the name is only a guess from the port number.
	Service(port string) (label string, guess bool)

	// FallbackPorts are the UDP ports where the protocol is taken to be
	// there, in automatic mode, when nothing answers over TCP.
	FallbackPorts() []string

	// ProbePorts are the ports where, in automatic mode, the protocol is
	// tried before anything else, since it cannot be told from others by
	// connecting; if it does not answer, that is an error.
	ProbePorts() []string

	// Scan scans the server and puts the TLS report in report.TLS. It may
	// also set report.Service to say what actually answered, and change
	// report.Protocol to the one the report is then read as ("tls" for
	// OpenVPN, which is TLS in its own packets). noAnswer is true when
	// nothing answered at all, so the caller may try another protocol on
	// the same port. err is set when the protocol could not be scanned
	// at all and there is no report.
	Scan(report *netreport.Server, target ScanTarget) (noAnswer bool, err error)

	// Instead is called after another carrier's scan got no answer at all
	// (UDP port 443 is usually QUIC, but may be DTLS). It sends one cheap
	// probe: if the protocol answers, it scans the server, replaces the
	// report's TLS report, protocol and service and returns true. If not
	// it adds what it tried to the problems of report.TLS and returns
	// false. A carrier that is never a second guess just returns false.
	Instead(report *netreport.Server, target ScanTarget) bool
}

// Client is a protocol clavesight reads from a client that connects in
// listening mode (netreport.Client), for example SSH. It is the client's
// counterpart of Server, with the same names for the same things: a
// subject has a Server and a Client when it has both sides.
//
// The callers go through the list of clients in report order. A client
// report holds one of them, or none when the client could not be read.
type Client interface {
	// Name is the subject's short name: the key of its verdicts in the
	// JSON report ("ssh"). It is the same as the server subject's.
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *netreport.Client) bool

	// Judge records the policy's verdicts on the client's offer, as
	// Server.Judge does.
	Judge(report *netreport.Client, c Classifier, f Findings)

	// Summary gives the two lines at the top of the report: whether
	// traffic recorded now is safe from a quantum computer later, and
	// whether the client is ready.
	Summary(report *netreport.Client) Summary

	// Readiness is the answer for the readiness report (clavesight report): whether
	// the client offers post-quantum key exchange, and why.
	Readiness(report *netreport.Client) Answer

	// Draw writes the subject's sections of the report. v is the
	// subject's own verdicts, from Judge (never nil).
	Draw(report *netreport.Client, v *judgement.Report, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM, and describes
	// the client (see CBOM.DescribeClient).
	AddToCBOM(report *netreport.Client, b CBOM)

	// Problems gives what went wrong while reading the subject's part of the
	// client's offer: none if the report has no such part.
	Problems(report *netreport.Client) []string
}

// StreamListener is a client subject that listening mode reads over TCP
// itself (TLS is read by the listener, which also handles STARTTLS). Its
// Name is what --protocol takes and the report's Protocol says.
type StreamListener interface {
	Client

	// ClientStart is how the client's first message starts ("SSH-"), at
	// most 8 bytes, and the sentence the report gives when a client was
	// recognised by it.
	ClientStart() (start, detected string)

	// SilentReason is the sentence the report gives when a client that
	// sends nothing is taken to speak this protocol; "" if it never is.
	// Only one subject may give one.
	SilentReason() string

	// ReadClient reads what the client offers from in, answering on out if
	// the protocol needs that, and puts it in the subject's part of the
	// report.
	ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer)
}

// DatagramListener is a client subject that listening mode reads over UDP.
// Its Name is what --protocol takes and the report's Protocol says.
type DatagramListener interface {
	Client

	// ClientsName is what the program calls the clients it waits for
	// ("IKE (VPN)").
	ClientsName() string

	// UDPPorts are the ports on which this protocol is assumed when none is
	// given, and PortReason the sentence the report then gives.
	UDPPorts() []string
	PortReason() string

	// Conversation says which attempt a datagram belongs to, so that a
	// message sent again is answered again but reported once; "" if it
	// cannot tell.
	Conversation(datagram []byte) string

	// ReadDatagram reads a client's first message into the subject's part
	// of the report, and gives the reply to send (nil for none).
	ReadDatagram(report *netreport.Client, datagram []byte) (reply []byte)
}

// MachineAnswer describes an answer of its own that a host subject gives
// about a machine, beside TLS and SSH: the VPN settings', for example. The
// reports show every such answer without knowing which subjects there are.
type MachineAnswer struct {
	// Protocol is what the answer's readiness parts carry ("VPN"). It is
	// kept in saved results, so it never changes.
	Protocol string

	// Label is what the reports call it ("Data at rest").
	Label string

	// HarvestNow is true if the answer is about traffic that can be
	// recorded today and read later. Such an answer counts in the machine's
	// overall answer, beside TLS and SSH.
	HarvestNow bool

	// Information is true for an answer the reports show in a way of their
	// own and never count (the machine's certificates).
	Information bool

	// FromStacks is true for an answer whose parts come from the libraries,
	// programs and packages found (see Stacked), which several subjects
	// give, not from one subject's Readiness: TLS and SSH. Such an answer is
	// worked out with the stacks, its parts that were not seen in use are
	// left out when the scan saw every running program (so an old library
	// nothing runs does not spoil it), and the reports show it in a place of
	// their own, not among MachineAnswers.
	FromStacks bool
}

// With is the answer as a machine's readiness holds it, given its value.
func (a MachineAnswer) With(value string) hostreport.TopicAnswer {
	return hostreport.TopicAnswer{ID: a.Protocol, Label: a.Label, Answer: value, HarvestNow: a.HarvestNow}
}

// Host is one section of the machine's host report (hostreport.Report),
// for example the VPN settings.
type Host interface {
	// Name is the subject's short name ("vpn").
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *hostreport.Report) bool

	// Judge records the policy's verdicts, as Server.Judge does.
	Judge(report *hostreport.Report, c Classifier, f HostFindings)

	// Readiness gives the subject's parts of the machine's post-quantum
	// readiness: one for each thing that is or is not ready. Every part
	// carries the Protocol of the subject's ReadinessAnswer.
	Readiness(report *hostreport.Report) []hostreport.PQPart

	// ReadinessAnswer describes the answer of the machine's summary that
	// the parts make up ("VPN"). It is the zero value for a subject with no
	// answer of its own: one whose parts belong to an answer worked out
	// with the libraries' (see Stacked), which then returns no parts from
	// Readiness.
	ReadinessAnswer() MachineAnswer

	// Draw writes the subject's section of the host report. v is the
	// machine's verdicts (never nil), r its readiness (may be nil).
	Draw(report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM.
	AddToCBOM(report *hostreport.Report, b CBOM)
}

// Answer is a readiness answer with its reason, for a server. The values
// are those of the readiness report.
type Answer struct {
	// Answer is hostreport.ReadyYes, ReadyNo, ReadyUnknown or ReadyPartly.
	Answer string
	Why    string

	// Service, if not empty, is the readable name of what was scanned, in
	// place of the one the report has ("SSH OpenSSH_9.6": a client's own
	// banner).
	Service string

	// Reasons are several reasons, in place of Why, for a server that
	// answers in more than one way (SQL Server's two ways of starting
	// TLS). Leave it nil for one reason.
	Reasons []string
}

// Summary is the lines at the top of a report (see package judgement, which
// has the words each may hold).
type Summary = judgement.Summary

// Section is the topic of the host report that a subject's part is drawn
// in. Everything about one topic is in one section: a reader looking for
// "everything about SSH" finds it in one place, whichever subject found it.
// The sections follow the topics of the report's summary (TLS, SSH, VPN,
// certificates), and are drawn in the order of these constants.
type Section int

const (
	// SectionTLS holds the TLS software, its settings and the crypto policy's
	// TLS lists.
	SectionTLS Section = iota
	// SectionSSH holds the SSH software, its settings and the crypto policy's
	// SSH lists.
	SectionSSH
	// SectionVPN holds the VPN connections and tunnels.
	SectionVPN
	// SectionPlatforms holds what is particular to a runtime or an operating
	// system's cryptography (Java, the .NET Framework, Windows), whatever
	// protocol its programs speak. It is where a subject goes that does not say.
	SectionPlatforms
	// SectionCertificates holds the trust stores, certificates, keys and
	// signing keys.
	SectionCertificates
	// SectionDiskBoot holds disk encryption, secure boot and kernel module
	// signing.
	SectionDiskBoot
)

// Sections lists every section in the order they are drawn.
var Sections = []Section{SectionTLS, SectionSSH, SectionVPN, SectionPlatforms, SectionCertificates, SectionDiskBoot}

// Sectioned is implemented by a host subject, or a finder that is Drawn,
// whose part of the report is not in SectionPlatforms.
type Sectioned interface{ Section() Section }

// Split is implemented by a host subject whose findings belong to more than
// one section (the crypto policy's TLS and SSH lists). The report asks it to
// draw once for each section it names, with DrawIn instead of Draw.
type Split interface {
	Sections() []Section
	// DrawIn draws the part of the subject that belongs in the section.
	DrawIn(section Section, report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d Drawing)
}

// SectionsOf says which sections a subject (or finder) is drawn in.
func SectionsOf(h any) []Section {
	if split, ok := h.(Split); ok {
		return split.Sections()
	}
	if sectioned, ok := h.(Sectioned); ok {
		return []Section{sectioned.Section()}
	}
	return []Section{SectionPlatforms}
}

// Place is where a host subject's section is drawn in the text report,
// among the subjects of the same Section.
type Place int

const (
	// PlaceUsual is after the SSH clients: where the sections of subjects
	// are drawn unless they say otherwise.
	PlaceUsual Place = iota
	// PlaceEarly is where the report first lists what the machine holds,
	// before the package list.
	PlaceEarly
	// PlaceConfigs is where the OpenSSL configurations are, after the usual
	// sections.
	PlaceConfigs
	// PlaceAfterConfigs is after the OpenSSL configurations, where the trust
	// stores are.
	PlaceAfterConfigs
	// PlaceLate is just before the Java installations, after the
	// certificate and key files.
	PlaceLate
	// PlaceFinal is after all of those, just before the report's findings
	// that no section showed: where the Java installations are.
	PlaceFinal
)

// Placed is implemented by a host subject, or a finder that is Drawn, whose
// section is not drawn in the usual place. The order of the sections in the
// report is not the order of the lists. The list of host subjects has the
// order of judging and of the readiness parts, where the machine's
// certificates follow every other subject. (The order of collecting is worked
// out from what each subject needs: see Needing.) Sections of the same place
// are drawn in the order of the lists.
type Placed interface{ Place() Place }

// PlaceOf says where a subject's (or finder's) section is drawn.
func PlaceOf(h any) Place {
	if placed, ok := h.(Placed); ok {
		return placed.Place()
	}
	return PlaceUsual
}

// Described is implemented by a host subject, or a finder, that adds properties to the
// machine's own component in the CBOM (the facts about the machine that
// the CBOM has no field for), where the subject has no component of its own.
type Described interface {
	// MachineProperties gives them; for a subject it is called only if the
	// subject is Present, for a finder always.
	MachineProperties(report *hostreport.Report) []Property
}

// AfterRunning is implemented by what collects for a host subject and says, once the running
// programs are known, whether what it found is in use (a certificate's
// service, for example). processes is nil when the running programs were not
// read (a scan of sample files). It runs after every subject has collected.
type AfterRunning interface {
	MarkUse(report *hostreport.Report, work *Workspace, processes *processreport.Result)
}

// Started is implemented by a finder, or by what collects for a host subject, for
// which it matters how running programs were started: a variable in the
// environment, or an option, can override the files on the disk.
type Started interface {
	// StartSettings are the settings it wants to know. Nothing else is read
	// from an environment or kept of a command line.
	StartSettings() []processreport.StartSetting

	// MarkStarted puts what the running programs were started with in the
	// report. It is called once, after everything has been collected. It
	// returns what a reader should be told may have been missed if not every
	// program could be read ("`OPENSSL_CONF`"); nothing if that does not
	// matter on this machine, or the report says it already.
	MarkStarted(report *hostreport.Report, started StartedPrograms) []string
}

// StartedPrograms are the running programs, for Started.
type StartedPrograms struct {
	// Result is nil if the running programs could not be listed.
	Result *processreport.Result
	// System is the operating system scanned, as Go calls it ("linux").
	System string
	// Same puts a path in a form that can be compared with another's: links
	// followed and, on Windows, in lower case.
	Same func(path string) string
	// Containers are the running containers, with the settings that have
	// InContainers. Nothing is there unless a setting has it.
	Containers []StartedContainer
}

// StartedContainer is a running container and its programs.
type StartedContainer struct {
	Name   string // "Docker container web"
	Root   string // the folder its files are seen under
	Layer  string // the folder with what it has written itself, "" if not known
	Result processreport.Result

	// Unread is true if its programs could not be read: Result is then empty.
	Unread bool

	// Is says whether a program of it, by its path in the container, is the
	// file at a path on this machine.
	Is func(program, path string) bool
}

// Processes are the running programs, none if they could not be listed.
func (s StartedPrograms) Processes() []processreport.Process {
	if s.Result == nil {
		return nil
	}
	return s.Result.Processes
}

// Probing is a host subject that wants this machine's own services connected
// to. The host scan asks it which ports, connects to them (only if the user
// asked for that) and puts the results in the report: a subject cannot use
// the scanner itself, which knows every subject.
type Probing interface {
	// Targets lists the listening ports, from the running programs. One
	// with NotChecked set is not to be connected to.
	Targets(processes processreport.Result) []ProbeTarget
}

// ReportService is the report's entry for a listening port. It has this name
// so that it can be embedded: a Service has a field called Service, which an
// embedded field of that name would hide.
type ReportService = servicereport.Service

// ProbeTarget is a listening port that a Probing subject wants connected to:
// the report's entry for it, and what the connecting needs to know that the
// report does not keep.
type ProbeTarget struct {
	ReportService

	// Home is the folder the configuration of a Java application server is
	// under, where it could be told (see Service.Application).
	Home string

	// Via is how to connect to the port (package connect): from inside its
	// container's network for a service in a container, and nil, the
	// ordinary way, for one of the machine's own.
	Via connect.Way

	// IsMySQLServer is set when the listener is the MySQL or MariaDB server
	// itself, on loopback, where it does not count connections. Any other
	// port that turns out to speak MySQL is not probed.
	IsMySQLServer bool

	// Speaks is the protocol the port was found to speak the first time it
	// was scanned, as scanner.Options has it, or "" before that. A port is
	// asked again for each host name it serves, and this saves listening for
	// a greeting every time, which takes two seconds.
	Speaks string
}

// Concluding is a host subject whose readiness parts depend on other parts:
// it is given those gathered so far (the libraries', with their use) and
// returns its own.
type Concluding interface {
	Conclude(report *hostreport.Report, parts []hostreport.PQPart) []hostreport.PQPart
}

// Pathed is implemented by a host subject whose findings are files or
// folders that may be inside a container or an image: the scan tells which
// container each is in.
type Pathed interface {
	// Paths are the report's paths of the subject's findings.
	Paths(report *hostreport.Report) []string
}

// Showing is implemented by a host subject, or a finder, that shows each of
// its findings with the verdict in its own section (a row's COMPLIANCE
// column, a key, a root). The report's list of other non-compliant findings
// leaves those out, as they would only be said twice.
type Showing interface {
	// Shown says how the findings' names begin, or contain, as the
	// subject's Judge writes them.
	Shown() Shown
}

// Shown is how a subject's findings are named: each finding starts with one
// of Starts or contains one of Contains.
type Shown struct {
	Starts, Contains []string
}

// Stacked is implemented by a host subject, or a finder, whose readiness
// parts are TLS, SSH or VPN software, such as an SSH client, a Go program or
// strongSwan. The machine's answers are worked out from every such part
// together (the libraries' too), after looking at which were in use, so
// these parts are gathered with theirs instead of being added later by
// Readiness. A Stacked host subject returns no parts from Readiness. Its
// ReadinessAnswer is the zero MachineAnswer if the protocol is TLS or SSH,
// whose answers stackanswers declares; a subject that is the one source of
// its protocol (VPN) declares the answer itself.
type Stacked interface {
	// Stacks gives the parts, each with the protocol ("TLS" or "SSH") it
	// counts towards. It is asked whether or not the subject is Present:
	// the SSH server gives a part from the crypto policy or its package
	// when its settings file was not found.
	Stacks(report *hostreport.Report) []StackPart
}

// Answering is a host subject, or a finder, whose report entries carry values
// that are worked out from their facts: a certificate's post-quantum answer,
// what a library can do. Records hold the facts without them (such fields
// have the JSON name "-"), so the readiness assessment has the subject work
// them out before anything else, after a scan and again when a record is
// read. It must give the same values however often it is called.
type Answering interface {
	AnswerEntries(report *hostreport.Report)
}

// Able is an Answering finder or host subject whose entries are software:
// it lists what AnswerEntries worked out about each, for the JSON report's
// "judged" block.
type Able interface {
	Abilities(report *hostreport.Report) []hostreport.Ability
}

// StackPart is a readiness part, and the file whose use means the part is in
// use (see the machine's "IN USE BY" column). A part with no File is a
// setting, which always counts.
type StackPart struct {
	hostreport.PQPart
	// File is the file whose use by a running program means the part is
	// used; Folder says any file in it counts (a Java installation).
	File   string
	Folder bool
}

// Settings makes stack parts of parts that have no file to watch.
func Settings(parts []hostreport.PQPart) []StackPart {
	stack := make([]StackPart, 0, len(parts))
	for _, part := range parts {
		stack = append(stack, StackPart{PQPart: part})
	}
	return stack
}

// OfKind says what kind of software the parts are, where that is not a
// library (hostreport.KindProgram, KindRuntime or KindSetting): the host
// report has a table for each kind.
func OfKind(kind string, parts []StackPart) []StackPart {
	for i := range parts {
		parts[i].Kind = kind
	}
	return parts
}

// HostFindings is Findings for the host report. It can also add a finding
// about an item as a whole, named as the report names it ("OpenSSH client
// 10.0 (/etc/ssh/ssh_config)"), which is not "category: name".
type HostFindings interface {
	Findings

	// NoteItem is Note for an item named in full.
	NoteItem(item string, verdict judgement.Verdict)

	// NoteAbout adds a problem with an item (a setting it allows, a key it
	// trusts) under the item's line, which the findings list once however
	// many problems it has.
	NoteAbout(item, problem string, verdict judgement.Verdict)
}

// Finder is a kind of thing the disk search finds in a file: a program, an
// archive. Unlike a Host subject it has no section of its own: what it
// finds is an item in the machine's shared inventory (the TLS AND SSH
// SOFTWARE table), and the stages of the scan that walk the inventory ask
// each finder in turn, so none of them names a kind. The optional
// interfaces below are for the stages a kind takes part in.
//
// A finder works from the report alone. What reads for it is a collector, as for a
// host subject: it finds the kind on the disk (Recogniser or Searcher), and tells the
// scan which files are its own. Some finders still do both; no new one should.
type Finder interface {
	// Name is the finder's short name ("go-program").
	Name() string

	// Present says whether the report holds any of the kind.
	Present(report *hostreport.Report) bool

	// Judge classifies what was found, as Host.Judge does.
	Judge(report *hostreport.Report, c Classifier, f HostFindings)

	// AddToCBOM adds a component for each item of the kind.
	AddToCBOM(report *hostreport.Report, b CBOM)
}

// Recogniser is implemented by what reads for a finder (package
// scan/host/collectors) whose things are files that the disk search offers it.
type Recogniser interface {
	// Wants is the search's cheap question, asked of every file before it
	// is opened: from the path and the directory entry alone (its name,
	// mode and size), could this be one of the kind? It must not open the
	// file, so that a search of a million files stays quick.
	Wants(path string, entry fs.DirEntry) bool

	// Recognise opens a file Wants said yes to and, if it is of the kind,
	// adds what it found to the report. taken says that no other check of
	// the search applies to the file, and the other finders are not offered
	// it.
	Recognise(report *hostreport.Report, path, full string, found Found) (taken bool)
}

// Filed is implemented by what reads for a finder whose things are files.
type Filed interface {
	// Files are the report's paths of the kind, which the scan looks for in
	// containers and among what running programs use.
	Files(report *hostreport.Report) []string
}

// Collecting is what reads facts from the machine and puts them in the report.
//
// For a host subject, it is a collector of its own, a package under
// scan/host/collectors: the subject then works only from the report, and a
// program that judges saved results does not carry the code that reads
// machines. Some host subjects still implement it themselves; no new one
// should (cmd/clavesight/dependencies_test.go lists them).
//
// A finder implements it if it also looks in the usual places before the disk
// search (the libraries in the system's library folders, and the configuration
// they use).
type Collecting interface {
	// Collect reads the facts under root ("/" for the real machine, or the
	// folder of a test's sample files). It is called once, after the
	// machine's FIPS mode is known, and for a host subject after its
	// packages are too, unless a finder needs it earlier. A subject that
	// needs another's facts as well says which (see Needing). work is what
	// the scan's parts leave for each other (see Workspace).
	Collect(report *hostreport.Report, root string, work *Workspace)
}

// Searcher is implemented by a finder that does more in the disk search than
// answer Wants and Recognise: it reads files by their names or places before
// the other finders are offered them (cryptography libraries), and looks at
// every file that is not stopped (a library built into a program), keeping
// what it learns across files, such as which programs need which library. A
// stateless finder makes one Search for each scan.
type Searcher interface {
	Search(report *hostreport.Report, root string, found Found) Search
}

// Search is a finder's part of one disk search.
type Search interface {
	// ByName reads a file that its name or place picks out, and says what
	// the search does next with it.
	ByName(path, full string, entry fs.DirEntry) Outcome

	// Inspect looks at a file no check stopped, whatever else it is.
	Inspect(path, full string, entry fs.DirEntry)

	// Finish is called when the walk is over. The report's DiskSearch is
	// already there, for the search's own counts.
	Finish()
}

// Outcome is what a Search says about a file it was offered by name.
type Outcome int

const (
	// Continue: nothing picked the file out; the finders are offered it.
	Continue Outcome = iota
	// Handled: the file is read; the finders are not offered it, but
	// Inspect still looks at it.
	Handled
	// Stop: nothing more is done with the file (it was listed already, or
	// could not be read).
	Stop
)

// Found is what the disk search gives a finder to pass facts on with.
type Found interface {
	// Note records a file for a later stage of the scan, under a topic (see
	// Workspace): the Go programs that carry Go's own list of root
	// certificates, for the trust stores.
	Note(topic Topic, path string)

	// Unreadable says that a file the finder asked for could not be read
	// (a damaged archive); the search counts them in its summary.
	Unreadable()
}

// Owned is implemented by a finder whose items can belong to a package, so
// the scan asks the package manager who owns each (in one batch, as there
// can be hundreds).
type Owned interface {
	// Paths are the paths to ask about.
	Paths(report *hostreport.Report) []string
	// SetPackage records the package that owns the file at path.
	SetPackage(report *hostreport.Report, path string, p *softwarereport.Package)
}

// Folders is implemented by a finder with items that are folders (a Java
// installation) rather than files, or that stand for one (Erlang's TLS): a file
// inside one that a running program uses counts as the item's use, and a
// container's folder can be the whole installation. Such an item needs no Files.
type Folders interface {
	Folders(report *hostreport.Report) []string
}

// Drawn is implemented by a finder that has a section of its own in the host
// report (the Java installations, the OpenSSL configurations). It is drawn
// whether or not the finder is Present, in its place among the subjects'
// sections (Placed; the last place if it says nothing), so a section can say
// that nothing was found.
type Drawn interface {
	Draw(report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d Drawing)
}

// Tabled is implemented by a finder or host subject with something to say in
// the software tables, beyond the rows its readiness parts make.
type Tabled interface {
	Rows(report *hostreport.Report, v *judgement.Report, d Drawing) TableRows
}

// TableRows is what a subject adds to the software tables. Each field may be
// left empty.
type TableRows struct {
	// Compliance is the COMPLIANCE cell of each item's row, by its path.
	Compliance map[string]string

	// RowCompliance is the same by RowKey, for rows that have no path of their
	// own (a listening service).
	RowCompliance map[string]string

	// Reasons are sentences to add to a row's REASON cell, by RowKey, for
	// what the policy finds (the readiness parts, which the reasons come
	// from, do not depend on the policy).
	Reasons map[string]string

	// Findings are the names of the findings that the rows show already, so
	// that the list of other findings leaves them out.
	Findings []string

	// NotFromPackage are the paths of the items that no package owns
	// (installed by hand or by other software). The PATH column marks them.
	NotFromPackage []string

	// Extra are rows that are not parts of the answer.
	Extra []ExtraRow

	// Others are rows for the table of other cryptography libraries. The
	// report leaves out those whose path has a row in the main tables.
	Others []OtherLibrary
}

// ExtraRow is a row of a software table that is not a part of the answer:
// something read and found to hold nothing back, shown so that a reader
// can see it was looked at. It is not counted in the table's "N of M
// ready", and the answers at the top of the report ignore it.
type ExtraRow struct {
	// Name is the row's NAME cell, Kind its table (hostreport.KindSetting
	// ...), Reason what was seen and Path the file.
	Name, Kind, Reason, Path string

	// Item says which of the file's rows it is, as hostreport.PQPart.Item.
	Item string

	// Ready, if not "", is a readiness answer the row shows
	// (hostreport.ReadyYes...) because it is another row's: a Java program
	// has the answer of the Java it runs on. The row is still not counted.
	// Use is its IN USE BY cell. Both are for such rows; a setting has
	// neither.
	Ready, Use string
}

// RowKey names a row of the software tables by what it is, its file and, where
// one file has several such rows (a configuration file's settings), which of
// them it is (hostreport.PQPart.Item).
func RowKey(what, path, item string) string { return what + "\x1f" + path + "\x1f" + item }

// Replacing is implemented by a finder that knows TLS or SSH libraries by
// their file names, so that the scan can report an old copy that programs
// still run after its file was replaced on disk.
type Replacing interface {
	// ReplacedStack says which library the file name is, and whether it
	// counts for "TLS" or "SSH"; ok is false for any other file.
	ReplacedStack(fileName string) (name, protocol string, ok bool)
}

// Referring is implemented by a finder or host subject with CBOM components
// that a machine depends on. The CBOM of many machines needs to know which
// those are, to link each machine to its own.
type Referring interface {
	MachineRefs() []MachineRef
}

// MachineRef is one kind of component a machine depends on.
type MachineRef struct {
	// Prefix is how the components' references start ("library:").
	Prefix string

	// PerMachine is true if the same file can differ between machines (a
	// Java installation's settings), so each machine needs a component of
	// its own instead of sharing one.
	PerMachine bool
}

// Rooting is implemented by a host subject that knows which root
// certificates a machine trusts. The CBOM of many machines uses them to link
// a server's certificate chain to the machines that trust its root.
type Rooting interface {
	TrustedRoots(report *hostreport.Report) []trustreport.Root
}

// Providing is implemented by a finder whose items can provide algorithms,
// which the CBOM says with "provides" (what the item can do, not whether the
// machine lets it).
type Providing interface {
	Provides(report *hostreport.Report, b CBOM)
}

// Crowded is implemented by a finder whose items there can be so many of
// on one machine (a developer's Go programs) that the machine's readiness
// line lists only the first few.
type Crowded interface {
	// Crowd says which readiness reasons are the kind's (by their start),
	// how many to list, and the plural noun for "... and 3 more Go
	// programs".
	Crowd() (prefix string, limit int, plural string)
}

// Owning is implemented by a finder that does more with the package manager
// than Owned allows: its items also take facts from the package (a
// library's upstream version), and the package manager may say that a file
// belongs to the base system. The scan gives it the package manager's
// answers; it sets the packages and says which packages own something, so
// the leftover cryptography packages can be listed.
type Owning interface {
	FindOwners(report *hostreport.Report, owners OwnerLookup) (names []string)
}

// OwnerLookup is the package manager, as far as a finder needs it.
type OwnerLookup interface {
	// Owner says which package owns the file at path. Errors are added to
	// the report's problems by the caller.
	Owner(path string) (owner Owner, found bool, err error)
	// BaseSystemNote says, for a file of the operating system's base (FreeBSD),
	// where it comes from; "" for any other file.
	BaseSystemNote(path string) string
}

// Owner is the package that owns a file.
type Owner struct {
	// Package is the package in the report's form.
	Package *softwarereport.Package
	// Name is the package's name, and Upstream the version it carries of the
	// software itself (without the distribution's release number).
	Name, Upstream string
}

// OtherLibrary is one row of the table of other cryptography libraries.
type OtherLibrary struct {
	// Name and About are the first two cells, Where the path.
	Name, About, Where string
	// Part and Item say where the policy's verdict for it is kept
	// (judgement.Report.Of(Part, Item)).
	Part, Item string
}
