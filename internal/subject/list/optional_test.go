package list

// A safety net for the optional interfaces of package subject.
//
// The shared code asks each subject whether it also does something more
// ("subject.Showing?") and passes over one that does not. A method with a
// misspelt name or a changed parameter therefore means "no", and the
// feature is gone from the reports without an error. Two things guard
// against that:
//
//   - beside each subject, a line such as "var _ subject.Showing =
//     Subject{}", which does not compile if the method no longer matches;
//   - the table in this test, which says what every subject offers, so that
//     a removed method, or a new subject with such a line forgotten, is seen
//     as well.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/collectors"
	"github.com/clavesight/clavesight/internal/subject"
)

// offers says whether a subject meets an interface.
type offers struct {
	name string
	asks func(s any) bool
}

// meets makes an offers for the interface T.
func meets[T any](name string) offers {
	return offers{name, func(s any) bool { _, ok := s.(T); return ok }}
}

// The optional interfaces the shared code asks each kind of subject for. A
// new one in package subject is added here too. They are listed by kind
// because two can have the same methods: the Owned of what reads for a finder has the
// Paths of a host subject's Pathed, but nothing asks a finder for Pathed.
var (
	serverOptions = []offers{
		meets[subject.Embedding]("Embedding"),
		meets[subject.Certificated]("Certificated"),
		meets[subject.Conditional]("Conditional"),
		meets[subject.Ranked]("Ranked"),
		meets[subject.Scannable]("Scannable"),
	}
	clientOptions = []offers{
		meets[subject.Ranked]("Ranked"),
	}
	hostOptions = []offers{
		meets[subject.Sectioned]("Sectioned"),
		meets[subject.Split]("Split"),
		meets[subject.Placed]("Placed"),
		meets[subject.Described]("Described"),
		meets[subject.Needing]("Needing"),
		meets[subject.Pathed]("Pathed"),
		meets[subject.Unused]("Unused"),
		meets[subject.Showing]("Showing"),
		meets[subject.Concluding]("Concluding"),
		meets[subject.Stacked]("Stacked"),
		meets[subject.Tabled]("Tabled"),
		meets[subject.Referring]("Referring"),
		meets[subject.Rooting]("Rooting"),
		meets[subject.Answering]("Answering"),
		meets[subject.Able]("Able"),
	}
	finderOptions = []offers{
		meets[subject.Sectioned]("Sectioned"),
		meets[subject.Placed]("Placed"),
		meets[subject.Described]("Described"),
		meets[subject.Showing]("Showing"),
		meets[subject.Stacked]("Stacked"),
		meets[subject.Needing]("Needing"),
		meets[subject.Drawn]("Drawn"),
		meets[subject.Tabled]("Tabled"),
		meets[subject.Providing]("Providing"),
		meets[subject.Crowded]("Crowded"),
		meets[subject.Referring]("Referring"),
		meets[subject.Replacing]("Replacing"),
		meets[subject.Answering]("Answering"),
		meets[subject.Able]("Able"),
	}
)

// collectorOptions are what the scan asks of what reads for a host subject
// (collectors.Asked), beyond the reading itself, and finderReaderOptions of what
// reads for a finder.
var (
	collectorOptions = []offers{
		meets[subject.Searcher]("Searcher"),
		meets[subject.AfterRunning]("AfterRunning"),
		meets[subject.Probing]("Probing"),
		meets[subject.Started]("Started"),
	}
	finderReaderOptions = []offers{
		meets[subject.Collecting]("Collecting"),
		meets[subject.Recogniser]("Recogniser"),
		meets[subject.Searcher]("Searcher"),
		meets[subject.Filed]("Filed"),
		meets[subject.Folders]("Folders"),
		meets[subject.Owned]("Owned"),
		meets[subject.Owning]("Owning"),
		meets[subject.Started]("Started"),
	}
)

// collectorsOffer is what the collectors offer of those, by the name of their subject
// or finder. For a host subject, one that offers nothing more is not listed.
var collectorsOffer = map[string][]string{
	"trust-stores":         {"Searcher", "Started"},
	"machine-certificates": {"AfterRunning"},
	"certificate-files":    {"Searcher"},
	"crypto-policy":        {"Started"},
	"service-settings":     {"Started"},
	"openssl-settings":     {"Started"},
	"gnutls-settings":      {"Started"},
	"nodejs":               {"Started"},
	"vpn":                  {"Started"},
	"services":             {"Probing"},

	// The finders'.
	"library":               {"Collecting", "Searcher", "Filed", "Folders", "Owning"},
	"java":                  {"Collecting", "Searcher", "Folders", "Owning", "Started"},
	"java-library":          {"Recogniser", "Filed", "Owned"},
	"go-program":            {"Recogniser", "Filed", "Owned", "Started"},
	"dotnet-program":        {"Recogniser", "Filed"},
	"openssh-in-containers": {"Recogniser", "Filed", "Started"},
}

// offered is what each subject offers, by its name. When a subject gains or
// loses one on purpose, change its line; if this test fails and nothing was
// meant to change, a method has been renamed or its parameters have.
var offered = map[string]map[string][]string{
	"servers": {
		"vnc":          {"Embedding", "Scannable"},
		"mssql_strict": {"Embedding", "Certificated", "Conditional", "Ranked"},
		"tls":          {"Certificated", "Ranked"},
		"ssh":          {"Ranked", "Scannable"},
		"ike":          {"Ranked", "Scannable"},
		"oracle":       {"Scannable"},
		"pptp":         {"Scannable"},
	},
	"clients": {
		"tls": {"Ranked"},
		"ssh": {"Ranked"},
		"ike": {"Ranked"},
	},
	"hosts": {
		"packages":             {"Sectioned", "Referring"},
		"signing-keys":         {"Split", "Placed", "Showing", "Referring"},
		"trust-stores":         {"Sectioned", "Placed", "Pathed", "Showing", "Rooting"},
		"disk":                 {"Sectioned", "Placed", "Pathed", "Showing"},
		"crypto-policy":        {"Split", "Described", "Pathed", "Unused", "Showing"},
		"openssh-server":       {"Sectioned", "Described", "Pathed", "Showing", "Concluding", "Stacked", "Tabled"},
		"openssh-client":       {"Sectioned", "Described", "Pathed", "Showing", "Stacked", "Tabled"},
		"tls-stacks":           {},
		"ssh-stacks":           {},
		"vpn":                  {"Sectioned", "Pathed", "Showing", "Stacked", "Answering"},
		"schannel":             {"Sectioned", "Showing", "Stacked"},
		"dotnet-framework":     {"Sectioned", "Described", "Stacked"},
		"kerberos":             {"Sectioned", "Showing"},
		"winhttp":              {"Stacked"},
		"macos-tls":            {"Stacked"},
		"services":             {"Sectioned", "Showing", "Concluding", "Tabled"},
		"service-settings":     {"Sectioned", "Showing", "Stacked", "Tabled", "Referring"},
		"openssl-settings":     {"Described", "Pathed", "Unused", "Showing", "Stacked", "Tabled"},
		"gnutls-settings":      {"Described", "Showing", "Stacked", "Tabled"},
		"nodejs":               {"Described", "Showing", "Stacked"},
		"windows-crypto":       {"Sectioned", "Able"},
		"machine-certificates": {"Sectioned", "Placed", "Needing", "Pathed", "Showing", "Answering"},
		"certificate-files":    {"Sectioned", "Placed", "Needing", "Showing", "Referring"},
	},
	"finders": {
		"library":               {"Sectioned", "Placed", "Described", "Stacked", "Drawn", "Tabled", "Providing", "Referring", "Replacing", "Answering", "Able"},
		"java":                  {"Sectioned", "Placed", "Stacked", "Drawn", "Tabled", "Providing", "Referring", "Answering", "Able"},
		"java-library":          {"Stacked", "Tabled", "Referring", "Answering", "Able"},
		"dotnet-program":        {"Stacked", "Needing", "Tabled", "Referring"},
		"openssh-in-containers": {"Sectioned", "Stacked", "Tabled", "Referring"},
		"go-program":            {"Stacked", "Tabled", "Providing", "Crowded", "Referring", "Answering", "Able"},
	},
}

func TestEachSubjectOffersWhatItShould(t *testing.T) {
	check(t, "servers", All().Servers, serverOptions)
	check(t, "clients", All().Clients, clientOptions)
	check(t, "hosts", All().Hosts, hostOptions)
	check(t, "finders", All().Finders, finderOptions)
}

// TestEachCollectorOffersWhatItShould does the same for the collectors. It also
// makes sure that no subject offers what only its collector is asked for.
func TestEachCollectorOffersWhatItShould(t *testing.T) {
	for _, host := range All().Hosts {
		checkCollector(t, host, collectorOptions)
	}
	for _, finder := range All().Finders {
		checkCollector(t, finder, finderReaderOptions)
	}
}

// checkCollector compares what reads for a subject or finder with the table.
func checkCollector(t *testing.T, of collectors.Named, options []offers) {
	t.Helper()
	collector := collectors.Asked(of)
	var got []string
	for _, option := range options {
		if option.asks(collector) {
			got = append(got, option.name)
		}
		if collector != any(of) && option.asks(of) {
			t.Errorf("%q offers %s, but the scan asks its collector", of.Name(), option.name)
		}
	}
	if want := collectorsOffer[of.Name()]; !slices.Equal(got, want) {
		t.Errorf("the collector for %q offers %q, but should offer %q", of.Name(), got, want)
	}
}

// check compares what each subject of one kind offers with the table, and
// makes sure that every interface is offered by one of them: otherwise the
// shared code asks for something nobody does.
func check[S interface{ Name() string }](t *testing.T, kind string, subjects []S, options []offers) {
	t.Helper()
	used := map[string]bool{}
	for _, s := range subjects {
		got := []string{}
		for _, option := range options {
			if option.asks(s) {
				got = append(got, option.name)
				used[option.name] = true
			}
		}
		want, listed := offered[kind][s.Name()]
		if !listed {
			t.Errorf("%s: %q is not in the table of this test: add it, with %q", kind, s.Name(), got)
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q offers %q, but should offer %q", kind, s.Name(), got, want)
		}
	}
	for _, option := range options {
		// Only a finder needs Showing to be possible: none uses it today.
		if !used[option.name] && !(kind == "finders" && option.name == "Showing") {
			t.Errorf("%s: no subject offers %s", kind, option.name)
		}
	}
}

// What is read of a running program's environment and command line is settled
// here, in one list: both can hold passwords, so a new setting is a decision
// and not a detail of the subject that wants it. (A variable that cannot hold a
// secret may be added without asking; anything on a command line may not.)
func TestStartSettingsAreTheAgreedOnes(t *testing.T) {
	got := []string{}
	add := func(s any) {
		if started, ok := s.(subject.Started); ok {
			for _, setting := range started.StartSettings() {
				from := setting.Variables
				if setting.Arguments {
					from = append([]string{"the command line"}, from...)
				}
				got = append(got, setting.Name+" from "+strings.Join(from, ", "))
			}
		}
	}
	for _, finder := range All().Finders {
		add(collectors.Asked(finder))
	}
	for _, host := range All().Hosts {
		add(collectors.Asked(host))
	}
	want := []string{
		"jdk.tls.namedGroups from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"jdk.tls.client.protocols from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"jdk.tls.server.protocols from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"java.security.properties from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"GODEBUG from GODEBUG",
		"GOLANG_FIPS from GOLANG_FIPS",
		"NB_ENABLE_PQ_MLKEM from NB_ENABLE_PQ_MLKEM", // NetBird's
		"configFile from the command line",           // this and the next two are Traefik's
		"providers.file.directory from the command line, TRAEFIK_PROVIDERS_FILE_DIRECTORY",
		"providers.file.filename from the command line, TRAEFIK_PROVIDERS_FILE_FILENAME",
		"serversTransport from the command line", // its settings about TLS
		// The folders where Traefik looks for a settings file (any variable that can hold no
		// secret may be read, 2026-12-24).
		"traefik folders from XDG_CONFIG_HOME, HOME",
		"nginx -c from the command line", // this and the next nine name settings files, agreed 2026-12-26
		"haproxy -f from the command line",
		"envoy -c from the command line",
		"caddy --config from the command line, XDG_CONFIG_HOME, HOME",
		"redis-server FILE from the command line",
		"valkey-server FILE from the command line",
		"httpd -f from the command line",
		"mosquitto -c from the command line",
		"stunnel FILE from the command line",
		"sshd -f from the command line",
		"postgres -D from the command line",
		"mysqld --defaults-file from the command line",
		// The folder it is in: names in its settings start there.
		"envoy folder from ",
		"caddy folder from ",
		// These keep settings about TLS and SSH from the command line itself, agreed
		// 2026-12-26: of the names listed in serviceconf/given.go and no others.
		"postgres -c from the command line",
		"mysqld --tls from the command line",
		"redis-server --tls from the command line",
		"valkey-server --tls from the command line",
		"httpd -D from the command line",
		"exim -D from the command line",
		"envoy --config-yaml from the command line",
		"sshd -o from the command line",
		"OPENSSL_CONF from OPENSSL_CONF",
		"--openssl-config from the command line, NODE_OPTIONS", // this and the next two are Node.js's
		"--openssl-shared-config from the command line, NODE_OPTIONS",
		"folder with OPENSSL_CONF from OPENSSL_CONF",
		"OPENSSL_CONF_INCLUDE from OPENSSL_CONF_INCLUDE",
		"GNUTLS_SYSTEM_PRIORITY_FILE from GNUTLS_SYSTEM_PRIORITY_FILE",
		"--tls-max-v1.2 from the command line, NODE_OPTIONS",
	}
	if !slices.Equal(got, want) {
		t.Errorf("settings read:\n%s\nagreed:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestEveryOptionalInterfaceIsInTheTable reads the program's source for the
// interfaces it asks subjects for, x.(subject.Showing), so that a new one
// cannot be left out of the lists above.
func TestEveryOptionalInterfaceIsInTheTable(t *testing.T) {
	listed := map[string]bool{}
	for _, options := range [][]offers{serverOptions, clientOptions, hostOptions, finderOptions, collectorOptions, finderReaderOptions} {
		for _, option := range options {
			listed[option.name] = true
		}
	}
	asked := regexp.MustCompile(`\.\((?:subject\.)?([A-Z]\w+)\)`) // not T, a type parameter
	seen := 0
	err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Outside package subject the name must be the package's.
		inSubject := filepath.Base(filepath.Dir(path)) == "subject"
		for _, match := range asked.FindAllStringSubmatch(string(source), -1) {
			if !inSubject && !strings.Contains(match[0], "subject.") {
				continue
			}
			seen++
			if !listed[match[1]] {
				t.Errorf("%s asks for subject.%s, which this test does not have: add it to the lists above", path, match[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 20 {
		t.Errorf("found only %d places that ask a subject for more: is this test looking in the right folder?", seen)
	}
}

// TestNeedsCanBeMet checks what the subjects say they need collected first
// (subject.Needing): every name is a host subject's, and no two subjects need
// each other. The scan itself passes over such a mistake.
func TestNeedsCanBeMet(t *testing.T) {
	before, after, faults := All().CollectingOrder()
	for _, fault := range faults {
		t.Error(fault)
	}
	if got := len(before) + len(after); got != len(All().Hosts) {
		t.Errorf("%d host subjects are collected, of %d", got, len(All().Hosts))
	}
}

// TestUsersOfTheTrustStoresSayTheyNeedThem reads the source of each collector
// for truststore.Pool: one that takes what the trust stores' collector left there
// must have a subject that names the trust stores in its Needs, or a change of the
// list's order would quietly leave it with nothing.
func TestUsersOfTheTrustStoresSayTheyNeedThem(t *testing.T) {
	const folder = "../../scan/host/collectors/"
	files, err := filepath.Glob(folder + "*/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source found: %v", err)
	}
	users := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "truststore.Pool(") {
			users[filepath.Base(filepath.Dir(path))] = true
		}
	}
	for name := range users {
		files, _ := filepath.Glob("../" + name + "/*.go") // the subject has the collector's name
		says := slices.ContainsFunc(files, func(path string) bool {
			source, _ := os.ReadFile(path)
			return regexp.MustCompile(`Needs\(\) \[\]string \{.*truststore\.Name`).Match(source)
		})
		if !says {
			t.Errorf("collector %s uses truststore.Pool, but its subject does not say in Needs that it needs the trust stores", name)
		}
	}
	if len(users) < 2 {
		t.Errorf("found %d users of the trust stores' pool, expected 2: is this test looking in the right folder?", len(users))
	}
}
