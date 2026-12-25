package libraries

// The crypto policies of images and containers of the Red Hat family. Each image
// has its own, whatever the machine's is: AlmaLinux 9's has OpenSSL 3.5, which has
// ML-KEM, and the policy DEFAULT, which does not allow it.
//
// A library is one file, which images made from one another share, and one of them
// can have set another policy. Where every image says the same, that is the
// library's answer. Where they differ the library is left as it is, with the answer
// for each image beside it (PQPart.InImages), and the policy that rules ML-KEM out is
// a part of its own, which counts for the machine.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// imageAnswer is what the crypto policies of the images that hold a library say of
// it. said is false if one of them has none, or they do not agree; differ is then
// true if some rule a post-quantum key exchange out and some leave it on.
type imageAnswer struct {
	policyAnswer
	said, differ bool
}

// imagePolicyAnswer asks the policy of each image that holds the library.
func imagePolicyAnswer(report *hostreport.Report, library softwarereport.Library) imageAnswer {
	answers := imagePolicies(report, library)
	if len(answers) == 0 {
		return imageAnswer{}
	}
	allow, forbid := 0, 0
	for _, a := range answers {
		switch {
		case a.policy == nil:
		case a.answer.allowed:
			allow++
		default:
			forbid++
		}
	}
	if allow == len(answers) || forbid == len(answers) {
		return imageAnswer{policyAnswer: answers[0].answer, said: true}
	}
	// Without a policy GnuTLS offers no ML-KEM, and the others do.
	return imageAnswer{differ: forbid > 0 && (allow > 0 || library.Name != "GnuTLS")}
}

// oneImage is the policy that a library follows in one image, nil for none, and
// what that says of the library.
type oneImage struct {
	name   string
	layers []string
	policy *cryptopolicyreport.InContainers
	answer policyAnswer
}

// imagePolicies gives one for each image that holds the library.
func imagePolicies(report *hostreport.Report, library softwarereport.Library) []oneImage {
	if len(report.ContainerCryptoPolicies) == 0 || report.ReadinessFacts == nil || !distributions(library) {
		return nil
	}
	found := []oneImage{}
	for _, image := range report.ReadinessFacts.Images {
		if image.Container || !holds(image, library.Path) {
			continue
		}
		one := oneImage{name: image.Name, layers: image.Layers}
		for i := range report.ContainerCryptoPolicies {
			p := &report.ContainerCryptoPolicies[i]
			if p.Container != "" || p.Policy == nil || !holds(image, p.Path) {
				continue
			}
			if library.Name == "OpenSSL" && (!slices.ContainsFunc(p.OpenSSLConfigs, func(config string) bool { return holds(image, config) }) ||
				slices.ContainsFunc(p.NotFollowedIn, func(one containerpaths.Image) bool { return one.Is(image.Name, image.Layers) })) {
				continue
			}
			one.policy, one.answer = p, containerPolicyAllows(p.Policy, library.Name)
		}
		found = append(found, one)
	}
	return found
}

// answersInImages gives a library's answer in each image that holds it, for one whose
// images differ. ready is the reason why the library is ready.
func answersInImages(report *hostreport.Report, library softwarereport.Library, ready string) []hostreport.AnswerInImage {
	answers := []hostreport.AnswerInImage{}
	for _, one := range imagePolicies(report, library) {
		answer := hostreport.AnswerInImage{Image: one.name, Layers: one.layers, PostQuantum: hostreport.ReadyYes, Why: ready}
		switch {
		case one.policy == nil && library.Name == "GnuTLS":
			answer = gnuTLSInImage(report, library, one.layers)
		case one.policy == nil:
		case one.answer.allowed:
			answer.Why += policyAllowsPhrase
			answer.RestsOn = one.answer.restsOn
		default:
			answer.PostQuantum, answer.Why = hostreport.ReadyNo, one.answer.why
		}
		answers = append(answers, answer)
	}
	return answers
}

// holds says whether a container made from the image would see a file.
func holds(image hostreport.ContainerImage, file string) bool {
	return !slices.Contains(image.Hidden, file) &&
		slices.ContainsFunc(image.Layers, func(layer string) bool { return strings.HasPrefix(file, layer+"/") })
}

// distributions says whether a library in an image is one that follows the crypto
// policy: the distribution's own copy, told by its folder, as no package manager is
// asked about an image.
func distributions(library softwarereport.Library) bool {
	top := containerpaths.Top(library.Path)
	if top == "" || !slices.Contains(cryptopolicyreport.Followers, library.Name) {
		return false
	}
	folder := path.Dir(strings.TrimPrefix(library.Path, top))
	return slices.Contains([]string{"/usr/lib64", "/lib64", "/usr/lib", "/lib"}, folder)
}

// containerPolicyAllows says whether a policy lets a library use a post-quantum key
// exchange.
func containerPolicyAllows(policy *cryptopolicyreport.Policy, library string) policyAnswer {
	protocol := "TLS"
	if library == "libssh" {
		protocol = "SSH"
	}
	return libraryPolicyAllows(policy, library, policyAllowsTLSOrSSH(policy, protocol))
}

// containerPolicyParts gives the parts of the policies that rule a post-quantum key
// exchange out and are not in the libraries' own answers: those of images that
// share a library with one whose policy allows it, and those of running containers.
func containerPolicyParts(report *hostreport.Report) []subject.StackPart {
	type key struct {
		policy   *cryptopolicyreport.InContainers
		protocol string
	}
	done := map[key]bool{}
	parts := []subject.StackPart{}
	add := func(p *cryptopolicyreport.InContainers, library string, answer policyAnswer) {
		protocol := hostreport.AnswerTLS
		if library == "libssh" {
			protocol = hostreport.AnswerSSH
		}
		if answer.allowed || done[key{p, protocol}] {
			return
		}
		done[key{p, protocol}] = true
		what := "Crypto policy " + p.Policy.Name
		if p.Container != "" {
			what += " in " + p.Container
		}
		part := hostreport.PQPart{Protocol: protocol, Name: "Crypto policy", What: what, Path: p.Path, Item: p.Container,
			PostQuantum: hostreport.ReadyNo, Why: answer.why}
		parts = append(parts, subject.OfKind(hostreport.KindSetting, subject.Settings([]hostreport.PQPart{part}))...)
	}
	for _, library := range report.Libraries {
		if !slices.Contains(library.Capabilities, catalogue.MLKEM) || withoutTLS(library) || imagePolicyAnswer(report, library).said {
			continue // without ML-KEM it is not ready whatever the policy says
		}
		for _, one := range imagePolicies(report, library) {
			if one.policy != nil {
				add(one.policy, library.Name, one.answer)
			}
		}
	}
	for i := range report.ContainerCryptoPolicies {
		p := &report.ContainerCryptoPolicies[i]
		if p.Container == "" || p.Policy == nil {
			continue
		}
		for _, library := range p.Libraries {
			add(p, library, containerPolicyAllows(p.Policy, library))
		}
	}
	return parts
}
