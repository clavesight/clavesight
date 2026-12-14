package hostscan

// The machine's own certificates (package certificates): the ones it
// presents to others, with where their private keys are. This file turns
// them into report entries, follows each one's chain through the
// machine's own stores, and works out whether it is post-quantum.
//
// Design decisions:
//
//   - A certificate's key and signature are judged separately: a
//     certificate can have an RSA key and an ML-DSA signature.
//   - The chain is followed through the machine's intermediate and root
//     stores. If an issuer is not there the chain is incomplete: judged as
//     far as it goes, and never "yes".
//   - An expired certificate is listed, marked, and not judged.
//   - The answer is its own, "Certificates", and is not part of TLS or SSH.

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/host/certificates"
	"github.com/clavesight/clavesight/host/containers"
	"github.com/clavesight/clavesight/host/running"
	"github.com/clavesight/clavesight/host/truststore"
	"github.com/clavesight/clavesight/report/hostreport"
)

// collectCertificates reads the machine's own certificates: on Windows the
// registry's stores, elsewhere the usual certificate files under root.
// trusted is what the trust stores held, for finding issuers.
func collectCertificates(report *hostreport.Report, found *collection, root string, trusted *truststore.Result, now time.Time) {
	var read *certificates.Result
	pool := []*x509.Certificate{}
	if runtime.GOOS == "windows" {
		read = certificates.ReadSystem()
	} else {
		if trusted != nil {
			for _, store := range trusted.Stores {
				pool = append(pool, store.Certificates...)
			}
		}
		read = certificates.ReadFiles(root, pool)
	}
	report.Problems = append(report.Problems, read.Problems...)
	report.Certificates, found.serviceSigns = describeCertificatesIn(read, now, "")
	collectContainerCertificates(report, found, root, pool, now)
}

// collectContainerCertificates does the same inside each running container
// (the machine's own scan only): a container's file system is its
// /proc/<pid>/root, read as the container sees it, so links that start with
// "/" mean its own files. What each runs is read the same way (the programs
// sharing its file system, and the ports of its network), so a certificate
// says whether its service runs. The chain is followed through the host's
// certificates only: a container's own trust store is not read.
func collectContainerCertificates(report *hostreport.Report, found *collection, root string, pool []*x509.Certificate, now time.Time) {
	if runtime.GOOS != "linux" || root != "/" {
		return
	}
	runningContainers := containers.FindRunning()
	for _, container := range runningContainers {
		read := certificates.ReadFiles(container.Root, pool)
		for _, problem := range read.Problems {
			report.Problems = append(report.Problems, container.Name+": "+problem)
		}
		entries, signs := describeCertificatesIn(read, now, container.Name)
		if len(entries) == 0 {
			continue
		}
		report.Certificates = append(report.Certificates, entries...)
		found.serviceSigns = append(found.serviceSigns, signs...)
		if processes, err := running.ReadContainer(container.Pid); err == nil {
			found.containerRuns[container.Name] = &processes
		}
	}
	if len(runningContainers) > 0 {
		report.Notes = append(report.Notes, "Running containers found: "+strconv.Itoa(len(runningContainers))+
			". Their own certificates and the services' certificates in them are read as the container sees them "+
			"(see Container); stopped containers and images are not.")
	}
}

// serviceSigns are how to tell whether a service a certificate is
// configured for runs: the names of its programs, or, for a service with no
// program of its own (Windows' own services), the port it listens on.
// markServiceUse reads them; the report does not keep them.
type serviceSigns struct {
	programs []string
	port     int
}

// describeCertificates turns what was read into report entries.
func describeCertificates(read *certificates.Result, now time.Time) []hostreport.MachineCertificate {
	described, _ := describeCertificatesIn(read, now, "")
	return described
}

// describeCertificatesIn does the same for a running container's
// certificates ("" for the machine's own). signs gives, for each entry in
// the same order, the signs of each of its services (entry.UsedBy).
func describeCertificatesIn(read *certificates.Result, now time.Time, container string) (described []hostreport.MachineCertificate, signs [][]serviceSigns) {
	described = []hostreport.MachineCertificate{}
	// Own certificates also serve as issuers (a machine can hold its CA's
	// certificate in its Personal store).
	pool := append([]*x509.Certificate{}, read.Pool...)
	for _, own := range read.Certificates {
		pool = append(pool, own.Certificate)
	}
	seen := map[string]bool{}
	for _, own := range read.Certificates {
		c := own.Certificate
		// The same certificate can be in several stores (and several
		// users'): list each place, as the thumbprint shows.
		entry := hostreport.MachineCertificate{
			Store: own.Store, Owner: own.Owner, Container: container,
			Subject: c.Subject.String(), Issuer: c.Issuer.String(), FriendlyName: own.FriendlyName,
			Uses: certificateUses(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Expired: now.After(c.NotAfter),
			SelfSigned:        isSelfSigned(c),
			SHA256Fingerprint: truststore.Fingerprint(c), SHA1Thumbprint: own.Thumbprint,
			PublicKey: certinfo.DescribePublicKey(c), SignatureAlgorithm: certinfo.SignatureAlgorithmName(c),
			KeyLocation: own.Key, KeyProvider: own.Provider,
			Chain: []hostreport.CertificateLink{}, UsedBy: []hostreport.CertificateService{},

			SerialNumber: c.SerialNumber.Text(16), DNSNames: c.DNSNames,
			SubjectKeyID: hex.EncodeToString(c.SubjectKeyId), AuthorityKeyID: hex.EncodeToString(c.AuthorityKeyId),
			Details: certinfo.DescribeDetails(c),
		}
		entrySigns := []serviceSigns{}
		for _, use := range own.Services {
			entry.UsedBy = append(entry.UsedBy, hostreport.CertificateService{Service: use.Service, Config: use.Config})
			entrySigns = append(entrySigns, serviceSigns{programs: use.Programs, port: use.Port})
		}
		key := entry.SHA256Fingerprint + "|" + own.Store + "|" + own.Owner + "|" + container
		if seen[key] {
			continue
		}
		seen[key] = true

		entry.Chain, entry.ChainComplete = followChain(c, pool, entry.SelfSigned)
		if len(entry.Chain) > 0 {
			issuer := entry.Chain[0].PublicKey
			entry.IssuerKey = &issuer
		}
		entry.PostQuantum, entry.Why = postQuantumAnswer(entry)
		described = append(described, entry)
		signs = append(signs, entrySigns)
	}
	return described, signs
}

// maxChain stops a chain that loops, or is absurdly long.
const maxChain = 10

// followChain finds the issuers above a certificate in the pool, nearest
// first, up to a self-signed root. complete is true if it reached one (or
// the certificate is self-signed itself).
func followChain(c *x509.Certificate, pool []*x509.Certificate, selfSigned bool) (links []hostreport.CertificateLink, complete bool) {
	links = []hostreport.CertificateLink{}
	if selfSigned {
		return links, true
	}
	seen := map[string]bool{truststore.Fingerprint(c): true}
	for current := c; len(links) < maxChain; {
		issuer := findIssuer(current, pool)
		if issuer == nil {
			return links, false
		}
		fingerprint := truststore.Fingerprint(issuer)
		if seen[fingerprint] {
			return links, false
		}
		seen[fingerprint] = true
		root := isSelfSigned(issuer)
		links = append(links, hostreport.CertificateLink{
			Subject: issuer.Subject.String(), SHA256Fingerprint: fingerprint, Root: root,
			PublicKey: certinfo.DescribePublicKey(issuer), SignatureAlgorithm: certinfo.SignatureAlgorithmName(issuer),
			Issuer: issuer.Issuer.String(), SerialNumber: issuer.SerialNumber.Text(16),
			NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter,
			SubjectKeyID: hex.EncodeToString(issuer.SubjectKeyId), AuthorityKeyID: hex.EncodeToString(issuer.AuthorityKeyId),
			Details: certinfo.DescribeDetails(issuer),
		})
		if root {
			return links, true
		}
		current = issuer
	}
	return links, false
}

// findIssuer finds the certificate in the pool that issued c: the one
// whose subject is c's issuer and, where both say, whose key identifier is
// c's authority key identifier. One whose signature checks is preferred;
// the check can fail for a reason that does not make the match wrong (Go
// refuses SHA-1 signatures), so a match by name and identifier will do.
func findIssuer(c *x509.Certificate, pool []*x509.Certificate) *x509.Certificate {
	var byName *x509.Certificate
	for _, candidate := range pool {
		if !bytes.Equal(candidate.RawSubject, c.RawIssuer) || candidate.Equal(c) {
			continue
		}
		if len(c.AuthorityKeyId) > 0 && len(candidate.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, candidate.SubjectKeyId) {
			continue
		}
		if c.CheckSignatureFrom(candidate) == nil {
			return candidate
		}
		if byName == nil {
			byName = candidate
		}
	}
	return byName
}

// isSelfSigned says whether a certificate is its own issuer, by name and
// key identifier (a root, or a server certificate that signs itself).
func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	return len(c.AuthorityKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId)
}

// certificateUses names a certificate's extended key usages.
func certificateUses(c *x509.Certificate) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny: "any use", x509.ExtKeyUsageServerAuth: "server authentication",
		x509.ExtKeyUsageClientAuth: "client authentication", x509.ExtKeyUsageCodeSigning: "code signing",
		x509.ExtKeyUsageEmailProtection: "email protection", x509.ExtKeyUsageTimeStamping: "time stamping",
		x509.ExtKeyUsageOCSPSigning: "OCSP signing",
	}
	uses := []string{}
	for _, usage := range c.ExtKeyUsage {
		if name, known := names[usage]; known {
			uses = append(uses, name)
		} else {
			uses = append(uses, fmt.Sprintf("usage %d", usage))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		if oid.String() == "1.3.6.1.4.1.311.67.1.1" {
			uses = append(uses, "BitLocker drive encryption")
		} else if oid.String() == "1.3.6.1.4.1.311.67.1.2" {
			uses = append(uses, "BitLocker data recovery agent")
		} else {
			uses = append(uses, oid.String())
		}
	}
	return uses
}

// postQuantum says whether the primitives of a key or signature are
// post-quantum: "yes", "no", or "" if not recognised (an algorithm the
// policy does not know, such as SLH-DSA or a composite one).
func postQuantum(primitives []string) string {
	if len(primitives) == 0 {
		return ""
	}
	for _, primitive := range primitives {
		if strings.HasPrefix(primitive, "ML-DSA") || strings.HasPrefix(primitive, "SLH-DSA") {
			return hostreport.ReadyYes
		}
	}
	return hostreport.ReadyNo
}

// postQuantumAnswer works out a certificate's answer from its key, its
// signature and its chain (see the file's comment), and says why.
func postQuantumAnswer(c hostreport.MachineCertificate) (answer, why string) {
	yes, no, unknown := 0, 0, 0
	parts := []string{}
	add := func(what string, primitives []string) {
		switch postQuantum(primitives) {
		case hostreport.ReadyYes:
			yes++
			parts = append(parts, what+" post-quantum")
		case hostreport.ReadyNo:
			no++
			parts = append(parts, what+" classical")
		default:
			unknown++
			parts = append(parts, what+" not recognised")
		}
	}
	keyOf := func(k certinfo.PublicKeyReport) []string { return certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve) }
	add("key "+keyText(c.PublicKey), keyOf(c.PublicKey))
	if !c.SelfSigned {
		add("signature "+certinfo.SignatureName(c.SignatureAlgorithm), certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
	}
	for _, link := range c.Chain {
		name := "issuer " + shortName(link.Subject)
		add(name+" key "+keyText(link.PublicKey), keyOf(link.PublicKey))
		if !link.Root {
			add(name+" signature "+certinfo.SignatureName(link.SignatureAlgorithm), certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
		}
	}
	switch {
	case yes > 0 && no == 0 && unknown == 0:
		answer = hostreport.ReadyYes
	case yes > 0:
		answer = hostreport.ReadyPartly
	case no > 0:
		answer = hostreport.ReadyNo
	default:
		answer = hostreport.ReadyUnknown
	}
	if !c.ChainComplete && !c.SelfSigned {
		parts = append(parts, "the issuer is not in the machine's stores, so the chain above is not known")
		if answer == hostreport.ReadyYes {
			answer = hostreport.ReadyPartly
		}
	}
	return answer, strings.Join(parts, "; ")
}

// shortName is a distinguished name's common name if it has one, or the
// whole name.
func shortName(name string) string {
	for _, part := range strings.Split(name, ",") {
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return name
}

// certificateParts are the certificates' entries in the readiness summary.
// Expired ones are not counted.
func certificateParts(certificates []hostreport.MachineCertificate) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range certificates {
		if c.Expired {
			continue
		}
		part := hostreport.PQPart{Protocol: "Certificate", What: shortName(c.Subject) + " (" + c.KeyLocationText() + ")",
			Path: c.Store, In: c.Container, PostQuantum: c.PostQuantum, Why: c.Why}
		if len(c.UsedBy) > 0 {
			names := []string{}
			for _, s := range c.UsedBy {
				names = append(names, s.Service)
			}
			part.UsedBy = strings.Join(unique(sortedCopy(names)), ", ")
			part.Use = bestUse(c.UsedBy)
		}
		parts = append(parts, part)
	}
	return parts
}

// sortedCopy returns a sorted copy of a list.
func sortedCopy(list []string) []string {
	sorted := append([]string{}, list...)
	sort.Strings(sorted)
	return sorted
}

// bestUse is the strongest use among the services: listening, then
// running, then not seen ("" if running programs were not checked).
func bestUse(services []hostreport.CertificateService) string {
	best := ""
	for _, s := range services {
		switch {
		case s.Use == hostreport.UseListening:
			return hostreport.UseListening
		case s.Use == hostreport.UseRunning:
			best = hostreport.UseRunning
		case s.Use == hostreport.UseNotSeen && best == "":
			best = hostreport.UseNotSeen
		}
	}
	return best
}

// markServiceUse says, for each service a certificate is configured for,
// whether it was running: a process of the service's program is (and on
// which ports it listens). processes is nil when running programs were not
// read. "Not seen" means something only if everything could be seen.
// signs are the signs of each certificate's services, in the report's
// order (describeCertificatesIn).
func markServiceUse(report *hostreport.Report, signs [][]serviceSigns, containerRuns map[string]*running.Result, hostProcesses *running.Result) {
	hostComplete := hostProcesses != nil && report.Machine.Administrator == "yes" && hostProcesses.Hidden == 0
	for i := range report.Certificates {
		// A certificate in a container is judged by what runs in that
		// container.
		processes, complete := hostProcesses, hostComplete
		if name := report.Certificates[i].Container; name != "" {
			processes = containerRuns[name]
			complete = processes != nil && processes.Hidden == 0
		}
		if processes == nil {
			continue
		}
		for j := range report.Certificates[i].UsedBy {
			service, sign := &report.Certificates[i].UsedBy[j], signs[i][j]
			ports := map[int]bool{}
			seen := false
			for _, process := range processes.Processes {
				// A service with no program of its own is told by its port.
				if len(sign.programs) == 0 && slices.Contains(process.Ports, sign.port) {
					seen, ports[sign.port] = true, true
				}
				if !isProgram(process.Program, sign.programs) {
					continue
				}
				seen = true
				for _, port := range process.Ports {
					ports[port] = true
				}
			}
			if len(sign.programs) == 0 && slices.Contains(processes.KernelPorts, sign.port) {
				seen, ports[sign.port] = true, true
			}
			switch {
			case len(ports) > 0:
				service.Use = hostreport.UseListening
				for port := range ports {
					service.Ports = append(service.Ports, port)
				}
				sort.Ints(service.Ports)
			case seen:
				service.Use = hostreport.UseRunning
			case complete:
				service.Use = hostreport.UseNotSeen
			}
		}
	}
}

// isProgram says whether a program's path ends with one of the names: a
// file name ("nginx") or the end of a path ("postfix/sbin/master"), so that
// a program that merely has the same file name is not taken for it.
func isProgram(path string, names []string) bool {
	path = strings.TrimSuffix(filepath.ToSlash(path), ".exe")
	for _, name := range names {
		if strings.HasSuffix(path, "/"+name) {
			return true
		}
	}
	return false
}
