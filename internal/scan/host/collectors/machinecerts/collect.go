// Package machinecerts reads the machine's own certificates, the ones its
// services present, and where their private keys are.
package machinecerts

// Reading the machine's own certificates (package certificates): the ones it
// presents to others, with where their private keys are. This file turns
// them into report entries and follows each one's chain through the machine's
// own stores. Whether one is post-quantum is worked out by its subject.
//
// Design decisions:
//
//   - The chain is followed through the machine's intermediate and root
//     stores. If an issuer is not there the chain is incomplete.
//   - An expired certificate is listed, and marked.

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the machine's own certificates. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting   = Collector{}
	_ subject.AfterRunning = Collector{}
)

// stateSlot is where the collector keeps its scan state in the workspace.
var stateSlot = subject.NewSlot[*state]("machine-certificates")

// state is what the reading leaves for MarkUse, which runs once the running
// programs are known. The report does not keep it.
type state struct {
	// signs are, for each of the report's certificates in order, how to
	// tell whether each of its services runs.
	signs [][]serviceSigns
	// containerRuns are the programs running in each container whose
	// certificates were read, by the container's name, so a certificate
	// there can say whether its service runs.
	containerRuns map[string]*processreport.Result
}

// Collect reads the machine's own certificates: on Windows the registry's
// stores, elsewhere the usual certificate files under root. The trust
// stores' pool (truststore.Pool) is where issuers are looked for.
func (Collector) Collect(report *hostreport.Report, root string, work *subject.Workspace) {
	now := report.ScanStarted
	var read *certificates.Result
	pool := []*x509.Certificate{}
	if runtime.GOOS == "windows" {
		read = certificates.ReadSystem()
	} else {
		for _, store := range truststore.Pool(work).Stores {
			pool = append(pool, store.Certificates...)
		}
		read = certificates.ReadFiles(root, pool)
		if root == "/" { // not for the tests' sample files
			// The programs are read again later, once the disks have been searched. The
			// search leaves out the certificates found here, so these cannot wait for that.
			// If the programs cannot be read, the later reading says so.
			if processes, err := running.Read(serviceconf.NamedSettings()); err == nil {
				read.AddNamed(root, serviceconf.NamedIn(processes.Processes))
			}
		}
	}
	report.Problems = append(report.Problems, read.Problems...)
	kept := &state{containerRuns: map[string]*processreport.Result{}}
	report.Certificates, kept.signs = DescribeIn(read, now, "")
	collectContainerCertificates(report, kept, root, pool, now)
	stateSlot.Keep(work, kept)
}

// collectContainerCertificates does the same inside each running container
// (the machine's own scan only): a container's file system is its
// /proc/<pid>/root, read as the container sees it, so links that start with
// "/" mean its own files. What each runs is read the same way (the programs
// sharing its file system, and the ports of its network), so a certificate
// says whether its service runs. The chain is followed through the host's
// certificates only: a container's own trust store is not read.
func collectContainerCertificates(report *hostreport.Report, kept *state, root string, pool []*x509.Certificate, now time.Time) {
	if runtime.GOOS != "linux" || root != "/" {
		return
	}
	runningContainers := containers.FindRunning()
	for _, container := range runningContainers {
		read := certificates.ReadFiles(container.Root, pool)
		processes, unread := running.ReadContainer(container.Pid, serviceconf.NamedSettings())
		if unread == nil {
			read.AddNamed(container.Root, serviceconf.NamedIn(processes.Processes))
		}
		for _, problem := range read.Problems {
			report.Problems = append(report.Problems, container.Name+": "+problem)
		}
		entries, signs := DescribeIn(read, now, container.Name)
		if len(entries) == 0 {
			continue
		}
		report.Certificates = append(report.Certificates, entries...)
		kept.signs = append(kept.signs, signs...)
		if unread == nil {
			kept.containerRuns[container.Name] = &processes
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
// MarkUse reads them; the report does not keep them.
type serviceSigns struct {
	programs []string
	port     int
}

// DescribeIn (exported for the tests) does the same for a running container's
// certificates ("" for the machine's own). signs gives, for each entry in
// the same order, the signs of each of its services (entry.UsedBy).
func DescribeIn(read *certificates.Result, now time.Time, container string) (described []certreport.MachineCertificate, signs [][]serviceSigns) {
	described = []certreport.MachineCertificate{}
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
		entry := certreport.MachineCertificate{
			Store: own.Store, Owner: own.Owner, Container: container,
			Subject: certinfo.DistinguishedName(c.Subject), Issuer: certinfo.DistinguishedName(c.Issuer), FriendlyName: own.FriendlyName,
			Uses: certificateUses(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Expired: now.After(c.NotAfter),
			SelfSigned:        IsSelfSigned(c),
			SHA256Fingerprint: certread.Fingerprint(c), SHA1Thumbprint: own.Thumbprint,
			PublicKey: certinfo.DescribePublicKey(c), SignatureAlgorithm: certinfo.SignatureAlgorithmName(c),
			KeyLocation: own.Key, KeyProvider: own.Provider,
			Chain: []certreport.Link{}, UsedBy: []certreport.Service{},

			SerialNumber: c.SerialNumber.Text(16), DNSNames: c.DNSNames,
			SubjectKeyID: hex.EncodeToString(c.SubjectKeyId), AuthorityKeyID: hex.EncodeToString(c.AuthorityKeyId),
			Details: certinfo.DescribeDetails(c),
		}
		entrySigns := []serviceSigns{}
		for _, use := range own.Services {
			entry.UsedBy = append(entry.UsedBy, certreport.Service{Service: use.Service, Config: use.Config, Host: use.Host})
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
func followChain(c *x509.Certificate, pool []*x509.Certificate, selfSigned bool) (links []certreport.Link, complete bool) {
	links = []certreport.Link{}
	if selfSigned {
		return links, true
	}
	seen := map[string]bool{certread.Fingerprint(c): true}
	for current := c; len(links) < maxChain; {
		issuer := findIssuer(current, pool)
		if issuer == nil {
			return links, false
		}
		fingerprint := certread.Fingerprint(issuer)
		if seen[fingerprint] {
			return links, false
		}
		seen[fingerprint] = true
		root := IsSelfSigned(issuer)
		links = append(links, certreport.Link{
			Subject: certinfo.DistinguishedName(issuer.Subject), SHA256Fingerprint: fingerprint, Root: root,
			PublicKey: certinfo.DescribePublicKey(issuer), SignatureAlgorithm: certinfo.SignatureAlgorithmName(issuer),
			Issuer: certinfo.DistinguishedName(issuer.Issuer), SerialNumber: issuer.SerialNumber.Text(16),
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
//
// A CA can have two certificates for one key: its root, and one signed by an
// older CA (cross-signed), which servers send for the sake of clients that do
// not know the root yet. The root is preferred, as programs that check a chain
// do: the older CA may be gone from the machine, and the chain would look
// incomplete.
func findIssuer(c *x509.Certificate, pool []*x509.Certificate) *x509.Certificate {
	var signed, byName *x509.Certificate
	for _, candidate := range pool {
		if !bytes.Equal(candidate.RawSubject, c.RawIssuer) || candidate.Equal(c) {
			continue
		}
		if len(c.AuthorityKeyId) > 0 && len(candidate.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, candidate.SubjectKeyId) {
			continue
		}
		if c.CheckSignatureFrom(candidate) == nil {
			if IsSelfSigned(candidate) {
				return candidate
			}
			if signed == nil {
				signed = candidate
			}
		}
		if byName == nil || IsSelfSigned(candidate) && !IsSelfSigned(byName) {
			byName = candidate
		}
	}
	if signed != nil {
		return signed
	}
	return byName
}

// IsSelfSigned says (exported for the disk search's certificate files) whether
// a certificate is its own issuer, by name and key identifier (a root, or a server certificate that signs itself).
func IsSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	return len(c.AuthorityKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId)
}

// useNames are the extended key usages Go knows, in words.
var useNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "any use",
	x509.ExtKeyUsageServerAuth:                     "server authentication",
	x509.ExtKeyUsageClientAuth:                     "client authentication",
	x509.ExtKeyUsageCodeSigning:                    "code signing",
	x509.ExtKeyUsageEmailProtection:                "email protection",
	x509.ExtKeyUsageIPSECEndSystem:                 "IPsec end system",
	x509.ExtKeyUsageIPSECTunnel:                    "IPsec tunnel",
	x509.ExtKeyUsageIPSECUser:                      "IPsec user",
	x509.ExtKeyUsageTimeStamping:                   "time stamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSP signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "Microsoft server gated cryptography",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "Netscape server gated cryptography",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "Microsoft commercial code signing",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "Microsoft kernel code signing",
}

// useNamesByOID are others that machines' own certificates have, which Go
// gives only as numbers.
var useNamesByOID = map[string]string{
	"1.3.6.1.4.1.311.67.1.1": "BitLocker drive encryption",
	"1.3.6.1.4.1.311.67.1.2": "BitLocker data recovery agent",
	"1.3.6.1.4.1.311.54.1.2": "remote desktop",
	"1.3.6.1.4.1.311.20.2.2": "smart card logon",
	"1.3.6.1.5.2.3.4":        "Kerberos client authentication",
	"1.3.6.1.5.2.3.5":        "Kerberos domain controller",
	"1.3.6.1.5.5.7.3.17":     "IPsec IKE",
}

// certificateUses names a certificate's extended key usages. One without a
// name keeps its number.
func certificateUses(c *x509.Certificate) []string {
	uses := []string{}
	for _, usage := range c.ExtKeyUsage {
		if name, known := useNames[usage]; known {
			uses = append(uses, name)
		} else {
			uses = append(uses, fmt.Sprintf("usage %d", usage))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		if name, known := useNamesByOID[oid.String()]; known {
			uses = append(uses, name)
		} else {
			uses = append(uses, oid.String())
		}
	}
	return uses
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
