package certificates

// Linux and FreeBSD keep a machine's own certificates in plain files. The
// usual places are read (no search of applications' own folders):
//
//   - /etc/pki/tls/certs (Red Hat family), /etc/ssl/certs (Debian and
//     Ubuntu, and FreeBSD's openssl), /usr/local/etc/ssl and
//     /usr/local/etc/ssl/certs (FreeBSD): the files directly in them;
//   - /etc/letsencrypt/live and /usr/local/etc/letsencrypt/live: the files
//     in each certificate's own folder.
//
// Of the certificates found, those that are not CAs are the machine's own,
// and so are those marked as CAs whose private key is kept next to them
// (a self-signed server certificate is often marked so). Other CA
// certificates are not listed (the trust stores cover them) but, with the
// system's trusted CAs, they are the pool the issuers are found in. A file
// holding many certificates is a CA bundle, and is left alone.
//
// Where the private key is cannot be told from a provider here: all that is
// looked for is a key file next to the certificate, by the usual names. Its
// existence is checked with a stat call. The key file is never opened.

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// More Key... words, for certificate files.
const (
	KeyFile    = "key file next to it"
	KeyMissing = "no key file found next to it"
	KeyUnknown = "not checked (the key folder cannot be read: run as root)"

	// For certificates found through a service's configuration.
	KeyNotNamed = "not named in the configuration, and not in the certificate file"
)

// certFolder is a folder of certificates, and where its keys may be.
type certFolder struct {
	path string
	// inSubfolders: the certificates are in a folder of their own for each
	// (Let's Encrypt's live/<name>/), not directly in path.
	inSubfolders bool
	// keyFolders are other folders the keys of these certificates may be in.
	keyFolders []string
}

var certFolders = []certFolder{
	{path: "/etc/pki/tls/certs", keyFolders: []string{"/etc/pki/tls/private"}},
	{path: "/etc/ssl/certs", keyFolders: []string{"/etc/ssl/private"}},
	{path: "/usr/local/etc/ssl", keyFolders: []string{"/usr/local/etc/ssl/private"}},
	{path: "/usr/local/etc/ssl/certs", keyFolders: []string{"/usr/local/etc/ssl/private"}},
	{path: "/etc/letsencrypt/live", inSubfolders: true},
	{path: "/usr/local/etc/letsencrypt/live", inSubfolders: true},

	// A Kubernetes node's own certificates: the cluster's CA and the API
	// server's, etcd's and the kubelet's (kubeadm, k3s, RKE2, MicroK8s). The
	// CA's key is usually kept beside it on a control-plane node. A kubelet's
	// "kubelet-client-current.pem" holds its key too.
	{path: "/etc/kubernetes/pki"},
	{path: "/etc/kubernetes/pki/etcd"},
	{path: "/var/lib/kubelet/pki"},
	{path: "/var/lib/rancher/k3s/server/tls"},
	{path: "/var/lib/rancher/k3s/server/tls/etcd"},
	{path: "/var/lib/rancher/k3s/agent"},
	{path: "/var/lib/rancher/rke2/server/tls"},
	{path: "/var/lib/rancher/rke2/server/tls/etcd"},
	{path: "/var/lib/rancher/rke2/agent"},
	{path: "/var/snap/microk8s/current/certs"},
}

// certificateExtensions are the file names read. (OpenSSL's hash-named
// links, such as 1a2b3c4d.0, point at CA certificates already known.)
var certificateExtensions = []string{".pem", ".crt", ".cer", ".cert"}

const (
	// bundleSize: a file with more certificates than this is a CA bundle.
	bundleSize = 20
	// maxFile is the largest file read, and maxFilesPerFolder the most
	// files looked at in one folder: a file or folder far beyond the usual
	// is not a certificate store.
	maxFile           = 1 << 20
	maxFilesPerFolder = 5000
)

// ReadFiles reads the machine's own certificates from the usual files, under
// root ("" or "/" for this machine, or the root of a mounted disk image).
// trusted are the CAs the system trusts, which join the issuers found.
func ReadFiles(root string, trusted []*x509.Certificate) *Result {
	result := &Result{Pool: append([]*x509.Certificate{}, trusted...)}
	seen := map[string]bool{}
	position := map[string]int{} // fingerprint -> its place in result.Certificates
	for _, folder := range certFolders {
		for _, file := range filesIn(root, folder) {
			data, err := rootfs.ReadFile(root, file, maxFile)
			if err != nil {
				if !os.IsNotExist(err) {
					result.addProblem("could not read " + file + ": " + err.Error())
				}
				continue
			}
			found, bad := certread.ParseCertificates(data)
			if bad > 0 {
				result.addProblem("a certificate in " + file + " could not be read")
			}
			if len(found) > bundleSize {
				continue // a CA bundle
			}
			for _, certificate := range found {
				key, keyFile := findKeyFile(root, file, folder)
				if key != KeyFile && bytes.Contains(data, []byte("PRIVATE KEY-----")) {
					key, keyFile = KeyFile, file // the key is in the same file
				}
				if certificate.IsCA {
					result.Pool = append(result.Pool, certificate)
					// A certificate marked as a CA is still the machine's own
					// if its key is kept next to it: many self-signed server
					// certificates are marked so (openssl req -x509 does it
					// by default), where a CA's key is kept elsewhere.
					// (In a chain file the key belongs to the first certificate,
					// not to the CAs after it.)
					if key != KeyFile || len(found) != 1 {
						continue
					}
				}
				fingerprint := certread.Fingerprint(certificate)
				if seen[fingerprint] {
					// The same certificate under another name (links,
					// fullchain.pem and cert.pem). The copy with the key
					// beside it is the one listed, wherever it comes.
					if own := &result.Certificates[position[fingerprint]]; own.Key != KeyFile && key == KeyFile {
						own.Store, own.Key, own.Provider = file, key, keyFile
					}
					continue
				}
				seen[fingerprint] = true
				position[fingerprint] = len(result.Certificates)
				own := Own{Store: file, Owner: "machine", Certificate: certificate, Thumbprint: certread.SHA1Thumbprint(certificate)}
				own.Key, own.Provider = key, keyFile
				result.Certificates = append(result.Certificates, own)
			}
			// The others in a chain file (fullchain.pem) are issuers, even
			// if they are not marked as CAs.
			for _, certificate := range found {
				if !certificate.IsCA && len(found) > 1 {
					result.Pool = append(result.Pool, certificate)
				}
			}
		}
	}
	result.addServices(root, ReadServices(root), position)
	return result
}

// AddNamed adds the certificates named in the settings files that running services were told
// of when they were started.
func (r *Result) AddNamed(root string, named serviceconf.Named) {
	position := map[string]int{}
	for i, own := range r.Certificates {
		position[certread.Fingerprint(own.Certificate)] = i
	}
	r.addServices(root, readNamed(root, named), position)
}

// addServices reads the certificate files the services name. A certificate
// already found in the usual folders gets the service added; any other is
// added as the machine's own, wherever its file is.
func (r *Result) addServices(root string, uses []ServiceUse, position map[string]int) {
	for _, use := range uses {
		data, err := rootfs.ReadFile(root, use.Certificate, maxFile)
		if err != nil {
			r.addProblem(use.Service + " (" + use.Config + ") names the certificate file " + use.Certificate +
				", which could not be read: " + errorText(err))
			continue
		}
		found, bad := certread.ParseCertificates(data)
		if bad > 0 {
			r.addProblem("a certificate in " + use.Certificate + " could not be read")
		}
		if len(found) == 0 {
			continue
		}
		// The first is the service's own; any after it are the issuers
		// sent with it (or, for a chain file, all are).
		for i, certificate := range found {
			if use.Chain || i > 0 {
				r.Pool = append(r.Pool, certificate)
			}
		}
		if use.Chain {
			continue
		}
		leaf := found[0]
		key, keyFile := serviceKey(root, use, data)
		if key == KeyMissing {
			r.addProblem(use.Service + " (" + use.Config + ") names the key file " + use.Key + ", which does not exist")
		}
		fingerprint := certread.Fingerprint(leaf)
		if i, known := position[fingerprint]; known {
			own := &r.Certificates[i]
			own.Services = addService(own.Services, use)
			if own.Key != KeyFile && key == KeyFile {
				own.Key, own.Provider = key, keyFile
			}
			continue
		}
		position[fingerprint] = len(r.Certificates)
		r.Certificates = append(r.Certificates, Own{
			Store: use.Certificate, Owner: "machine", Certificate: leaf, Thumbprint: certread.SHA1Thumbprint(leaf),
			Key: key, Provider: keyFile, Services: []ServiceUse{use},
		})
	}
}

// addService adds a service's use of a certificate, unless that
// configuration file is already listed.
func addService(list []ServiceUse, use ServiceUse) []ServiceUse {
	for _, existing := range list {
		if existing.Service == use.Service && existing.Config == use.Config {
			return list
		}
	}
	return append(list, use)
}

// serviceKey says where the private key of a certificate named by a
// service is: the key file its configuration names (only checked to exist),
// or else in the certificate file itself (a bundle).
func serviceKey(root string, use ServiceUse, certificateFile []byte) (location, keyFile string) {
	if use.Key != "" {
		_, err := rootfs.Stat(root, use.Key)
		switch {
		case err == nil:
			return KeyFile, use.Key
		case os.IsPermission(err):
			return KeyUnknown, ""
		}
		return KeyMissing, ""
	}
	if bytes.Contains(certificateFile, []byte("PRIVATE KEY-----")) {
		return KeyFile, use.Certificate
	}
	return KeyNotNamed, ""
}

// errorText is an error without the file name Go puts in it.
func errorText(err error) string {
	if os.IsNotExist(err) {
		return "it does not exist"
	}
	if os.IsPermission(err) {
		return "permission denied (run as root)"
	}
	return err.Error()
}

// filesIn lists the certificate files of a folder, as paths under the
// root, sorted by name.
func filesIn(root string, folder certFolder) []string {
	folders := []string{folder.path}
	if folder.inSubfolders {
		folders = nil
		entries, err := rootfs.ReadDir(root, folder.path)
		if err != nil {
			return nil
		}
		for _, entry := range entries {
			if entry.IsDir() {
				folders = append(folders, filepath.ToSlash(filepath.Join(folder.path, entry.Name())))
			}
		}
	}
	files := []string{}
	for _, dir := range folders {
		entries, err := rootfs.ReadDir(root, dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := strings.ToLower(entry.Name())
			if entry.IsDir() || !slices.ContainsFunc(certificateExtensions, func(ext string) bool { return strings.HasSuffix(name, ext) }) {
				continue
			}
			if folder.inSubfolders && name == "privkey.pem" {
				continue // a key, not a certificate
			}
			files = append(files, filepath.ToSlash(filepath.Join(dir, entry.Name())))
			if len(files) >= maxFilesPerFolder {
				return files
			}
		}
	}
	return files
}

// findKeyFile looks for a key file next to a certificate by the usual
// names: privkey.pem beside it (Let's Encrypt), or <name>.key, <name>-key.pem
// or <name>.pem beside it or in the folder's key folders. It only checks that
// the file exists.
func findKeyFile(root, certificate string, folder certFolder) (location, keyFile string) {
	dir := filepath.ToSlash(filepath.Dir(certificate))
	base := strings.TrimSuffix(filepath.Base(certificate), filepath.Ext(certificate))
	candidates := []string{}
	if folder.inSubfolders {
		candidates = append(candidates, dir+"/privkey.pem")
	}
	for _, where := range append([]string{dir}, folder.keyFolders...) {
		for _, name := range []string{base + ".key", base + "-key.pem"} {
			candidates = append(candidates, where+"/"+name)
		}
	}
	for _, where := range folder.keyFolders { // not beside it: a certificate and a key must not share a name
		candidates = append(candidates, where+"/"+base+".pem")
	}
	unreadable := false
	for _, candidate := range candidates {
		_, err := rootfs.Stat(root, candidate)
		switch {
		case err == nil:
			return KeyFile, candidate
		case os.IsPermission(err):
			unreadable = true
		}
	}
	if unreadable {
		return KeyUnknown, ""
	}
	return KeyMissing, ""
}
