package truststore

// The trust stores of images and containers: the list that its distribution made in each,
// and the CAs that somebody added there. What a program in a container trusts is that list,
// whatever this machine's own is.
//
// That is the system's store (systemStores). An OpenSSL in a distribution's image uses the
// same list under another name. Some programs carry a list of their own instead (carried):
// Python's certifi, Node.js, and files with a name that such lists have. A Java's own list in
// a container is read with this machine's.
//
// Most images have nearly the same hundred and more roots. A root is described once, and
// each list has fingerprints only.
//
// These lists are for the report. What is checked against the trusted roots elsewhere
// (Pool) goes by this machine's own.

import (
	"crypto/sha256"
	"crypto/x509"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Started = Collector{}

// StartSettings asks for none: MarkStarted is for the running containers.
func (Collector) StartSettings() []processreport.StartSetting { return nil }

// MarkStarted reads the trust stores of the images and stopped containers, and then those
// of the running containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil
	}
	reader := newContainerReader(report)
	reader.images("/")
	for _, container := range started.Containers {
		reader.running(container)
	}
	reader.markChanged()
	return nil
}

// containerReader reads the stores into a report.
type containerReader struct {
	report *hostreport.Report
	known  map[string]bool // the roots described in the report, by fingerprint
	// lists are the files read so far by what is in them, as many are the same.
	lists map[[sha256.Size]byte][]*rootInList
	// certificates are those of the roots, by fingerprint.
	certificates map[string]*x509.Certificate
	// withList are the containers whose image has a list, by the folder of their own files.
	// What is in such a container's list and not in the image's was put there.
	withList map[string]bool
	changed  map[int]bool // the stores in the report that are of such a container
}

// rootInList is a certificate of a list that is parsed.
type rootInList struct {
	certificate *x509.Certificate
	root        trustreport.Root
	expired     bool
	selfSigned  bool
}

func newContainerReader(report *hostreport.Report) *containerReader {
	reader := &containerReader{report: report, known: map[string]bool{}, lists: map[[sha256.Size]byte][]*rootInList{},
		certificates: map[string]*x509.Certificate{}, withList: map[string]bool{}, changed: map[int]bool{}}
	for _, store := range report.TrustStores {
		for _, root := range store.Roots {
			reader.known[root.SHA256Fingerprint] = true
		}
	}
	for _, root := range report.ContainerRoots { // when it is read in two goes
		reader.known[root.SHA256Fingerprint] = true
	}
	return reader
}

// carried reads the lists that programs in images and containers carry for themselves, which
// the disk search found: files of certificates, and Node.js programs, which have theirs
// inside. Which images have each follows from its place.
func (r *containerReader) carried(root string, bundles, nodes []string) {
	add := func(path string, data []byte, parse func([]byte) []*x509.Certificate) {
		list := r.list(data, parse)
		if len(list) < minBundle {
			return
		}
		store := r.store(list)
		store.Path, store.CarriedByProgram = path, true
		r.report.ContainerTrustStores = append(r.report.ContainerTrustStores, store)
	}
	for _, path := range bundles {
		data, err := regularfile.Read(filepath.Join(root, path))
		if err != nil {
			r.report.Problems = append(r.report.Problems, "could not read the trust store "+path+": "+err.Error())
			continue
		}
		add(path, data, inFile)
	}
	for _, path := range nodes {
		if data, err := regularfile.ReadLimit(filepath.Join(root, path), regularfile.MaxProgram); err == nil {
			add(path, data, parseEmbeddedCertificates)
		}
	}
}

// inFile gives the certificates in a file of them.
func inFile(data []byte) []*x509.Certificate {
	certificates, _ := certread.ParseCertificates(data)
	return certificates
}

// images reads the store of every image and of every container that has one of its own.
// Images made from one another mostly share the file, which is read once: which images have
// it follows from its place (hostreport.ContainerImage). root is "/" except in tests.
func (r *containerReader) images(root string) {
	at := map[string]int{} // by the file's place on the machine
	for _, image := range containers.Read(root).Images {
		view := image.View(root)
		if image.Container && len(image.Below) > 0 && hasList(containers.Image{Layers: image.Below}.View(root)) {
			r.withList[image.Layers[0]] = true
		}
		for _, name := range storeNames() {
			_, place := view.Leads(name)
			file := containers.OnMachine(root, place)
			if file == "" {
				continue
			}
			container := ""
			if image.Container {
				switch top := containerpaths.Top(file); {
				case slices.Contains(image.Layers, top): // its own file, which is known by its place
				case slices.Contains(image.Below, top) || len(image.Below) == 0 && top != "":
					continue // its image's
				default: // mounted there
					container = image.ContainerName()
				}
			}
			key := container + "|" + file
			if i, read := at[key]; read {
				r.markAdded(&r.report.ContainerTrustStores[i], view)
				break
			}
			store, ok := r.read(place, container+containers.OnMachine(root, place))
			if !ok {
				continue
			}
			store.Path, store.Container = file, container
			if container != "" {
				store.Path = name
			}
			r.markAdded(&store, view)
			at[key] = len(r.report.ContainerTrustStores)
			r.changed[at[key]] = image.Container && r.withList[image.Layers[0]]
			r.report.ContainerTrustStores = append(r.report.ContainerTrustStores, store)
			break // the first name that has a list: the others are of other distributions
		}
	}
}

// running reads the store of a running container as it is there, and adds it if it is not
// one that is in the report already.
func (r *containerReader) running(container subject.StartedContainer) {
	view := containers.Rooted(container.Root)
	for _, name := range storeNames() {
		inside, place := view.Leads(name)
		if place == "" {
			continue
		}
		if slices.ContainsFunc(r.report.ContainerTrustStores, func(known trustreport.InContainers) bool {
			return known.Container == "" && !known.CarriedByProgram && container.Is(inside, known.Path)
		}) {
			return
		}
		store, ok := r.read(place, container.Name+": "+name)
		if !ok {
			continue
		}
		store.Path, store.Container = name, container.Name
		r.markAdded(&store, view)
		// What the container wrote itself, or was mounted there when it was started, may have
		// something else mounted over it now.
		if i := slices.IndexFunc(r.report.ContainerTrustStores, func(known trustreport.InContainers) bool {
			return !known.CarriedByProgram && (known.Container == container.Name || container.Layer != "" && containerpaths.Top(known.Path) == container.Layer)
		}); i >= 0 {
			if !slices.Equal(r.report.ContainerTrustStores[i].Roots, store.Roots) {
				r.report.ContainerTrustStores[i] = store
			}
			return
		}
		r.changed[len(r.report.ContainerTrustStores)] = r.withList[container.Layer]
		r.report.ContainerTrustStores = append(r.report.ContainerTrustStores, store)
		return
	}
}

// hasList says whether a view has a system's store.
func hasList(view *containers.View) bool {
	return slices.ContainsFunc(storeNames(), func(name string) bool {
		_, place := view.Leads(name)
		return place != ""
	})
}

// markChanged marks the roots that were put into a container's list itself, or into one
// that is mounted over it, and not into the folder that is meant for it. They are those that
// neither an image nor this machine has from its distribution: a list that is mounted is
// often another distribution's, with the same public roots.
//
// The same done to an image cannot be told: a later version of the distribution's list has
// more roots too.
func (r *containerReader) markChanged() {
	public := map[string]bool{}
	for _, store := range r.report.TrustStores {
		for _, root := range store.Roots {
			if root.Source == trustreport.SourceDistribution {
				public[root.SHA256Fingerprint] = true
			}
		}
	}
	for i, store := range r.report.ContainerTrustStores {
		for _, fingerprint := range store.Roots {
			if !r.changed[i] && !isAdded(store, fingerprint) {
				public[fingerprint] = true
			}
		}
	}
	for i := range r.report.ContainerTrustStores {
		store := &r.report.ContainerTrustStores[i]
		if !r.changed[i] {
			continue
		}
		list := strings.TrimPrefix(store.Path, containerpaths.Top(store.Path))
		for _, fingerprint := range store.Roots {
			if !public[fingerprint] {
				r.add(store, r.certificates[fingerprint], fingerprint, list)
			}
		}
	}
}

// isAdded says whether a root of a store is one that was added.
func isAdded(store trustreport.InContainers, fingerprint string) bool {
	return slices.ContainsFunc(store.AddedLocally, func(a trustreport.AddedRoot) bool { return a.SHA256Fingerprint == fingerprint })
}

// add notes that a root of a store was added from a file. It is in no public list, and is
// described in full.
func (r *containerReader) add(store *trustreport.InContainers, certificate *x509.Certificate, fingerprint, file string) {
	if isAdded(*store, fingerprint) {
		return
	}
	store.AddedLocally = append(store.AddedLocally, trustreport.AddedRoot{SHA256Fingerprint: fingerprint, AddedFrom: file})
	i := slices.IndexFunc(r.report.ContainerRoots, func(root trustreport.Root) bool { return root.SHA256Fingerprint == fingerprint })
	if i >= 0 && certificate != nil {
		r.report.ContainerRoots[i] = describeRoot(certificate, trustreport.SourceAddedLocally, file)
	}
}

// storeNames are the names that the system's own store has in each family.
func storeNames() []string {
	names := []string{}
	for _, store := range systemStores {
		names = append(names, store.path)
	}
	return names
}

// read reads one list. ok is false if it is not there or has no certificate. what names it
// where it cannot be read.
func (r *containerReader) read(place, what string) (store trustreport.InContainers, ok bool) {
	data, err := regularfile.Read(place)
	if err != nil {
		r.report.Problems = append(r.report.Problems, "could not read the trust store "+what+": "+err.Error())
		return store, false
	}
	list := r.list(data, inFile)
	return r.store(list), len(list) > 0
}

// list gives the certificates that data holds, which are parsed once.
func (r *containerReader) list(data []byte, parse func([]byte) []*x509.Certificate) []*rootInList {
	key := sha256.Sum256(data)
	list, parsed := r.lists[key]
	if !parsed {
		list = parseList(parse(data), r.report.ScanStarted)
		r.lists[key] = list
	}
	return list
}

// store gives the trust store that a list makes, and describes its roots in the report.
func (r *containerReader) store(list []*rootInList) trustreport.InContainers {
	store := trustreport.InContainers{Roots: []string{}, AddedLocally: []trustreport.AddedRoot{}}
	for _, one := range list {
		switch {
		case !one.selfSigned:
			store.NotSelfSignedLeftOut++
		case one.expired:
			store.ExpiredLeftOut++
		default:
			store.Roots = append(store.Roots, one.root.SHA256Fingerprint)
			r.certificates[one.root.SHA256Fingerprint] = one.certificate
			r.describe(one.root)
		}
	}
	return store
}

// describe adds a root to the report, unless a store that has it is there already.
func (r *containerReader) describe(root trustreport.Root) {
	if !r.known[root.SHA256Fingerprint] {
		r.known[root.SHA256Fingerprint] = true
		r.report.ContainerRoots = append(r.report.ContainerRoots, root)
	}
}

// parseList describes a list of certificates, each once.
func parseList(certificates []*x509.Certificate, now time.Time) []*rootInList {
	list := []*rootInList{}
	for _, certificate := range unique(certificates) {
		list = append(list, &rootInList{certificate: certificate, root: describeRoot(certificate, trustreport.SourceDistribution, ""),
			expired: now.After(certificate.NotAfter), selfSigned: IsSelfSigned(certificate)})
	}
	return list
}

// markAdded notes which roots of a store were added locally, from the folders for that in
// the image or container.
func (r *containerReader) markAdded(store *trustreport.InContainers, view *containers.View) {
	for _, folder := range localFolders {
		for _, file := range filesIn(view, folder, folder.path, 0) {
			data, err := regularfile.Read(view.Locate(file))
			if err != nil {
				continue
			}
			certificates, _ := certread.ParseCertificates(data)
			for _, certificate := range certificates {
				fingerprint := certread.Fingerprint(certificate)
				if slices.Contains(store.Roots, fingerprint) { // else it is not taken in yet
					r.add(store, certificate, fingerprint, file)
				}
			}
		}
	}
}

// maxDepth is how many folders deep filesIn looks.
const maxDepth = 8

// filesIn lists the files of a folder in a view, and of the folders in it unless it is to
// be read alone.
func filesIn(view *containers.View, f folder, at string, depth int) []string {
	files := []string{}
	names, err := view.Names(at)
	if err != nil || depth > maxDepth {
		return files
	}
	for _, name := range names {
		if slices.Contains(f.skip, name) {
			continue
		}
		full := path.Join(at, name)
		info, err := regularfile.Stat(view.Locate(full))
		switch {
		case err != nil:
		case !info.IsDir():
			files = append(files, full)
		case !f.topOnly:
			files = append(files, filesIn(view, f, full, depth+1)...)
		}
	}
	return files
}
