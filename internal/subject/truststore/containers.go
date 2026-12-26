package truststore

// The trust stores of images and containers. They are judged, drawn and exported with the
// machine's own: each different list is a store named after the images that have it.

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Paths are the files in images and in containers' own folders: the scan says which image
// each is in, and whether a layer above hides it (subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, store := range report.ContainerTrustStores {
		if store.Container == "" {
			paths = append(paths, store.Path)
		}
	}
	return paths
}

// containerStore is one list, and the images and containers with it.
type containerStore struct {
	names []string
	store trustreport.InContainers
}

// containerStores gives each different list once. A file in no image that is still there
// is left out.
func containerStores(report *hostreport.Report) []containerStore {
	stores := []containerStore{}
	for _, store := range report.ContainerTrustStores {
		names := namesOf(report, store)
		if len(names) == 0 {
			continue
		}
		at := slices.IndexFunc(stores, func(known containerStore) bool {
			return carriedBy(known.store) == carriedBy(store) && slices.Equal(known.store.Roots, store.Roots) && slices.Equal(known.store.AddedLocally, store.AddedLocally) &&
				known.store.ExpiredLeftOut == store.ExpiredLeftOut && known.store.NotSelfSignedLeftOut == store.NotSelfSignedLeftOut
		})
		if at < 0 {
			at, stores = len(stores), append(stores, containerStore{store: store})
		}
		for _, name := range names {
			if !slices.Contains(stores[at].names, name) {
				stores[at].names = append(stores[at].names, name)
			}
		}
	}
	for _, store := range stores {
		containerpaths.SortNames(store.names)
	}
	return stores
}

// namesOf names the images that have a file, or the container that it is of.
func namesOf(report *hostreport.Report, store trustreport.InContainers) []string {
	if store.Container != "" {
		return []string{store.Container}
	}
	names := []string{}
	if report.ReadinessFacts == nil {
		return names
	}
	for _, image := range report.ReadinessFacts.Images {
		if image.Holds(store.Path) {
			names = append(names, image.Name)
		}
	}
	return names
}

// allStores gives the machine's stores, and those of images and containers in the same
// form: Path is then the names of the images, a few at most.
func allStores(report *hostreport.Report) []trustreport.Store {
	stores := slices.Clone(report.TrustStores)
	if len(report.ContainerTrustStores) == 0 {
		return stores
	}
	described := map[string]trustreport.Root{}
	for _, store := range report.TrustStores {
		for _, root := range store.Roots {
			described[root.SHA256Fingerprint] = root
		}
	}
	for _, root := range report.ContainerRoots { // these last, as they say more
		described[root.SHA256Fingerprint] = root
	}
	for _, in := range containerStores(report) {
		added := map[string]string{}
		for _, a := range in.store.AddedLocally {
			added[a.SHA256Fingerprint] = a.AddedFrom
		}
		where := containerpaths.ListNames(slices.Clone(in.names))
		if by := carriedBy(in.store); by != "" {
			where = by + " in " + where
		}
		store := trustreport.Store{Path: where, Kind: trustreport.StoreSystem, AddedLocally: len(added),
			ExpiredLeftOut: in.store.ExpiredLeftOut, NotSelfSignedLeftOut: in.store.NotSelfSignedLeftOut}
		if in.store.CarriedByProgram {
			store.Kind = trustreport.StoreApplication
		}
		for _, fingerprint := range in.store.Roots {
			root, known := described[fingerprint]
			if !known {
				continue
			}
			// Who added it, and what else this machine says of it, is another matter there.
			root.Source, root.AddedFrom, root.NotInSystemStore = trustreport.SourceDistribution, "", false
			if file, is := added[fingerprint]; is {
				root.Source, root.AddedFrom = trustreport.SourceAddedLocally, file
			}
			store.Roots = append(store.Roots, root)
		}
		stores = append(stores, store)
	}
	return stores
}

// carriedBy says whose list it is, for one that a program carries: "" for the system's. One
// that is not known goes by its name in the container.
func carriedBy(store trustreport.InContainers) string {
	inside := strings.TrimPrefix(store.Path, containerpaths.Top(store.Path))
	switch {
	case !store.CarriedByProgram:
		return ""
	case strings.Contains(inside, "/pip/_vendor/certifi/"):
		return "pip's own list"
	case strings.Contains(inside, "/certifi/"):
		return "Python's certifi package"
	case strings.HasSuffix(inside, "/roots.pem") && strings.Contains(inside, "/grpc"):
		return "gRPC's own list"
	case path.Base(inside) == "node":
		return "Node.js's own list"
	}
	return inside
}

// drawContainers writes the table of the stores in images and containers. stores are those
// of allStores after the machine's own.
func drawContainers(stores []trustreport.Store, d subject.Drawing) {
	if len(stores) == 0 {
		return
	}
	d.Gap()
	d.Label(2, "In images and containers:")
	d.NoteAt(4, "A program in a container trusts the container's own list, whatever this machine's is.")
	rows := [][]string{{"ROOTS", "IGNORED", "IN"}} // the long one last
	for _, store := range stores {
		rows = append(rows, []string{rootsText(store), leftOutText(store), store.Path})
	}
	d.HeadedTable(4, rows)
}

// rootsText is the ROOTS cell of a store.
func rootsText(store trustreport.Store) string {
	text := fmt.Sprintf("%d", len(store.Roots))
	if store.AddedLocally > 0 {
		text += fmt.Sprintf(" (%d added locally)", store.AddedLocally)
	}
	return text
}

// leftOutText is the IGNORED cell of a store.
func leftOutText(store trustreport.Store) string {
	leftOut := []string{}
	if store.ExpiredLeftOut > 0 {
		leftOut = append(leftOut, fmt.Sprintf("%d expired", store.ExpiredLeftOut))
	}
	if store.NotSelfSignedLeftOut > 0 {
		leftOut = append(leftOut, fmt.Sprintf("%d not roots", store.NotSelfSignedLeftOut))
	}
	return strings.Join(leftOut, ", ")
}
