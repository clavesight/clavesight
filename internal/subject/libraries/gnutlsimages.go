package libraries

// The answer of a GnuTLS in images and containers. It offers post-quantum key exchange
// only where a setting asks for it, and each image has its own settings file, or none
// (gnutlsreport.InContainers). Images made from one another share the library, so it can
// have one answer in this image and another in that one.
//
// Where they differ the library counts by the worst, with the answer of each image beside
// it (PQPart.InImages). A container whose own file leaves out what its image's asks for is
// a part of its own.
//
// An image with a crypto policy goes by that: see containerpolicy.go.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// inSystemFolder says whether a library in an image is the distribution's own, told by its
// folder: /usr/lib64, or Debian's /usr/lib/x86_64-linux-gnu. One elsewhere came with a
// program, and was built to look for its settings in a place that is not known.
func inSystemFolder(library softwarereport.Library) bool {
	top := containerpaths.Top(library.Path)
	if top == "" {
		return false
	}
	folder := path.Dir(strings.TrimPrefix(library.Path, top))
	if strings.Contains(path.Base(folder), "-linux-") {
		folder = path.Dir(folder)
	}
	return slices.Contains([]string{"/usr/lib64", "/lib64", "/usr/lib", "/lib", "/usr/local/lib"}, folder)
}

// gnuTLSInImage gives the answer of a GnuTLS, which has ML-KEM, in the image with these
// layers, by the image's settings file.
func gnuTLSInImage(report *hostreport.Report, library softwarereport.Library, layers []string) hostreport.AnswerInImage {
	part := subject.StackPart{}
	if report.ContainerGnuTLSConfigs == nil || !inSystemFolder(library) { // nil: not looked for
		part.NotKnown(gnuTLSUnasked)
	} else {
		i := slices.IndexFunc(report.ContainerGnuTLSConfigs, func(c gnutlsreport.InContainers) bool {
			return slices.ContainsFunc(c.Images, func(image []string) bool { return slices.Equal(image, layers) })
		})
		var config *gnutlsreport.Config
		if i >= 0 {
			c := report.ContainerGnuTLSConfigs[i]
			config = &gnutlsreport.Config{Path: strings.TrimPrefix(c.Path, containerpaths.Top(c.Path)), Read: c.Read, Settings: c.Settings, SystemDefault: c.SystemDefault}
		}
		gnuTLSByItsFile(config, &part)
	}
	return hostreport.AnswerInImage{Layers: layers, PostQuantum: part.PostQuantum, Why: part.Why, RestsOn: part.RestsOn}
}

// gnuTLSInImages gives a part the answer of a GnuTLS in all the images that hold it, for
// those that no crypto policy speaks for.
func gnuTLSInImages(report *hostreport.Report, library softwarereport.Library, part *subject.StackPart) {
	answers := []hostreport.AnswerInImage{}
	if len(imagePolicies(report, library)) > 0 {
		answers = answersInImages(report, library, "supports ML-KEM")
	} else if report.ReadinessFacts != nil {
		for _, image := range report.ReadinessFacts.Images {
			if !image.Container && holds(image, library.Path) {
				answers = append(answers, gnuTLSInImage(report, library, image.Layers))
			}
		}
	}
	having := func(answer string) int {
		return slices.IndexFunc(answers, func(a hostreport.AnswerInImage) bool { return a.PostQuantum == answer })
	}
	no, unknown, yes := having(hostreport.ReadyNo), having(hostreport.ReadyUnknown), having(hostreport.ReadyYes)
	switch {
	case no >= 0 && (unknown >= 0 || yes >= 0):
		part.NotReadyBySettings("has ML-KEM, but offers it only when a setting asks for it, and in some of the images that have it none does")
		part.InImages = answers
	case no >= 0:
		part.NotReadyBySettings(answers[no].Why)
	case yes >= 0 && unknown < 0:
		part.Ready(answers[yes].Why)
		part.RestsOn = answers[yes].RestsOn
	case yes >= 0:
		part.NotKnown(answers[unknown].Why)
		part.InImages = answers
	case unknown >= 0:
		part.NotKnown(answers[unknown].Why)
	default: // in no image that is known
		part.NotKnown(gnuTLSUnasked)
	}
	if part.PostQuantum != hostreport.ReadyNo {
		return
	}
	// An image that asks for nothing is often run with a file mounted that does.
	asking := []string{}
	for _, c := range report.ContainerGnuTLSConfigs {
		if c.Container != "" && c.Read && !c.SystemDefault && slices.Contains(c.Libraries, library.Path) && gnutlsrules.File(c.Settings, false).Offers {
			asking = append(asking, c.Container)
		}
	}
	if len(asking) > 0 {
		part.Why += " (the file in " + strings.Join(asking, ", ") + " asks for it)"
	}
}

// containerGnuTLSParts gives a part for each container whose own settings file leaves
// post-quantum key exchange out, where its image's does not.
func containerGnuTLSParts(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.ContainerGnuTLSConfigs {
		// One with a crypto policy goes by that (containerPolicyParts).
		if c.Container == "" || !c.Read || c.SystemDefault || gnutlsrules.File(c.Settings, false).Offers {
			continue
		}
		able := slices.ContainsFunc(report.Libraries, func(library softwarereport.Library) bool {
			if !slices.Contains(c.Libraries, library.Path) || !slices.Contains(library.Capabilities, catalogue.MLKEM) || !inSystemFolder(library) {
				return false
			}
			part := subject.StackPart{}
			gnuTLSInImages(report, library, &part)
			return part.PostQuantum != hostreport.ReadyNo || len(part.InImages) > 0
		})
		if able {
			parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "GnuTLS settings", What: "GnuTLS settings in " + c.Container, Path: c.Path, Item: c.Container,
				PostQuantum: hostreport.ReadyNo, Why: gnutlsrules.File(c.Settings, false).Reason()})
		}
	}
	return subject.OfKind(hostreport.KindSetting, subject.Settings(parts))
}
