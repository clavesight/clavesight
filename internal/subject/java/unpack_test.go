package java

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// repeatedZip builds the kind of file the budget is there for: one piece of
// compressed data, contents, named n times in the zip's directory, as
// "lib/0.jar", "lib/1.jar" and so on. zip.Writer cannot make one, so the
// bytes are written here: a local header and the data, then n directory
// records that all point at it, then the end record.
func repeatedZip(t testing.TB, contents []byte, n int) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(contents)
	w.Close()
	crc := crc32.ChecksumIEEE(contents)

	var out bytes.Buffer
	put := func(values ...any) {
		for _, value := range values {
			binary.Write(&out, binary.LittleEndian, value)
		}
	}
	const deflate, dosDate = uint16(8), uint16(0x21)
	first := "a.jar"
	put(uint32(0x04034b50), uint16(20), uint16(0), deflate, uint16(0), dosDate,
		crc, uint32(compressed.Len()), uint32(len(contents)), uint16(len(first)), uint16(0))
	out.WriteString(first)
	out.Write(compressed.Bytes())

	directoryAt := out.Len()
	for i := 0; i < n; i++ {
		name := "lib/" + strconv.Itoa(i) + ".jar"
		put(uint32(0x02014b50), uint16(20), uint16(20), uint16(0), deflate, uint16(0), dosDate,
			crc, uint32(compressed.Len()), uint32(len(contents)), uint16(len(name)),
			uint16(0), uint16(0), uint16(0), uint16(0), uint32(0), uint32(0)) // the data is at 0
		out.WriteString(name)
	}
	directorySize := out.Len() - directoryAt
	put(uint32(0x06054b50), uint16(0), uint16(0), uint16(n), uint16(n),
		uint32(directorySize), uint32(directoryAt), uint16(0))
	return out.Bytes()
}

// writeArchive saves an archive to a temporary file, as ScanArchive reads
// from disk.
func writeArchive(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestPlantedArchive is the file the security review made: one entry that
// unpacks to 256 MB, named again and again. Unread, it took over a minute
// and hundreds of megabytes; now the first name is already too large for the
// budget and nothing is unpacked.
func TestPlantedArchive(t *testing.T) {
	path := writeArchive(t, "app.jar", repeatedZip(t, make([]byte, 256<<20), 100))
	began := time.Now()
	found, err := ScanArchive(path, path)
	if !errors.Is(err, ErrReadInPart) {
		t.Errorf("error %v, want ErrReadInPart", err)
	}
	if len(found) != 0 {
		t.Errorf("found %v", found)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
}

// TestBudgetAddsUp checks that archives small enough on their own are
// counted together: the same 1 MB archive named 200 times stops once about
// the budget has been unpacked, and what was found before is kept.
func TestBudgetAddsUp(t *testing.T) {
	// A jar of 1 MB: its padding is stored as it is, so the jar is as large
	// unpacked as on disk, but the outer archive compresses it to almost
	// nothing.
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	manifest, _ := w.Create("META-INF/MANIFEST.MF")
	manifest.Write([]byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.87\r\n\r\n"))
	padding, _ := w.CreateHeader(&zip.FileHeader{Name: "padding.bin", Method: zip.Store})
	padding.Write(make([]byte, 1<<20))
	w.Close()
	inner := buffer.Bytes()

	data := repeatedZip(t, inner, 200)
	path := writeArchive(t, "app.jar", data)
	found, err := ScanArchive(path, path)
	if !errors.Is(err, ErrReadInPart) {
		t.Fatalf("error %v, want ErrReadInPart", err)
	}
	budget := unpackFloor + unpackRatio*int64(len(data))
	read := int64(len(found)) * int64(len(inner))
	if len(found) == 0 || read > budget {
		t.Errorf("found %d libraries, %d bytes unpacked, budget %d", len(found), read, budget)
	}
	if found[0].Name != catalogue.BouncyCastle || found[0].Version != "1.87" {
		t.Errorf("first found %+v", found[0])
	}
}

// TestBudgetRead checks where an entry is cut short, and when that counts
// as the budget running out.
func TestBudgetRead(t *testing.T) {
	archive := makeZip(t, map[string][]byte{"ten": []byte("0123456789")})
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	entry := reader.File[0]
	tests := []struct {
		name        string
		left, limit int64
		want        string
		reached     bool
		leftAfter   int64
	}{
		{"whole", 100, 64, "0123456789", false, 90},
		{"exactly what is left", 10, 64, "0123456789", false, 0},
		{"cut by the limit", 100, 4, "0123", false, 95}, // the extra byte that shows more is counted
		{"cut by the budget", 4, 64, "0123", true, 0},
		{"nothing left", 0, 64, "", true, 0},
	}
	for _, test := range tests {
		b := &unpackBudget{left: test.left}
		got := b.read(entry, test.limit)
		if string(got) != test.want || b.reached != test.reached || b.left != test.leftAfter {
			t.Errorf("%s: got %q, reached %v, left %d; want %q, %v, %d",
				test.name, got, b.reached, b.left, test.want, test.reached, test.leftAfter)
		}
	}
	b := &unpackBudget{left: 9}
	if b.fits(entry) || !b.reached {
		t.Error("an entry larger than the budget fits")
	}
}

// TestRealArchiveWithinBudget checks that an archive of the usual shape (a
// web application holding its libraries, compressed as jar tools do) is
// read in full, so the budget leaves ordinary archives alone.
func TestRealArchiveWithinBudget(t *testing.T) {
	library := func(name string) []byte {
		files := map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: " + name + "\r\nBundle-Version: 1.87\r\n\r\n")}
		for i := 0; i < 50; i++ {
			files["org/bouncycastle/"+name+"/C"+strconv.Itoa(i)+".class"] = bytes.Repeat([]byte(name+strconv.Itoa(i)), 400)
		}
		return makeZip(t, files)
	}
	war := makeZip(t, map[string][]byte{
		"WEB-INF/lib/bcprov.jar": library("bcprov"),
		"WEB-INF/lib/bcpkix.jar": library("bcpkix"),
		"WEB-INF/lib/bctls.jar":  library("bctls"),
	})
	path := writeArchive(t, "shop.war", makeZip(t, map[string][]byte{"shop.war": war}))
	found, err := ScanArchive(path, path)
	if err != nil || len(found) != 3 {
		t.Errorf("found %d, error %v", len(found), err)
	}
}

// partFound counts the archives the finder says it could not read.
type partFound struct{ unreadable int }

func (f *partFound) Note(subject.Topic, string) {}
func (f *partFound) Unreadable()                { f.unreadable++ }

// TestRecogniseKeepsWhatWasRead checks that an archive read only in part is
// counted as not read, so the report says the search was not complete, and
// that the libraries found in it before the budget ran out are still listed.
func TestRecogniseKeepsWhatWasRead(t *testing.T) {
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	manifest, _ := w.Create("META-INF/MANIFEST.MF")
	manifest.Write([]byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.87\r\n\r\n"))
	padding, _ := w.CreateHeader(&zip.FileHeader{Name: "padding.bin", Method: zip.Store})
	padding.Write(make([]byte, 1<<20))
	w.Close()
	path := writeArchive(t, "app.jar", repeatedZip(t, buffer.Bytes(), 200))

	report := &hostreport.Report{}
	f := &partFound{}
	taken := LibraryFinder{}.Recognise(report, "/home/someone/app.jar", path, f)
	if taken || f.unreadable != 1 || len(report.JavaLibraries) == 0 {
		t.Errorf("taken %v, unreadable %d, libraries %d", taken, f.unreadable, len(report.JavaLibraries))
	}
}
