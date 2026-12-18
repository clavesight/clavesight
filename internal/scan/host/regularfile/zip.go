package regularfile

import (
	"archive/zip"
	"os"
)

// Zip is an open zip archive (a .jar, for one).
type Zip struct {
	*zip.Reader
	file *os.File
}

// OpenZip is zip.OpenReader for a file opened with Open.
func OpenZip(path string) (*Zip, error) {
	file, err := Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	var reader *zip.Reader
	if err == nil {
		reader, err = zip.NewReader(file, info.Size())
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return &Zip{Reader: reader, file: file}, nil
}

// Close closes the archive's file.
func (z *Zip) Close() error {
	return z.file.Close()
}
