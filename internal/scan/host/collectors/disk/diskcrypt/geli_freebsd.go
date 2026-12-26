package diskcrypt

import (
	"os"

	"golang.org/x/sys/unix"
)

// ReadGELI finds this machine's GELI volumes.
func ReadGELI() (Result, error) {
	text, err := unix.Sysctl("kern.geom.confxml")
	if err != nil {
		return Result{}, err
	}
	return readGELI([]byte(text), func(provider geomProvider) ([]byte, error) {
		// A disk is read by whole sectors.
		if provider.SectorSize < 512 || provider.SectorSize > 1<<20 || provider.Size < provider.SectorSize {
			return nil, os.ErrInvalid
		}
		device, err := os.Open("/dev/" + provider.Name)
		if err != nil {
			return nil, err
		}
		defer device.Close()
		sector := make([]byte, provider.SectorSize)
		_, err = device.ReadAt(sector, provider.Size-provider.SectorSize)
		return sector, err
	})
}
