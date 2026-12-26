//go:build !unix && !windows

package cli

import "errors"

func defaultDiskProbe(path string) (DiskStat, error) {
	return DiskStat{Path: path}, errors.New("disk probe unsupported on this platform")
}
