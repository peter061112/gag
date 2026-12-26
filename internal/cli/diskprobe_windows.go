//go:build windows

package cli

import "golang.org/x/sys/windows"

func defaultDiskProbe(path string) (DiskStat, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return DiskStat{Path: path}, err
	}
	var freeAvail, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(pathPtr, &freeAvail, &totalBytes, &totalFree); err != nil {
		return DiskStat{Path: path}, err
	}
	usedPct := 0.0
	if totalBytes > 0 {
		usedPct = float64(totalBytes-freeAvail) * 100.0 / float64(totalBytes)
	}
	return DiskStat{
		Path:        path,
		FreeBytes:   freeAvail,
		TotalBytes:  totalBytes,
		UsedPercent: usedPct,
	}, nil
}
