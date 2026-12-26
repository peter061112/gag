//go:build unix

package cli

import "syscall"

func defaultDiskProbe(path string) (DiskStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskStat{Path: path}, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bavail * bsize
	usedPct := 0.0
	if total > 0 {
		usedPct = float64(total-free) * 100.0 / float64(total)
	}
	return DiskStat{
		Path:        path,
		FreeBytes:   free,
		TotalBytes:  total,
		FreeInodes:  st.Ffree,
		TotalInodes: st.Files,
		UsedPercent: usedPct,
	}, nil
}
