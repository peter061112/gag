//go:build !unix

package resilience

import (
	"errors"
	"os"
)

var errSymlinkNotAllowed = errors.New("symlink not allowed")

func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlinkNotAllowed
	}
	return os.OpenFile(path, flag, perm)
}

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, errSymlinkNotAllowed)
}
