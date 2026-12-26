//go:build !unix && !windows

package local

import "os"

func flockFile(_ *os.File, _ bool) error { return nil }
func unflockFile(_ *os.File) error       { return nil }
