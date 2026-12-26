//go:build !unix

package config

func statDevIno(_ string) (devIno, bool) {
	return devIno{}, false
}
