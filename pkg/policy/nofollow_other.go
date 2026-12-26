//go:build !unix

package policy

func openNoFollowFlag() int {
	return 0
}
