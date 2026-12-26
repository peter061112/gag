//go:build !unix

package audit

func openNoFollowFlag() int {
	return 0
}
