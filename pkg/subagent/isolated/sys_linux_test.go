//go:build linux

package isolated

import "testing"

func verifyUnixSockFilters(t *testing.T, prog []BPFFilter) {
	t.Helper()
	unixFilters := ToUnixSockFilters(prog)
	if len(unixFilters) != len(prog) {
		t.Fatalf("ToUnixSockFilters length mismatch")
	}
}
