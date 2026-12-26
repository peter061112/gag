//go:build !linux

package isolated

import "testing"

func verifyUnixSockFilters(_ *testing.T, _ []BPFFilter) {}
