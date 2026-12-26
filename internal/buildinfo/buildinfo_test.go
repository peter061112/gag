package buildinfo

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestCurrentAndFormatting(t *testing.T) {
	origVersion, origCommit, origBuildDate, origVariant := Version, Commit, BuildDate, Variant
	t.Cleanup(func() {
		Version = origVersion
		Commit = origCommit
		BuildDate = origBuildDate
		Variant = origVariant
	})

	cases := []struct {
		name      string
		version   string
		commit    string
		buildDate string
		variant   string
		want      Info
	}{
		{
			name:      "defaults",
			version:   "0.2.0-dev",
			commit:    "unknown",
			buildDate: "unknown",
			variant:   "full",
			want: Info{
				Version:   "0.2.0-dev",
				Commit:    "unknown",
				BuildDate: "unknown",
				Variant:   "full",
				GoVersion: runtime.Version(),
				GOOS:      runtime.GOOS,
				GOARCH:    runtime.GOARCH,
			},
		},
		{
			name:      "ldflags override",
			version:   "1.2.3",
			commit:    "abcdef123456",
			buildDate: "2026-12-25T00:00:00Z",
			variant:   "noembedui",
			want: Info{
				Version:   "1.2.3",
				Commit:    "abcdef123456",
				BuildDate: "2026-12-25T00:00:00Z",
				Variant:   "noembedui",
				GoVersion: runtime.Version(),
				GOOS:      runtime.GOOS,
				GOARCH:    runtime.GOARCH,
			},
		},
		{
			name:      "empty fallbacks",
			version:   "",
			commit:    "",
			buildDate: "",
			variant:   "",
			want: Info{
				Version:   "0.2.0-dev",
				Commit:    "unknown",
				BuildDate: "unknown",
				Variant:   "full",
				GoVersion: runtime.Version(),
				GOOS:      runtime.GOOS,
				GOARCH:    runtime.GOARCH,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			Version = tc.version
			Commit = tc.commit
			BuildDate = tc.buildDate
			Variant = tc.variant

			got := Current()
			if got != tc.want {
				t.Fatalf("Current() = %+v, want %+v", got, tc.want)
			}

			text := got.String()
			for _, token := range []string{
				"gag " + tc.want.Version,
				"commit=" + tc.want.Commit,
				"build_date=" + tc.want.BuildDate,
				"variant=" + tc.want.Variant,
				"go=" + tc.want.GoVersion,
				tc.want.GOOS + "/" + tc.want.GOARCH,
			} {
				if !strings.Contains(text, token) {
					t.Errorf("String() = %q, missing %q", text, token)
				}
			}

			raw := got.JSON()
			var decoded Info
			if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
				t.Fatalf("JSON() returned invalid json %q: %v", raw, err)
			}
			if decoded != tc.want {
				t.Fatalf("decoded JSON = %+v, want %+v", decoded, tc.want)
			}
		})
	}
}
