package buildinfo

import (
	"encoding/json"
	"fmt"
	"runtime"
)

// Build-time metadata variables intended to be overridden exclusively on
// executable targets via -ldflags -X or equivalent linker x_defs.
var (
	Version   = "0.2.0-dev"
	Commit    = "unknown"
	BuildDate = "unknown"
	Variant   = "full"
)

// Info captures immutable build and runtime identification metadata.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	Variant   string `json:"variant"`
	GoVersion string `json:"go_version"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
}

// Current returns the current binary build and Go runtime metadata.
func Current() Info {
	return Info{
		Version:   fallback(Version, "0.2.0-dev"),
		Commit:    fallback(Commit, "unknown"),
		BuildDate: fallback(BuildDate, "unknown"),
		Variant:   fallback(Variant, "full"),
		GoVersion: runtime.Version(),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
	}
}

// String formats build metadata as a single human-readable line.
func (i Info) String() string {
	return fmt.Sprintf(
		"gag %s (commit=%s build_date=%s variant=%s go=%s %s/%s)",
		i.Version,
		i.Commit,
		i.BuildDate,
		i.Variant,
		i.GoVersion,
		i.GOOS,
		i.GOARCH,
	)
}

// JSON returns the compact JSON representation of build metadata.
// All fields in Info are strings, so json.Marshal cannot fail.
func (i Info) JSON() string {
	data, _ := json.Marshal(i)
	return string(data)
}

func fallback(value, def string) string {
	if value == "" {
		return def
	}
	return value
}
