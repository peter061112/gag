//go:build noembedui

package uiembed

import "io/fs"

// Dist returns nil in the headless noembedui build variant.
func Dist() fs.FS {
	return nil
}

// Embedded reports whether the UI bundle is embedded in this build.
func Embedded() bool {
	return false
}

// Variant returns the build variant name.
func Variant() string {
	return "noembedui"
}
