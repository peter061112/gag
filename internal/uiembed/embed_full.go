//go:build !noembedui

package uiembed

import (
	"embed"
	"io/fs"
)

//go:embed dist
var embeddedDist embed.FS

// Dist returns the embedded static UI filesystem rooted at dist/.
func Dist() fs.FS {
	sub, _ := fs.Sub(embeddedDist, "dist")
	return sub
}

// Embedded reports whether the UI bundle is embedded in this build.
func Embedded() bool {
	return true
}

// Variant returns the build variant name.
func Variant() string {
	return "full"
}
