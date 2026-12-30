//go:build !unsafeweak

// Package weak is the switch for the deliberately broken test image. In every other build On
// is a constant false, so the compiler removes the code behind it. tests/release-check.sh
// proves that for each release.
package weak

const On = false
const Marker = ""
