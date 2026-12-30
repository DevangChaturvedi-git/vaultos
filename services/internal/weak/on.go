//go:build unsafeweak

package weak

// The attack scenarios must report "Attack succeeded" against this image. That proves that
// their results are measured and not written in advance. Never use it for anything else.
const On = true
const Marker = "UNSAFE WEAKENED TEST IMAGE"
