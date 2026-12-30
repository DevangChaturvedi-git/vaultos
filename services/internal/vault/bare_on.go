//go:build unsafeweak

package vault

import "bytes"

// Weakened test image only: the key lies open next to the data, so any TPM and any PIN work.
type bareKey struct {
	Bare []byte `json:"UNSAFE_bare_key"`
}

func (b *bareKey) put(s []byte) { b.Bare = bytes.Clone(s) }
func (b *bareKey) get() []byte  { return b.Bare }
