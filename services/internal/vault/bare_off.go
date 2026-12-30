//go:build !unsafeweak

package vault

// bareKey is empty: a real token never carries the key itself.
type bareKey struct{}

func (*bareKey) put([]byte)  {}
func (*bareKey) get() []byte { return nil }
