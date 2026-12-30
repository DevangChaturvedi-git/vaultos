package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBinding(t *testing.T) {
	p := filepath.Join(t.TempDir(), "binding.json")
	s1, s2, as := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{9}, 32)
	if err := writeBinding(p, s1, "uuid", as); err != nil {
		t.Fatal(err)
	}
	writeBinding(p+".next", s2, "uuid", as)
	// power failed before the token changed: the old secret is still the current one
	b, _ := os.ReadFile(p + ".next")
	if a, err := openBinding(p, s1, "uuid"); err != nil || !bytes.Equal(a, as) {
		t.Fatal(err)
	}
	if _, err := os.Stat(p + ".next"); err == nil {
		t.Fatal("unused next binding remains")
	}
	// power failed after the token changed: the new secret takes over, the old one is out for good
	os.WriteFile(p+".next", b, 0600)
	if a, err := openBinding(p, s2, "uuid"); err != nil || !bytes.Equal(a, as) {
		t.Fatal(err)
	}
	if _, err := openBinding(p, s1, "uuid"); err != errNotOurs {
		t.Fatalf("the old secret still opens the volume: %v", err)
	}
	if _, err := openBinding(p, s2, "another volume"); err != errNotOurs {
		t.Fatal(err)
	}
}
