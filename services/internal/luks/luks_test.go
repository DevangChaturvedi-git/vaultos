package luks

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Works on a file with the real cryptsetup; nothing is mapped, so no root is needed.
func TestKeyRotation(t *testing.T) {
	if _, err := os.Stat(Cryptsetup); err != nil {
		t.Skip("cryptsetup is not installed")
	}
	dev := filepath.Join(t.TempDir(), "disk")
	os.WriteFile(dev, nil, 0600)
	os.Truncate(dev, 32<<20)
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{0, 10, 2, 3}, 8) // with zero and newline bytes
	if err := Format(dev, k1); err != nil {
		t.Fatal(err)
	}
	if err := AddKey(dev, k1, k2); err != nil {
		t.Fatal(err)
	}
	md, err := ReadMetadata(dev)
	if err != nil || md.CheckSafe(false) == nil || md.CheckSafe(true) != nil {
		t.Fatalf("two slots: %v %v %v", err, md.CheckSafe(false), md.CheckSafe(true))
	}
	if err := KeepOnly(dev, k2); err != nil {
		t.Fatal(err)
	}
	md, _ = ReadMetadata(dev)
	if err := md.CheckSafe(false); err != nil {
		t.Fatal(err)
	}
	if err := KeepOnly(dev, k1); err == nil {
		t.Fatal("the old key still opens the volume")
	}
	if err := KeepOnly(dev, k2); err != nil {
		t.Fatal(err)
	}
	if l, _ := filepath.Glob("/run/newkey-*"); len(l) != 0 {
		t.Fatal("key file left behind")
	}
}
