package vmodel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

func TestRoundTripAndTamper(t *testing.T) {
	dev, _ := age.GenerateX25519Identity()
	rec, _ := age.GenerateX25519Identity()
	other, _ := age.GenerateX25519Identity()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	plain := make([]byte, 3<<20+123)
	rand.Read(plain)
	p := filepath.Join(t.TempDir(), "m.vmodel")
	f, _ := os.Create(p)
	if _, err := Encrypt(bytes.NewReader(plain), f, priv, dev.Recipient(), rec.Recipient()); err != nil {
		t.Fatal(err)
	}
	f.Close()
	st, _ := os.Stat(p)
	if st.Size()%4096 != 0 {
		t.Fatal("container not 4 KiB aligned")
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, plain[1000:1064]) {
		t.Fatal("plaintext visible in container")
	}
	for name, id := range map[string]age.Identity{"device": dev, "recovery": rec} {
		var out bytes.Buffer
		if _, err := Decrypt(p, &out, id, pub); err != nil || sha256.Sum256(out.Bytes()) != sha256.Sum256(plain) {
			t.Fatalf("%s key: %v", name, err)
		}
	}
	if _, err := Decrypt(p, &bytes.Buffer{}, other, pub); err == nil {
		t.Fatal("wrong key decrypted")
	}
	raw[len(raw)/2] ^= 1 // flip one bit in the ciphertext
	os.WriteFile(p, raw, 0644)
	if _, err := Decrypt(p, &bytes.Buffer{}, dev, pub); err == nil {
		t.Fatal("one changed bit was not detected")
	} else {
		t.Logf("changed bit detected: %v", err)
	}
}

// a model somebody else encrypted to this device must be refused.
func TestSwappedModelRefused(t *testing.T) {
	dev, _ := age.GenerateX25519Identity()
	owner, _, _ := ed25519.GenerateKey(rand.Reader)
	_, attacker, _ := ed25519.GenerateKey(rand.Reader)
	p := filepath.Join(t.TempDir(), "m.vmodel")
	f, _ := os.Create(p)
	if _, err := Encrypt(bytes.NewReader([]byte("attacker model")), f, attacker, dev.Recipient()); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := Decrypt(p, &bytes.Buffer{}, dev, owner); !errors.Is(err, ErrSignature) {
		t.Fatalf("swapped model accepted: %v", err)
	}
	if _, err := Decrypt(p, &bytes.Buffer{}, dev, nil); err == nil {
		t.Fatal("missing owner key accepted")
	}
}
