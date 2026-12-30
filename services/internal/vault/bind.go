package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// binding ties the data volume to the current device secret. Its identity value proves that a
// volume belongs to this secret, and it wraps the audit log's own secret, which stays the same
// when the PIN changes. An old header with an old PIN gives an old secret, which does not match.
type binding struct {
	Identity []byte `json:"identity"`
	Audit    []byte `json:"audit"` // nonce and AES-256-GCM ciphertext
}

func identity(s []byte, uuid string) []byte {
	m := hmac.New(sha256.New, derive(s, "identity"))
	m.Write([]byte(uuid))
	return m.Sum(nil)
}

func wrapAEAD(s []byte) cipher.AEAD {
	b, _ := aes.NewCipher(derive(s, "audit-wrap"))
	g, _ := cipher.NewGCM(b)
	return g
}

func writeBinding(path string, s []byte, uuid string, auditSecret []byte) error {
	g := wrapAEAD(s)
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	b, _ := json.Marshal(binding{identity(s, uuid), g.Seal(n, n, auditSecret, []byte(uuid))})
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Sync(); err == nil {
		err = e
	}
	f.Close()
	return err
}

var errNotOurs = errors.New("this data volume does not belong to the current device secret")

func readBinding(path string, s []byte, uuid string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errNotOurs
	}
	var x binding
	if json.Unmarshal(b, &x) != nil || !hmac.Equal(x.Identity, identity(s, uuid)) {
		return nil, errNotOurs
	}
	g := wrapAEAD(s)
	if len(x.Audit) < g.NonceSize() {
		return nil, errNotOurs
	}
	return g.Open(nil, x.Audit[:g.NonceSize()], x.Audit[g.NonceSize():], []byte(uuid))
}

// openBinding returns the audit secret. After a PIN change that a power failure cut short, the
// next binding may be the right one; it is then moved into place.
func openBinding(path string, s []byte, uuid string) ([]byte, error) {
	a, err := readBinding(path, s, uuid)
	if err == nil {
		os.Remove(path + ".next")
		return a, nil
	}
	if a, e := readBinding(path+".next", s, uuid); e == nil {
		if e := os.Rename(path+".next", path); e != nil {
			return nil, e
		}
		unix.Sync()
		return a, nil
	}
	return nil, err
}
