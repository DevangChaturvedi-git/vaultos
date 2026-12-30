// Package luks drives cryptsetup (LUKS2) for the encrypted data volume.
// Keys are always passed on stdin, never on the command line or in a file.
package luks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"vaultos/internal/initsys"
)

const Cryptsetup = "/usr/sbin/cryptsetup"

func run(stdin []byte, args ...string) (string, error) {
	c := exec.Command(Cryptsetup, args...)
	c.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := initsys.Run(c)
	if err != nil {
		return out.String(), fmt.Errorf("cryptsetup %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// IsLUKS reports whether dev carries a LUKS header.
func IsLUKS(dev string) bool {
	_, err := run(nil, "isLuks", "--type", "luks2", dev)
	return err == nil
}

// Format creates a LUKS2 volume whose only keyslot opens with key (32 random bytes).
// The key has full entropy, so a fast PBKDF is enough; Argon2id is kept as the KDF.
func Format(dev string, key []byte) error {
	_, err := run(key, "luksFormat", "--batch-mode", "--type", "luks2",
		"--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha256",
		"--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--iter-time", "200",
		"--label", "vaultos-data", "--key-file", "-", dev)
	return err
}

func Open(dev, name string, key []byte) error {
	_, err := run(key, "open", "--type", "luks2", "--key-file", "-", dev, name)
	return err
}

func Close(name string) error { _, err := run(nil, "close", name); return err }

func UUID(dev string) (string, error) {
	s, err := run(nil, "luksUUID", dev)
	return strings.TrimSpace(s), err
}

// Status returns cryptsetup's real view of an open mapping (cipher, key size, device).
func Status(name string) (string, error) { return run(nil, "status", name) }

// Metadata is the part of the LUKS2 JSON header we check.
type Metadata struct {
	Keyslots map[string]struct {
		Type string `json:"type"`
		Area struct {
			Encryption string `json:"encryption"`
		} `json:"area"`
	} `json:"keyslots"`
	Segments map[string]struct {
		Encryption string `json:"encryption"`
	} `json:"segments"`
	Tokens map[string]json.RawMessage `json:"tokens"`
}

func ReadMetadata(dev string) (*Metadata, error) {
	s, err := run(nil, "luksDump", "--dump-json-metadata", dev)
	if err != nil {
		return nil, err
	}
	var m Metadata
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// CheckSafe refuses headers that a forged volume could use to accept any key:
// a null cipher on a keyslot or segment, more than one keyslot, or any cipher other than ours.
func (m *Metadata) CheckSafe(rotating bool) error {
	// Two keyslots are possible only when a PIN change was cut short; the extra one is removed
	// as soon as the volume is open.
	if len(m.Keyslots) != 1 && !(rotating && len(m.Keyslots) == 2) {
		return fmt.Errorf("expected exactly 1 keyslot, header has %d", len(m.Keyslots))
	}
	for id, k := range m.Keyslots {
		if k.Area.Encryption != "aes-xts-plain64" {
			return fmt.Errorf("keyslot %s uses %q", id, k.Area.Encryption)
		}
	}
	for id, s := range m.Segments {
		if s.Encryption != "aes-xts-plain64" {
			return fmt.Errorf("segment %s uses %q", id, s.Encryption)
		}
	}
	return nil
}

// AddKey adds a keyslot for newKey, opened with key. newKey passes through a file in memory (/run).
func AddKey(dev string, key, newKey []byte) error {
	f, err := os.CreateTemp("/run", "newkey-")
	if err != nil {
		return err
	}
	defer func() {
		f.WriteAt(make([]byte, len(newKey)), 0)
		f.Close()
		os.Remove(f.Name())
	}()
	if _, err := f.Write(newKey); err != nil {
		return err
	}
	_, err = run(key, "luksAddKey", "--batch-mode", "--key-file", "-", "--new-keyfile", f.Name(),
		"--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--iter-time", "200",
		"--keyslot-cipher", "aes-xts-plain64", "--keyslot-key-size", "512", dev)
	return err
}

var slotRe = regexp.MustCompile(`Key slot (\d+) unlocked`)

// KeepOnly removes every keyslot that key does not open.
func KeepOnly(dev string, key []byte) error {
	out, err := run(key, "open", "--test-passphrase", "--verbose", "--type", "luks2", "--key-file", "-", dev)
	if err != nil {
		return err
	}
	m := slotRe.FindStringSubmatch(out)
	if m == nil {
		return errors.New("cryptsetup did not name the keyslot")
	}
	md, err := ReadMetadata(dev)
	if err != nil {
		return err
	}
	for id := range md.Keyslots {
		if id != m[1] {
			if _, err := run(key, "luksKillSlot", "--batch-mode", "--key-file", "-", dev, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReplaceToken swaps token 0 for new contents. LUKS2 keeps two copies of its header and
// writes them one after the other, so a power failure leaves the old or the new one.
func ReplaceToken(dev string, tokenJSON []byte) error {
	_, err := run(tokenJSON, "token", "import", "--json-file", "-", "--token-id", "0", "--token-replace", dev)
	return err
}

// ImportToken stores JSON (must contain "type" and "keyslots") as token 0.
func ImportToken(dev string, tokenJSON []byte) error {
	_, err := run(tokenJSON, "token", "import", "--json-file", "-", "--token-id", "0", dev)
	return err
}

func ExportToken(dev string) ([]byte, error) {
	s, err := run(nil, "token", "export", "--token-id", "0", dev)
	return []byte(s), err
}

// Erase destroys every keyslot (luksErase). Without a keyslot the volume key is
// gone; the data area can no longer be decrypted by anyone holding this disk.
func Erase(dev string) error {
	_, err := run(nil, "erase", "--batch-mode", dev)
	if err != nil {
		return err
	}
	run(nil, "token", "remove", "--token-id", "0", dev)
	return nil
}
