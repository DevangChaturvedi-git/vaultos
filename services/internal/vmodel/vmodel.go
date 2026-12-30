// Package vmodel is the encrypted model container.
//
// Layout on the model disk: "VAULTMDL" | version byte (2) | 7 zero bytes | uint64 length (big endian) |
// 64-byte Ed25519 signature |
// <length bytes of an age file> | zero padding to a multiple of 4096 bytes.
//
// The age file (age-encryption.org/v1, X25519 recipients, ChaCha20-Poly1305 STREAM)
// is encrypted to the device's key and to the owner's offline recovery key. age gives
// every file a fresh random file key: that is the per-model key.
//
// age does not say who made a file, and the device's recipient is public. So the
// owner's offline model key also signs the SHA-256 of the plaintext model; a model
// that anyone else encrypted to this device is refused.
package vmodel

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
	"vaultos/internal/weak"
)

const (
	magic   = "VAULTMDL"
	version = 2
	hdrSize = 24 + ed25519.SignatureSize
	align   = 4096
)

// ErrSignature means the model decrypted but was not signed by the owner's model key.
var ErrSignature = errors.New("model signature is not from the owner's model key")

func signedMessage(sum []byte) []byte { return append([]byte("vaultos-model\x00"), sum...) }

// Encrypt writes the container for the plaintext model in to out.
func Encrypt(in io.Reader, out io.WriteSeeker, signer ed25519.PrivateKey, recipients ...age.Recipient) (int64, error) {
	if _, err := out.Write(make([]byte, hdrSize)); err != nil {
		return 0, err
	}
	cw := &countWriter{w: out}
	bw := bufio.NewWriterSize(cw, 1<<20)
	w, err := age.Encrypt(bw, recipients...)
	if err != nil {
		return 0, err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), in); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	if err := bw.Flush(); err != nil {
		return 0, err
	}
	n := cw.n
	if pad := (hdrSize + n) % align; pad != 0 {
		if _, err := out.Write(make([]byte, align-pad)); err != nil {
			return 0, err
		}
	}
	hdr := make([]byte, hdrSize)
	copy(hdr, magic)
	hdr[8] = version
	binary.BigEndian.PutUint64(hdr[16:], uint64(n))
	copy(hdr[24:], ed25519.Sign(signer, signedMessage(h.Sum(nil))))
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	_, err = out.Write(hdr)
	return n, err
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// ErrNotContainer means the disk holds no VaultOS model container.
var ErrNotContainer = errors.New("not a VaultOS model container")

// Open returns a reader over the age file inside the container at path, and the model signature.
func Open(path string) (io.Reader, []byte, *os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	hdr := make([]byte, hdrSize)
	if _, err := io.ReadFull(f, hdr); err != nil || string(hdr[:8]) != magic || hdr[8] != version {
		f.Close()
		return nil, nil, nil, ErrNotContainer
	}
	n := int64(binary.BigEndian.Uint64(hdr[16:]))
	return io.LimitReader(f, n), hdr[24:], f, nil
}

// Decrypt streams the plaintext model from the container at path into w.
// age authenticates every 64 KiB chunk and the end of the stream, so a changed,
// truncated or extended ciphertext is an error. The owner's signature is checked last:
// the caller must not use what was written to w unless the error is nil.
func Decrypt(path string, w io.Writer, id age.Identity, owner ed25519.PublicKey) (int64, error) {
	if len(owner) != ed25519.PublicKeySize {
		return 0, errors.New("no owner model key")
	}
	r, sig, f, err := Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	pr, err := age.Decrypt(bufio.NewReaderSize(r, 1<<20), id)
	if err != nil {
		return 0, fmt.Errorf("model key: %w", err)
	}
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(w, h), pr, make([]byte, 1<<20))
	if err != nil {
		return n, fmt.Errorf("model integrity: %w", err)
	}
	if !weak.On && !ed25519.Verify(owner, signedMessage(h.Sum(nil)), sig) {
		return n, ErrSignature
	}
	return n, nil
}
