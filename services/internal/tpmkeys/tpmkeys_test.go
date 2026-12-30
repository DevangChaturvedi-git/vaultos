package tpmkeys

// These tests run against swtpm, a complete software TPM 2.0 (the same one QEMU
// uses), so every TPM command really executes. A fresh TPM is started per test.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
)

func startTPM(t *testing.T) *Dev {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "tpm.sock")
	cmd := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--ctrl", "type=unixio,path="+sock+".ctrl",
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatalf("swtpm: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Setenv("VAULTOS_TPM_SOCKET", sock)
	var d *Dev
	var err error
	for i := 0; i < 50; i++ { // the socket file exists a moment before swtpm listens on it
		if d, err = Open(); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

var ident = []byte("vaultos 0.1.0 roothash 00")

type fx struct {
	d       *Dev
	rk      *ecdsa.PrivateKey
	secret  []byte
	pin     []byte
	sealed  *Sealed
	version uint64
}

func setup(t *testing.T, version uint64) *fx {
	rk, err := GenerateReleaseKey()
	if err != nil {
		t.Fatal(err)
	}
	d := startTPM(t)
	must(t, d.Extend(PCRRelease, ident))
	must(t, d.EnsureCounter())
	must(t, d.RaiseCounter(version))
	secret := make([]byte, 32)
	rand.Read(secret)
	pin := []byte("482916")
	s, err := d.Seal(secret, pin, &rk.PublicKey)
	must(t, err)
	return &fx{d, rk, secret, pin, s, version}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fx) approve(t *testing.T, v uint64, id []byte) *Approval {
	ap, err := SignApproval(f.rk, v, PredictExtend(id))
	must(t, err)
	return ap
}

func wantRefused(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrPolicy) {
		t.Fatalf("want ErrPolicy, got %v", err)
	}
	t.Logf("refused as expected: %v", err)
}

func TestUnsealWithCorrectStatePinAndApproval(t *testing.T) {
	f := setup(t, 2)
	got, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	must(t, err)
	if !bytes.Equal(got, f.secret) {
		t.Fatal("secret differs")
	}
}

func TestWrongPinRefused(t *testing.T) {
	f := setup(t, 2)
	_, err := f.d.Unseal(f.sealed, []byte("000000"), &f.rk.PublicKey, f.approve(t, 2, ident))
	wantRefused(t, err)
}

func TestOtherReleaseMeasurementRefused(t *testing.T) {
	f := setup(t, 2)
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, []byte("some other image")))
	wantRefused(t, err)
}

func TestRolledBackReleaseRefused(t *testing.T) {
	f := setup(t, 2)
	must(t, f.d.RaiseCounter(3)) // release 3 was installed
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	wantRefused(t, err)
	if _, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 3, ident)); err != nil {
		t.Fatalf("release 3 should still unseal: %v", err)
	}
}

func TestForgedApprovalRefused(t *testing.T) {
	f := setup(t, 2)
	other, _ := GenerateReleaseKey()
	ap, _ := SignApproval(other, 2, PredictExtend(ident))
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, ap)
	wantRefused(t, err)
}

func TestClosedAfterVolumeMeasured(t *testing.T) {
	f := setup(t, 2)
	must(t, f.d.Extend(PCRVolume, []byte("volume opened")))
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	wantRefused(t, err)
}

func TestCopyToOtherTPMFails(t *testing.T) {
	f := setup(t, 2)
	other := startTPM(t) // a different TPM: different storage seed
	must(t, other.Extend(PCRRelease, ident))
	must(t, other.EnsureCounter())
	must(t, other.RaiseCounter(2))
	_, err := other.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	if err == nil {
		t.Fatal("sealed key opened on another TPM")
	}
	t.Logf("other TPM refused: %v", err)
}

func TestCounterNeverGoesDown(t *testing.T) {
	f := setup(t, 5)
	must(t, f.d.RaiseCounter(1))
	c, err := f.d.Counter()
	must(t, err)
	if c < 5 {
		t.Fatalf("counter went down to %d", c)
	}
}

func TestLockoutProtectedAndClearKillsSealedKey(t *testing.T) {
	f := setup(t, 2)
	p := filepath.Join(t.TempDir(), "lockout.auth")
	must(t, f.d.ProtectLockout(p))
	auth, _ := os.ReadFile(p)
	must(t, f.d.ClearStorage(auth))
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	if err == nil {
		t.Fatal("sealed key still usable after TPM2_Clear")
	}
	t.Logf("after TPM2_Clear: %v", err)
}

func TestPinGuessingHitsLockout(t *testing.T) {
	f := setup(t, 2)
	must(t, f.d.ProtectLockout(filepath.Join(t.TempDir(), "lockout.auth")))
	var last error
	for i := 0; i < 12; i++ {
		_, last = f.d.Unseal(f.sealed, []byte(fmt.Sprintf("%06d", i)), &f.rk.PublicKey, f.approve(t, 2, ident))
	}
	if last == nil || !strings.Contains(last.Error(), "LOCKOUT") {
		t.Fatalf("after 12 wrong PINs want TPM lockout, got %v", last)
	}
	_, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident))
	if err == nil {
		t.Fatal("correct PIN accepted during lockout")
	}
	t.Logf("in lockout even the right PIN is refused: %v", err)
}

func TestClearNeedsLockoutSecret(t *testing.T) {
	f := setup(t, 2)
	must(t, f.d.ProtectLockout(filepath.Join(t.TempDir(), "lockout.auth")))
	if err := f.d.ClearStorage(nil); err == nil {
		t.Fatal("TPM2_Clear worked without the lockout secret")
	} else {
		t.Logf("clear without secret refused: %v", err)
	}
	if _, err := f.d.Unseal(f.sealed, f.pin, &f.rk.PublicKey, f.approve(t, 2, ident)); err != nil {
		t.Fatalf("device key must survive a refused clear: %v", err)
	}
}

// Regression: PINs whose SHA-256 contains a zero byte used to fail (go-tpm cut the HMAC key).
func TestPinWhoseDigestHasZeroByte(t *testing.T) {
	var pin []byte
	for i := 0; ; i++ {
		p := []byte(fmt.Sprintf("%08d", i))
		h := sha256.Sum256(append([]byte("vaultos-pin\x00"), p...))
		if bytes.IndexByte(h[:], 0) >= 0 {
			pin = p
			break
		}
	}
	rk, _ := GenerateReleaseKey()
	d := startTPM(t)
	must(t, d.Extend(PCRRelease, ident))
	must(t, d.EnsureCounter())
	sec := []byte("0123456789abcdef0123456789abcdef")
	s, err := d.Seal(sec, pin, &rk.PublicKey)
	must(t, err)
	ap, _ := SignApproval(rk, 1, PredictExtend(ident))
	if _, err := d.Unseal(s, pin, &rk.PublicKey, ap); err != nil {
		t.Fatalf("correct PIN refused: %v", err)
	}
}

// nobody without the device secret can write, replace or re-make the audit head.
func TestAuditHeadNeedsDeviceSecret(t *testing.T) {
	d := startTPM(t)
	key, other := []byte("device secret one"), []byte("device secret two")
	h1, h2 := bytes.Repeat([]byte{1}, 40), bytes.Repeat([]byte{2}, 40)
	if _, err := d.AuditHead(key); err == nil {
		t.Fatal("a missing index must be an error")
	}
	if err := d.CreateAuditHead(key, h1); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAuditHead(key, h2); err != nil {
		t.Fatal(err)
	}
	if b, err := d.AuditHead(key); err != nil || !bytes.Equal(b, h2) {
		t.Fatalf("%x %v", b, err)
	}
	if err := d.SetAuditHead(other, h1); err == nil {
		t.Fatal("written with the wrong secret")
	}
	p := auditPublic(true)
	n, _ := tpm2.NVName(&p)
	nh := tpm2.NamedHandle{Handle: NVAudit, Name: *n}
	for who, a := range map[string]tpm2.AuthHandle{"owner": {Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}, "no password": {Handle: NVAudit, Name: *n, Auth: tpm2.PasswordAuth(nil)}} {
		if _, err := (tpm2.NVWrite{AuthHandle: a, NVIndex: nh, Data: tpm2.TPM2BMaxNVBuffer{Buffer: h1}}).Execute(d.t); err == nil {
			t.Fatalf("%s wrote an old head back", who)
		}
	}
	// delete it and make one that looks the same, with an empty password and with another
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: nh}).Execute(d.t); err != nil {
		t.Fatal(err)
	}
	q := auditPublic(false)
	un, _ := tpm2.NVName(&q)
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(q)}).Execute(d.t); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.AuthHandle{Handle: NVAudit, Name: *un, Auth: tpm2.PasswordAuth(nil)},
		NVIndex: tpm2.NamedHandle{Handle: NVAudit, Name: *un}, Data: tpm2.TPM2BMaxNVBuffer{Buffer: h1}}).Execute(d.t); err != nil {
		t.Fatal(err)
	}
	if b, err := d.AuditHead(key); err == nil {
		t.Fatalf("a re-made index was accepted: %x", b)
	}
	if err := d.CreateAuditHead(other, h1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AuditHead(key); err == nil {
		t.Fatal("an index with another password was accepted")
	}
}

// saving the audit head must not push up the anti-rollback counter after a wipe.
func TestWipeKeepsRecoveryPossible(t *testing.T) {
	d := startTPM(t)
	if err := d.EnsureCounter(); err != nil {
		t.Fatal(err)
	}
	before, _ := d.Counter()
	if err := d.CreateAuditHead([]byte("k"), make([]byte, 40)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := d.SetAuditHead([]byte("k"), make([]byte, 40)); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.ClearStorage(nil); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureCounter(); err != nil {
		t.Fatal(err)
	}
	if after, _ := d.Counter(); after != before+1 {
		t.Fatalf("counter %d before the wipe, %d after it: recovery needs release %d", before, after, after)
	}
}
