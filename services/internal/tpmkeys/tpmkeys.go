// Package tpmkeys seals and releases the device secret with the TPM 2.0.
//
// Policy of the sealed device secret (fixed when the device is provisioned):
//
//	PolicyAuthorize(release key, "vaultos-release")   -- the build's offline release key must approve
//	PolicyPCR(7, 15)                                   -- same Secure Boot keys/state, volume not yet opened
//	PolicyAuthValue                                    -- the owner's PIN (TPM dictionary-attack protected)
//
// Each signed release ships an approval of this sub-policy:
//
//	PolicyPCR(8)              -- PCR 8 holds the measured identity of the running release
//	PolicyNV(counter <= ver)  -- the anti-rollback counter has not passed this release
//
// so an older signed release stops working once the counter is raised, and a
// copy of the disk is useless on any other TPM. All TPM traffic that carries
// secrets runs in sessions salted to the storage key and encrypted with AES-CFB.
package tpmkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

const (
	PCRSecureBoot = 7
	PCRRelease    = 8
	PCRVolume     = 15
	// NVCounter is the anti-rollback counter index ("VO" + 1).
	NVCounter = tpm2.TPMHandle(0x01564F01)
	// NVAudit holds the audit log's newest saved record: number (8 bytes) and MAC (32 bytes).
	NVAudit = tpm2.TPMHandle(0x01564F02)
)

var policyRef = []byte("vaultos-release")

// Dev is an open TPM.
type Dev struct{ t transport.TPMCloser }

// Open opens /dev/tpmrm0, or the swtpm socket named by VAULTOS_TPM_SOCKET (tests).
func Open() (*Dev, error) {
	if p := os.Getenv("VAULTOS_TPM_SOCKET"); p != "" {
		t, err := linuxudstpm.Open(p)
		return &Dev{t}, err
	}
	t, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		return nil, err
	}
	return &Dev{t}, nil
}

func (d *Dev) Close() error { return d.t.Close() }

type srk struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	pub    tpm2.TPMTPublic
}

// srk creates the deterministic ECC P-256 storage primary key under the owner hierarchy.
func (d *Dev) srk() (*srk, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("create storage key: %w", err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	return &srk{rsp.ObjectHandle, rsp.Name, *pub}, nil
}

func (d *Dev) flush(h tpm2.TPMHandle) { tpm2.FlushContext{FlushHandle: h}.Execute(d.t) }

func pcrSel(pcrs ...uint) tpm2.TPMLPCRSelection {
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(pcrs...),
	}}}
}

// ReadPCR returns the SHA-256 bank value of one PCR.
func (d *Dev) ReadPCR(pcr uint) ([]byte, error) {
	rsp, err := tpm2.PCRRead{PCRSelectionIn: pcrSel(pcr)}.Execute(d.t)
	if err != nil {
		return nil, err
	}
	if len(rsp.PCRValues.Digests) != 1 {
		return nil, errors.New("PCR not returned")
	}
	return rsp.PCRValues.Digests[0].Buffer, nil
}

// Extend extends a PCR with SHA-256(data).
func (d *Dev) Extend(pcr uint, data []byte) error {
	h := sha256.Sum256(data)
	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: h[:]}}},
	}.Execute(d.t)
	return err
}

// PredictExtend returns the PCR value after extending a zero PCR with SHA-256(data).
func PredictExtend(data []byte) []byte {
	h := sha256.Sum256(data)
	z := make([]byte, 32)
	v := sha256.Sum256(append(z, h[:]...))
	return v[:]
}

// ---- anti-rollback counter ----

func counterPublic(idx tpm2.TPMHandle) tpm2.TPMSNVPublic {
	return tpm2.TPMSNVPublic{
		NVIndex: idx,
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			AuthWrite: true, AuthRead: true, OwnerRead: true, NoDA: true,
			NT: tpm2.TPMNTCounter,
		},
		DataSize: 8,
	}
}

func counterName(idx tpm2.TPMHandle, written bool) (*tpm2.TPM2BName, error) {
	p := counterPublic(idx)
	p.Attributes.Written = written
	return tpm2.NVName(&p)
}

func counterHandle(idx tpm2.TPMHandle) (tpm2.NamedHandle, error) {
	n, err := counterName(idx, true)
	return tpm2.NamedHandle{Handle: idx, Name: *n}, err
}

// EnsureCounter defines the anti-rollback counter if it does not exist and
// makes sure it has been written once.
func (d *Dev) EnsureCounter() error { return d.ensure(NVCounter) }

func (d *Dev) ensure(idx tpm2.TPMHandle) error {
	if _, err := d.read(idx); err == nil {
		return nil
	}
	pub := counterPublic(idx)
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(pub),
	}).Execute(d.t); err != nil && !tpm2rc(err, tpm2.TPMRCNVDefined) {
		return fmt.Errorf("define counter: %w", err)
	}
	n, _ := counterName(idx, false)
	_, err := tpm2.NVIncrement{
		AuthHandle: tpm2.AuthHandle{Handle: idx, Name: *n, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: *n},
	}.Execute(d.t)
	return err
}

func tpm2rc(err error, rc tpm2.TPMRC) bool {
	var e tpm2.TPMRC
	return errors.As(err, &e) && e == rc
}

// Counter reads the anti-rollback counter.
func (d *Dev) Counter() (uint64, error) { return d.read(NVCounter) }

func (d *Dev) read(idx tpm2.TPMHandle) (uint64, error) {
	h, err := counterHandle(idx)
	if err != nil {
		return 0, err
	}
	rsp, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    h, Size: 8,
	}.Execute(d.t)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(rsp.Data.Buffer), nil
}

// RaiseCounter increments the counter until it reaches v. It never lowers it.
func (d *Dev) RaiseCounter(v uint64) error {
	for {
		c, err := d.Counter()
		if err != nil {
			return err
		}
		if c >= v {
			return nil
		}
		if err := d.increment(NVCounter); err != nil {
			return err
		}
	}
}

func (d *Dev) increment(idx tpm2.TPMHandle) error {
	h, err := counterHandle(idx)
	if err != nil {
		return err
	}
	_, err = tpm2.NVIncrement{AuthHandle: tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: tpm2.PasswordAuth(nil)},
		NVIndex: h}.Execute(d.t)
	return err
}

// ---- audit log head ----
//
// An ordinary index whose password is derived from the device secret, used only through HMAC
// sessions. Nobody can read or write it without the unlocked secret, and an index that was
// deleted and made again has another password, so using it fails. No counter is used up:
// TPM counters restart above the highest one ever deleted, which would block setup after a wipe.

func auditPublic(written bool) tpm2.TPMSNVPublic {
	return tpm2.TPMSNVPublic{NVIndex: NVAudit, NameAlg: tpm2.TPMAlgSHA256, DataSize: 40,
		Attributes: tpm2.TPMANV{AuthWrite: true, AuthRead: true, NoDA: true, Written: written, NT: tpm2.TPMNTOrdinary}}
}

// auditAuth is hex for the same reason as pinAuth: go-tpm cuts HMAC keys at zero bytes.
func auditAuth(key []byte) []byte {
	h := sha256.Sum256(append([]byte("vaultos-audit-nv\x00"), key...))
	return []byte(hex.EncodeToString(h[:16]))
}

func auditIndex(key []byte, written bool) (tpm2.AuthHandle, tpm2.NamedHandle, error) {
	p := auditPublic(written)
	n, err := tpm2.NVName(&p)
	if err != nil {
		return tpm2.AuthHandle{}, tpm2.NamedHandle{}, err
	}
	return tpm2.AuthHandle{Handle: NVAudit, Name: *n, Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(auditAuth(key)))},
		tpm2.NamedHandle{Handle: NVAudit, Name: *n}, nil
}

// CreateAuditHead makes the index new for this device secret and writes the first head.
func (d *Dev) CreateAuditHead(key, head []byte) error {
	if rsp, err := (tpm2.NVReadPublic{NVIndex: NVAudit}).Execute(d.t); err == nil { // from an earlier setup
		if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: NVAudit, Name: rsp.NVName}}).Execute(d.t); err != nil {
			return fmt.Errorf("remove old audit index: %w", err)
		}
	}
	s, err := d.srk()
	if err != nil {
		return err
	}
	defer d.flush(s.handle)
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, Auth: tpm2.TPM2BAuth{Buffer: auditAuth(key)},
		PublicInfo: tpm2.New2B(auditPublic(false))}).Execute(d.t,
		tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(s.handle, s.pub))); err != nil {
		return fmt.Errorf("define audit index: %w", err)
	}
	return d.writeAudit(key, head, false)
}

func (d *Dev) writeAudit(key, head []byte, written bool) error {
	if len(head) != 40 {
		return errors.New("audit head must be 40 bytes")
	}
	a, n, err := auditIndex(key, written)
	if err != nil {
		return err
	}
	_, err = tpm2.NVWrite{AuthHandle: a, NVIndex: n, Data: tpm2.TPM2BMaxNVBuffer{Buffer: head}}.Execute(d.t)
	return err
}

// SetAuditHead saves the head. It fails if the index is not the one made at setup.
func (d *Dev) SetAuditHead(key, head []byte) error { return d.writeAudit(key, head, true) }

// AuditHead reads the head. A missing, replaced or re-made index is an error.
func (d *Dev) AuditHead(key []byte) ([]byte, error) {
	a, n, err := auditIndex(key, true)
	if err != nil {
		return nil, err
	}
	rsp, err := tpm2.NVRead{AuthHandle: a, NVIndex: n, Size: 40}.Execute(d.t)
	if err != nil {
		return nil, err
	}
	return rsp.Data.Buffer, nil
}

// ---- policies ----

func releaseKeyPublic(pub *ecdsa.PublicKey) tpm2.TPMTPublic {
	b, _ := pub.Bytes() // uncompressed 0x04 || X || Y
	return tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgECC,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{SignEncrypt: true, UserWithAuth: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: b[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: b[33:65]},
		}),
	}
}

// ReleaseKeyName is the TPM name of the release signing key.
func ReleaseKeyName(pub *ecdsa.PublicKey) (*tpm2.TPM2BName, error) {
	p := releaseKeyPublic(pub)
	return tpm2.ObjectName(&p)
}

func pcrDigest(vals ...[]byte) []byte {
	h := sha256.New()
	for _, v := range vals {
		h.Write(v)
	}
	return h.Sum(nil)
}

// ObjectPolicy is the fixed policy of the sealed device secret.
func ObjectPolicy(release *ecdsa.PublicKey, pcr7 []byte) ([]byte, error) {
	kn, err := ReleaseKeyName(release)
	if err != nil {
		return nil, err
	}
	c, _ := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err := (&tpm2.PolicyAuthorize{PolicyRef: tpm2.TPM2BDigest{Buffer: policyRef}, KeySign: *kn}).Update(c); err != nil {
		return nil, err
	}
	if err := (&tpm2.PolicyPCR{Pcrs: pcrSel(PCRSecureBoot, PCRVolume),
		PcrDigest: tpm2.TPM2BDigest{Buffer: pcrDigest(pcr7, make([]byte, 32))}}).Update(c); err != nil {
		return nil, err
	}
	if err := (&tpm2.PolicyAuthValue{}).Update(c); err != nil {
		return nil, err
	}
	return c.Hash().Digest, nil
}

// ApprovedPolicy is the per-release policy that the release key signs.
func ApprovedPolicy(version uint64, pcr8 []byte) ([]byte, error) {
	cn, err := counterName(NVCounter, true)
	if err != nil {
		return nil, err
	}
	c, _ := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err := (&tpm2.PolicyPCR{Pcrs: pcrSel(PCRRelease), PcrDigest: tpm2.TPM2BDigest{Buffer: pcrDigest(pcr8)}}).Update(c); err != nil {
		return nil, err
	}
	op := make([]byte, 8)
	binary.BigEndian.PutUint64(op, version)
	if err := (&tpm2.PolicyNV{NVIndex: tpm2.NamedHandle{Handle: NVCounter, Name: *cn},
		OperandB: tpm2.TPM2BOperand{Buffer: op}, Offset: 0, Operation: tpm2.TPMEOUnsignedLE}).Update(c); err != nil {
		return nil, err
	}
	return c.Hash().Digest, nil
}

// Approval is a release's signed approval, shipped inside the signed image.
type Approval struct {
	Version uint64 `json:"version"`
	PCR8    []byte `json:"pcr8"`
	R       []byte `json:"r"`
	S       []byte `json:"s"`
}

// SignApproval is run by the release tooling with the offline release key.
func SignApproval(priv *ecdsa.PrivateKey, version uint64, pcr8 []byte) (*Approval, error) {
	ap, err := ApprovedPolicy(version, pcr8)
	if err != nil {
		return nil, err
	}
	ah := sha256.Sum256(append(ap, policyRef...))
	r, s, err := ecdsa.Sign(rand.Reader, priv, ah[:])
	if err != nil {
		return nil, err
	}
	return &Approval{Version: version, PCR8: pcr8, R: r.FillBytes(make([]byte, 32)), S: s.FillBytes(make([]byte, 32))}, nil
}

// Sealed is the TPM-wrapped device secret. It is only usable inside the TPM that created it.
type Sealed struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

// Seal wraps secret under the storage key with the object policy and the PIN as auth value.
func (d *Dev) Seal(secret, pin []byte, release *ecdsa.PublicKey) (*Sealed, error) {
	k, err := d.srk()
	if err != nil {
		return nil, err
	}
	defer d.flush(k.handle)
	pcr7, err := d.ReadPCR(PCRSecureBoot)
	if err != nil {
		return nil, err
	}
	pol, err := ObjectPolicy(release, pcr7)
	if err != nil {
		return nil, err
	}
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: k.handle, Name: k.name,
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(k.handle, k.pub), tpm2.AESEncryption(128, tpm2.EncryptIn))},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: pinAuth(pin)},
			Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: secret}),
		}},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, AdminWithPolicy: true},
			AuthPolicy:       tpm2.TPM2BDigest{Buffer: pol},
		}),
	}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return &Sealed{Public: tpm2.Marshal(rsp.OutPublic), Private: tpm2.Marshal(rsp.OutPrivate)}, nil
}

// pinAuth turns the PIN into the object's auth value: 32 hex characters of
// SHA-256 (128 bits). Hex has no zero bytes: go-tpm v0.9.8 cuts an HMAC key at
// any zero byte (hmacKeyFromAuthValue), while the TPM only strips trailing zeros,
// so a raw digest containing 0x00 would make the right PIN fail (~12% of PINs).
func pinAuth(pin []byte) []byte {
	h := sha256.Sum256(append([]byte("vaultos-pin\x00"), pin...))
	return []byte(hex.EncodeToString(h[:16]))
}

// ErrPolicy means the TPM refused: wrong boot state, rolled-back release or wrong PIN.
var ErrPolicy = errors.New("tpm refused to release the key")

// Unseal releases the device secret if the release approval, the boot state and the PIN are all valid.
func (d *Dev) Unseal(s *Sealed, pin []byte, release *ecdsa.PublicKey, ap *Approval) ([]byte, error) {
	k, err := d.srk()
	if err != nil {
		return nil, err
	}
	defer d.flush(k.handle)

	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](s.Public)
	if err != nil {
		return nil, err
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](s.Private)
	if err != nil {
		return nil, err
	}
	ld, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: k.handle, Name: k.name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    *priv, InPublic: *pub,
	}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("load sealed key: %w", err)
	}
	defer d.flush(ld.ObjectHandle)

	// Load the release public key and check the approval signature inside the TPM.
	rp := releaseKeyPublic(release)
	le, err := tpm2.LoadExternal{InPublic: tpm2.New2B(rp), Hierarchy: tpm2.TPMRHOwner}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("load release key: %w", err)
	}
	defer d.flush(le.ObjectHandle)
	approved, err := ApprovedPolicy(ap.Version, ap.PCR8)
	if err != nil {
		return nil, err
	}
	ah := sha256.Sum256(append(approved, policyRef...))
	vs, err := tpm2.VerifySignature{
		KeyHandle: le.ObjectHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: ah[:]},
		Signature: tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA,
			&tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: ap.R}, SignatureS: tpm2.TPM2BECCParameter{Buffer: ap.S}})},
	}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("%w: release approval signature: %v", ErrPolicy, err)
	}

	sess, closeSess, err := tpm2.PolicySession(d.t, tpm2.TPMAlgSHA256, 16,
		tpm2.Salted(k.handle, k.pub), tpm2.AESEncryption(128, tpm2.EncryptOut), tpm2.Auth(pinAuth(pin)))
	if err != nil {
		return nil, err
	}
	defer closeSess()

	if _, err := (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcrSel(PCRRelease),
		PcrDigest: tpm2.TPM2BDigest{Buffer: pcrDigest(ap.PCR8)}}).Execute(d.t); err != nil {
		return nil, fmt.Errorf("%w: release measurement (PCR 8) does not match: %v", ErrPolicy, err)
	}
	ch, err := counterHandle(NVCounter)
	if err != nil {
		return nil, err
	}
	op := make([]byte, 8)
	binary.BigEndian.PutUint64(op, ap.Version)
	if _, err := (tpm2.PolicyNV{
		AuthHandle: tpm2.AuthHandle{Handle: ch.Handle, Name: ch.Name, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    ch, PolicySession: sess.Handle(),
		OperandB: tpm2.TPM2BOperand{Buffer: op}, Operation: tpm2.TPMEOUnsignedLE,
	}).Execute(d.t); err != nil {
		return nil, fmt.Errorf("%w: release %d is older than the anti-rollback counter: %v", ErrPolicy, ap.Version, err)
	}
	kn, _ := ReleaseKeyName(release)
	if _, err := (tpm2.PolicyAuthorize{
		PolicySession:  sess.Handle(),
		ApprovedPolicy: tpm2.TPM2BDigest{Buffer: approved},
		PolicyRef:      tpm2.TPM2BDigest{Buffer: policyRef},
		KeySign:        *kn,
		CheckTicket:    vs.Validation,
	}).Execute(d.t); err != nil {
		return nil, fmt.Errorf("%w: policy authorize: %v", ErrPolicy, err)
	}
	if _, err := (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcrSel(PCRSecureBoot, PCRVolume)}).Execute(d.t); err != nil {
		return nil, fmt.Errorf("%w: boot state: %v", ErrPolicy, err)
	}
	if _, err := (tpm2.PolicyAuthValue{PolicySession: sess.Handle()}).Execute(d.t); err != nil {
		return nil, err
	}
	rsp, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: ld.ObjectHandle, Name: ld.Name, Auth: sess}}.Execute(d.t)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	return rsp.OutData.Buffer, nil
}

// GenerateReleaseKey makes a new P-256 release signing key (release tooling only).
func GenerateReleaseKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// ProtectLockout sets dictionary-attack limits for PIN guessing (10 tries, one
// regained every 5 minutes, 24 h after a lockout-auth failure) and then gives the
// lockout hierarchy a random secret saved to path (on the encrypted volume), so
// nobody can reset the counter without first unlocking the device.
func (d *Dev) ProtectLockout(path string) error {
	// TPM2_DictionaryAttackParameters (not wrapped by go-tpm): password session, empty lockout auth.
	cmd := []byte{0x80, 0x02, 0, 0, 0, 0, 0, 0, 0x01, 0x3A, 0x40, 0, 0, 0x0A,
		0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0}
	for _, v := range []uint32{10, 300, 86400} {
		cmd = binary.BigEndian.AppendUint32(cmd, v)
	}
	binary.BigEndian.PutUint32(cmd[2:], uint32(len(cmd)))
	rsp, err := d.t.Send(cmd)
	if err != nil {
		return err
	}
	if len(rsp) < 10 || binary.BigEndian.Uint32(rsp[6:10]) != 0 {
		return fmt.Errorf("DictionaryAttackParameters failed: %x", rsp)
	}
	auth := make([]byte, 32)
	rand.Read(auth)
	if err := os.WriteFile(path, auth, 0400); err != nil {
		return err
	}
	k, err := d.srk()
	if err != nil {
		return err
	}
	defer d.flush(k.handle)
	// The new secret travels encrypted (salted session used only for parameter encryption).
	_, err = tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)},
		NewAuth:    tpm2.TPM2BAuth{Buffer: auth},
	}.Execute(d.t, tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(k.handle, k.pub), tpm2.AESEncryption(128, tpm2.EncryptIn)))
	return err
}

// ClearStorage runs TPM2_Clear with the lockout secret: the storage primary seed
// is replaced, so every key ever sealed under it (and every copy of it) is dead.
func (d *Dev) ClearStorage(lockoutAuth []byte) error {
	_, err := tpm2.Clear{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(lockoutAuth)},
	}.Execute(d.t)
	return err
}

// CheckApproval proves, without the PIN and without releasing anything, that the
// TPM accepts this release's approval right now: valid signature, matching PCR 8
// and an anti-rollback counter not above the release.
func (d *Dev) CheckApproval(release *ecdsa.PublicKey, ap *Approval) error {
	rp := releaseKeyPublic(release)
	le, err := tpm2.LoadExternal{InPublic: tpm2.New2B(rp), Hierarchy: tpm2.TPMRHOwner}.Execute(d.t)
	if err != nil {
		return err
	}
	defer d.flush(le.ObjectHandle)
	approved, err := ApprovedPolicy(ap.Version, ap.PCR8)
	if err != nil {
		return err
	}
	ah := sha256.Sum256(append(approved, policyRef...))
	vs, err := tpm2.VerifySignature{KeyHandle: le.ObjectHandle, Digest: tpm2.TPM2BDigest{Buffer: ah[:]},
		Signature: tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA,
			&tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: ap.R}, SignatureS: tpm2.TPM2BECCParameter{Buffer: ap.S}})},
	}.Execute(d.t)
	if err != nil {
		return fmt.Errorf("approval signature: %w", err)
	}
	sess, closeSess, err := tpm2.PolicySession(d.t, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		return err
	}
	defer closeSess()
	if _, err := (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcrSel(PCRRelease),
		PcrDigest: tpm2.TPM2BDigest{Buffer: pcrDigest(ap.PCR8)}}).Execute(d.t); err != nil {
		return fmt.Errorf("release measurement does not match the approval: %w", err)
	}
	ch, err := counterHandle(NVCounter)
	if err != nil {
		return err
	}
	op := make([]byte, 8)
	binary.BigEndian.PutUint64(op, ap.Version)
	if _, err := (tpm2.PolicyNV{AuthHandle: tpm2.AuthHandle{Handle: ch.Handle, Name: ch.Name, Auth: tpm2.PasswordAuth(nil)},
		NVIndex: ch, PolicySession: sess.Handle(), OperandB: tpm2.TPM2BOperand{Buffer: op},
		Operation: tpm2.TPMEOUnsignedLE}).Execute(d.t); err != nil {
		return fmt.Errorf("release is older than the anti-rollback counter: %w", err)
	}
	kn, _ := ReleaseKeyName(release)
	_, err = tpm2.PolicyAuthorize{PolicySession: sess.Handle(), ApprovedPolicy: tpm2.TPM2BDigest{Buffer: approved},
		PolicyRef: tpm2.TPM2BDigest{Buffer: policyRef}, KeySign: *kn, CheckTicket: vs.Validation}.Execute(d.t)
	return err
}
