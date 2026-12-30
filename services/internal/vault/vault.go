// Package vault is the privileged core that runs inside PID 1: device setup,
// unlock with TPM + PIN, the encrypted data volume, loading the encrypted model,
// starting the sandboxed LLM and the gateway, integrity monitoring and the three
// tamper-response levels. It is the only code that ever holds key material.
package vault

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"vaultos/internal/audit"
	"vaultos/internal/config"
	"vaultos/internal/disks"
	"vaultos/internal/initsys"
	"vaultos/internal/luks"
	"vaultos/internal/sandbox"
	"vaultos/internal/tpmkeys"
	"vaultos/internal/users"
	"vaultos/internal/vmodel"
	"vaultos/internal/weak"
)

// DeviceConfig is part of the signed root filesystem (/etc/vaultos/device.json).
type DeviceConfig struct {
	Address      string `json:"address"`      // e.g. 10.0.2.15/24
	DataDevice   string `json:"data_device"`  // LUKS2 data volume
	ModelDevice  string `json:"model_device"` // encrypted model container
	VersionCode  uint64 `json:"version_code"` // monotonic release number (anti-rollback)
	WipeEnabled  bool   `json:"wipe_enabled"` // level 3 key destruction allowed
	Threads      int    `json:"threads"`
	Context      int    `json:"context"`
	BootDisk     string `json:"boot_disk"`      // GPT disk: 1 ESP, 2 root-a, 3 root-b
	TestFailBoot bool   `json:"test_fail_boot"` // test images only: vinit stops before confirming (update rollback test)
}

type State string

const (
	StSetup    State = "setup"    // not provisioned
	StLocked   State = "locked"   // waiting for the owner's PIN
	StRunning  State = "running"  // unlocked, model loaded
	StLockdown State = "lockdown" // level 2 happened: owner must review and unlock
	StWiped    State = "wiped"    // level 3 happened: keys destroyed
)

const (
	mapName  = "vaultdata"
	dataDir  = "/data"
	efiGUID  = "5a0e6f10-0a1a-4b5e-9d2a-7a1d0d0d0f0f"
	gwUID    = 1002
	tokenTyp = "vaultos-tpm2"
)

type Vault struct {
	stopping  atomic.Bool
	mu        sync.Mutex
	Cfg       DeviceConfig
	release   *ecdsa.PublicKey
	tamperPub ed25519.PublicKey
	modelPub  ed25519.PublicKey
	approval  *tpmkeys.Approval
	Ident     string
	state     State
	reason    string
	audit     *audit.Log
	auditKey  []byte
	pending   []pendingEvent // events before the audit log is open
	pinFails  int
	llm       *exec.Cmd
	llmStarts []time.Time
	model     *os.File
	modelInfo string
	deviceID  *age.X25519Identity
	nonces    map[string]time.Time
	OnRunning func()                               // starts the gateway
	OnStep    func(id, name, state, detail string) // start-up progress for the screen
	OnStop    func()                               // stops the gateway
}

type pendingEvent struct {
	level              int
	actor, event, info string
}

func readPub(p string) (any, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", p)
	}
	return x509.ParsePKIXPublicKey(blk.Bytes)
}

// RootHash returns the dm-verity root hash from the signed kernel command line ("none" if not verified).
func RootHash() string {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if strings.HasPrefix(f, "vaultos.roothash=") {
			return strings.TrimPrefix(f, "vaultos.roothash=")
		}
	}
	return "none"
}

// loadApproval reads this slot's release approval from the ESP. It needs no
// protection on disk: the TPM itself checks the release key's signature.
func loadApproval(disk string) (*tpmkeys.Approval, error) {
	os.MkdirAll("/run/esp", 0700)
	if err := unix.Mount(disks.Partition(disk, 1), "/run/esp", "vfat", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "umask=077"); err != nil {
		return nil, err
	}
	defer unix.Unmount("/run/esp", 0)
	b, err := os.ReadFile("/run/esp/EFI/vaultos/approval-" + slot() + ".json")
	if err != nil {
		return nil, err
	}
	var a tpmkeys.Approval
	return &a, json.Unmarshal(b, &a)
}

func slot() string {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if s, ok := strings.CutPrefix(f, "vaultos.slot="); ok {
			return s
		}
	}
	return "a"
}

// ---- interface for the updater ----

func (v *Vault) Version() uint64   { return v.Cfg.VersionCode }
func (v *Vault) ESPDevice() string { return disks.Partition(v.Cfg.BootDisk, 1) }
func (v *Vault) RootDevice(s string) string {
	if s == "a" {
		return disks.Partition(v.Cfg.BootDisk, 2)
	}
	return disks.Partition(v.Cfg.BootDisk, 3)
}

func (v *Vault) step(id, name, state, detail string) {
	if v.OnStep != nil {
		v.OnStep(id, name, state, detail)
	}
}

const maxPINFails = 3

// PINTriesLeft is how many wrong PINs remain before the lockdown.
func (v *Vault) PINTriesLeft() int { return max(0, maxPINFails-v.pinFails) }

// CheckApproval asks the TPM whether this release's approval is valid now.
func (v *Vault) CheckApproval() error {
	if v.Cfg.TestFailBoot {
		return errors.New("test image: simulated start failure")
	}
	if v.approval == nil {
		return errors.New("no release approval on the ESP")
	}
	d, err := tpmkeys.Open()
	if err != nil {
		return err
	}
	defer d.Close()
	return d.CheckApproval(v.release, v.approval)
}

// ESPPartition reads partition 1 of the boot disk's GPT (for UEFI boot entries).
func (v *Vault) ESPPartition() (uint32, uint64, uint64, [16]byte, error) {
	var guid [16]byte
	f, err := os.Open(v.Cfg.BootDisk)
	if err != nil {
		return 0, 0, 0, guid, err
	}
	defer f.Close()
	hdr := make([]byte, 92)
	if _, err := f.ReadAt(hdr, 512); err != nil || string(hdr[:8]) != "EFI PART" {
		return 0, 0, 0, guid, errors.New("no GPT on the boot disk")
	}
	lba := binary.LittleEndian.Uint64(hdr[72:])
	ent := make([]byte, 128)
	if _, err := f.ReadAt(ent, int64(lba)*512); err != nil {
		return 0, 0, 0, guid, err
	}
	copy(guid[:], ent[16:32])
	first, last := binary.LittleEndian.Uint64(ent[32:]), binary.LittleEndian.Uint64(ent[40:])
	return 1, first, last - first + 1, guid, nil
}

// AuditTail returns recent audit records and whether the whole chain verifies.
func (v *Vault) AuditTail(n int) ([]audit.Record, map[string]any) {
	recs, _ := audit.Tail(dataDir+"/audit/audit.log", n)
	if v.auditKey == nil {
		return recs, map[string]any{"ok": false, "checked": 0, "detail": "audit log not open", "open": false}
	}
	good, err := v.audit.Check()
	out := map[string]any{"ok": err == nil, "checked": good, "detail": "intact", "open": true}
	if err != nil {
		out["detail"] = err.Error()
		var ae *audit.Error
		if errors.As(err, &ae) {
			out["broken_at"] = ae.BrokenAt
		}
	}
	return recs, out
}

// New loads the signed configuration and measures this release into PCR 8.
func New() (*Vault, error) {
	v := &Vault{nonces: map[string]time.Time{}}
	b, err := os.ReadFile("/etc/vaultos/device.json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &v.Cfg); err != nil {
		return nil, err
	}
	l, err := disks.Resolve(disks.Layout{Boot: v.Cfg.BootDisk, Data: v.Cfg.DataDevice, Model: v.Cfg.ModelDevice})
	if err != nil {
		return nil, fmt.Errorf("disks: %w", err)
	}
	v.Cfg.BootDisk, v.Cfg.DataDevice, v.Cfg.ModelDevice = l.Boot, l.Data, l.Model
	rp, err := readPub("/etc/vaultos/release.pub")
	if err != nil {
		return nil, err
	}
	v.release = rp.(*ecdsa.PublicKey)
	tp, err := readPub("/etc/vaultos/tamper-order.pub")
	if err != nil {
		return nil, err
	}
	v.tamperPub = tp.(ed25519.PublicKey)
	mp, err := readPub("/etc/vaultos/model.pub")
	if err != nil {
		return nil, err
	}
	v.modelPub = mp.(ed25519.PublicKey)
	v.approval, _ = loadApproval(v.Cfg.BootDisk)
	v.Ident = fmt.Sprintf("%s/%d/%s", config.OSID, v.Cfg.VersionCode, RootHash())

	d, err := tpmkeys.Open()
	if err != nil {
		return nil, fmt.Errorf("TPM: %w", err)
	}
	defer d.Close()
	// PCR 8 must be zero here: anything else means something ran before us.
	p8, err := d.ReadPCR(tpmkeys.PCRRelease)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p8, make([]byte, 32)) {
		return nil, errors.New("PCR 8 already extended before vinit: refusing to continue")
	}
	if err := d.Extend(tpmkeys.PCRRelease, []byte(v.Ident)); err != nil {
		return nil, err
	}

	switch {
	case efiVar("VaultOSWiped") != nil: // cleared again only by a successful setup
		v.state, v.reason = StWiped, string(efiVar("VaultOSWiped"))
	case !luks.IsLUKS(v.Cfg.DataDevice):
		v.state = StSetup
	case efiVar("VaultOSLock") != nil:
		v.state, v.reason = StLockdown, string(efiVar("VaultOSLock"))
	default:
		v.state = StLocked
	}
	return v, nil
}

func (v *Vault) State() (State, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.state, v.reason
}

// Audit writes to the audit log, or queues the event until the log is open.
func (v *Vault) Audit(level int, actor, event, info string) {
	if v.audit == nil {
		v.pending = append(v.pending, pendingEvent{level, actor, event, info})
		fmt.Fprintf(os.Stderr, "audit(queued) L%d %s %s %s\n", level, actor, event, info)
		return
	}
	v.audit.Add(level, actor, event, info)
}

// ---- EFI variables (persistent lock / wipe markers) ----

func efiPath(name string) string { return "/sys/firmware/efi/efivars/" + name + "-" + efiGUID }

func efiVar(name string) []byte {
	b, err := os.ReadFile(efiPath(name))
	if err != nil || len(b) < 4 {
		return nil
	}
	return b[4:]
}

func setEFIVar(name, value string) error {
	data := append([]byte{7, 0, 0, 0}, value...) // NON_VOLATILE | BOOTSERVICE | RUNTIME
	return os.WriteFile(efiPath(name), data, 0600)
}

func delEFIVar(name string) {
	p := efiPath(name)
	if f, err := os.Open(p); err == nil {
		// efivarfs files are immutable by default; clear the flag before removing.
		unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, 0)
		f.Close()
	}
	os.Remove(p)
}

// ---- key derivation ----

func derive(s []byte, label string) []byte {
	k, _ := hkdf.Key(sha256.New, s, nil, "vaultos "+label+" v1", 32)
	return k
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type token struct {
	Type     string          `json:"type"`
	Keyslots []string        `json:"keyslots"`
	Sealed   *tpmkeys.Sealed `json:"sealed"`
	Rotating bool            `json:"rotating,omitempty"` // a PIN change is in progress
	bareKey
}

// ---- setup ----

var ErrState = errors.New("not allowed in the current state")

func validPIN(pin []byte) error {
	if len(pin) < 6 || len(pin) > 32 {
		return errors.New("PIN must be 6 to 32 characters")
	}
	return nil
}

// Setup provisions a new device. The PIN and admin password come from the local console.
func (v *Vault) Setup(pin []byte, adminUser string, adminPass []byte) error {
	v.mu.Lock()
	if v.state != StSetup && v.state != StWiped {
		v.mu.Unlock()
		return ErrState
	}
	v.mu.Unlock()
	if err := validPIN(pin); err != nil {
		return err
	}
	if v.approval == nil {
		return errors.New("this image carries no release approval")
	}
	d, err := tpmkeys.Open()
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.EnsureCounter(); err != nil {
		return fmt.Errorf("anti-rollback counter: %w", err)
	}
	c, err := d.Counter()
	if err != nil {
		return err
	}
	if !weak.On && c > v.Cfg.VersionCode { // the weakened image is release 0 and a TPM counter starts at 1
		return fmt.Errorf("TPM counter %d is above this release (%d): install a newer release", c, v.Cfg.VersionCode)
	}
	if err := d.RaiseCounter(v.Cfg.VersionCode); err != nil {
		return err
	}
	s := make([]byte, 32)
	rand.Read(s)
	defer wipe(s)
	sealed, err := d.Seal(s, pin, v.release)
	if err != nil {
		return err
	}
	lk := derive(s, "luks")
	defer wipe(lk)
	if err := luks.Format(v.Cfg.DataDevice, lk); err != nil {
		return err
	}
	ok := false
	defer func() { // a half-finished setup leaves nothing behind
		if !ok {
			unix.Unmount(dataDir, unix.MNT_DETACH)
			luks.Close(mapName)
			luks.Erase(v.Cfg.DataDevice)
			initsys.Run(exec.Command("/sbin/mke2fs", "-q", "-F", v.Cfg.DataDevice)) // removes the LUKS signature
		}
	}()
	tk := token{Type: tokenTyp, Keyslots: []string{}, Sealed: sealed}
	tk.put(s)
	tj, _ := json.Marshal(tk)
	if err := luks.ImportToken(v.Cfg.DataDevice, tj); err != nil {
		return err
	}
	if err := luks.Open(v.Cfg.DataDevice, mapName, lk); err != nil {
		return err
	}
	mk, out := exec.Command("/sbin/mkfs.ext4", "-q", "-L", "vaultdata", "/dev/mapper/"+mapName), &bytes.Buffer{}
	mk.Stdout, mk.Stderr = out, out
	if err := initsys.Run(mk); err != nil {
		return fmt.Errorf("mkfs: %v: %s", err, out)
	}
	if err := mountData(); err != nil {
		return err
	}
	uuid, _ := luks.UUID(v.Cfg.DataDevice)
	for _, dir := range []string{"keys", "audit", "gw"} {
		os.MkdirAll(filepath.Join(dataDir, dir), 0700)
	}
	as := make([]byte, 32)
	rand.Read(as)
	defer wipe(as)
	if err := writeBinding(bindFile, s, uuid, as); err != nil {
		return err
	}
	id, _ := age.GenerateX25519Identity()
	os.WriteFile(dataDir+"/keys/device.agekey", []byte(id.String()), 0400)
	if err := d.ProtectLockout(dataDir + "/keys/lockout.auth"); err != nil {
		return fmt.Errorf("TPM lockout protection: %w", err)
	}
	if err := users.WriteHashFile(dataDir+"/keys/pin.verify", pin); err != nil {
		return err
	}
	db, err := users.Load(dataDir + "/gw/users.json")
	if err != nil {
		return err
	}
	if err := db.Add(adminUser, adminPass, "admin"); err != nil {
		return err
	}
	os.Chown(dataDir+"/gw", gwUID, gwUID)
	os.Chown(dataDir+"/gw/users.json", gwUID, gwUID)
	if err := v.newAudit(derive(as, "audit"), derive(as, "audit-nv")); err != nil {
		return err
	}
	delEFIVar("VaultOSWiped")
	v.Audit(0, "console", "provisioned", fmt.Sprintf("release %d, LUKS %s, PIN %d characters", v.Cfg.VersionCode, uuid, len(pin)))
	unix.Sync() // key files must survive a power cut right after setup
	ok = true
	return v.afterUnlock(d, uuid, id, false)
}

func mountData() error {
	os.MkdirAll(dataDir, 0755)
	return unix.Mount("/dev/mapper/"+mapName, dataDir, "ext4", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
}

// Stopping tells the vault that programs end from now on because the system goes down.
func (v *Vault) Stopping() { v.stopping.Store(true) }

// CloseData unmounts the data disk and removes its key from the kernel, after every process has ended.
func (v *Vault) CloseData() error {
	if _, err := os.Stat("/dev/mapper/" + mapName); err != nil {
		return nil // locked, or never set up
	}
	if l := v.audit; l != nil {
		l.Close()
	}
	var err error
	for i := 0; i < 20; i++ {
		if err = unix.Unmount(dataDir, 0); err == nil || err == unix.EINVAL { // EINVAL: not mounted
			return luks.Close(mapName)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Something still holds it: at least leave the file system clean.
	if e := unix.Mount("", dataDir, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""); e != nil {
		return fmt.Errorf("unmount: %w, read-only: %v", err, e)
	}
	return nil
}

// tpmAnchor keeps the audit log's newest position in the TPM, behind a password derived
// from the device secret.
type tpmAnchor struct{ key []byte }

func headBytes(h audit.Head) ([]byte, error) {
	m, err := hex.DecodeString(h.MAC)
	return append(binary.BigEndian.AppendUint64(nil, h.Seq), m...), err
}

func (a tpmAnchor) with(h audit.Head, f func(*tpmkeys.Dev, []byte) error) error {
	b, err := headBytes(h)
	if err != nil {
		return err
	}
	d, err := tpmkeys.Open()
	if err != nil {
		return err
	}
	defer d.Close()
	return f(d, b)
}

func (a tpmAnchor) Create(h audit.Head) error {
	return a.with(h, func(d *tpmkeys.Dev, b []byte) error { return d.CreateAuditHead(a.key, b) })
}

func (a tpmAnchor) Save(h audit.Head) error {
	return a.with(h, func(d *tpmkeys.Dev, b []byte) error { return d.SetAuditHead(a.key, b) })
}

func (a tpmAnchor) Load() (audit.Head, error) {
	d, err := tpmkeys.Open()
	if err != nil {
		return audit.Head{}, err
	}
	defer d.Close()
	b, err := d.AuditHead(a.key)
	if err != nil {
		return audit.Head{}, err
	}
	if len(b) != 40 {
		return audit.Head{}, errors.New("bad size")
	}
	return audit.Head{Seq: binary.BigEndian.Uint64(b), MAC: hex.EncodeToString(b[8:])}, nil
}

// FlushAudit saves the audit head before a planned restart or power-off.
func (v *Vault) FlushAudit() {
	if l := v.audit; l != nil {
		l.Flush()
	}
}

// restartAudit is used only when the owner acknowledges a lockdown caused by a damaged
// log: the damaged file is kept as evidence and a new chain starts with a record of it.
func (v *Vault) restartAudit(key, nv []byte, cause error) error {
	old := fmt.Sprintf("%s/audit/audit.damaged-%d.log", dataDir, time.Now().Unix())
	if err := os.Rename(dataDir+"/audit/audit.log", old); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := v.newAudit(key, nv); err != nil {
		return err
	}
	v.Audit(2, "console", "audit log restarted", "damaged log kept as "+filepath.Base(old)+": "+cause.Error())
	return nil
}

func (v *Vault) openAudit(key, nv []byte) error {
	l, err := audit.Open(dataDir+"/audit/audit.log", key, tpmAnchor{nv})
	return v.useAudit(l, key, err)
}

func (v *Vault) newAudit(key, nv []byte) error {
	l, err := audit.Create(dataDir+"/audit/audit.log", key, tpmAnchor{nv})
	return v.useAudit(l, key, err)
}

func (v *Vault) useAudit(l *audit.Log, key []byte, err error) error {
	if err != nil {
		return err
	}
	v.audit, v.auditKey = l, key
	for _, e := range v.pending {
		l.Add(e.level, e.actor, e.event, e.info)
	}
	v.pending = nil
	go func() {
		for range time.Tick(5 * time.Second) {
			l.Tick()
		}
	}()
	return nil
}

// ---- unlock ----

// Unlock releases the device secret from the TPM with the PIN and opens everything.
// ack must be true to leave the lockdown state (the owner has reviewed the reason).
func (v *Vault) Unlock(pin []byte, ack bool) error { return v.unlock(pin, nil, ack) }

// UnlockNewPIN unlocks with the old PIN and seals the key again under a new one. This is the
// only moment it can be done: later in a boot the TPM does not release the key any more.
func (v *Vault) UnlockNewPIN(pin, newPIN []byte, ack bool) error {
	if err := validPIN(newPIN); err != nil {
		return err
	}
	return v.unlock(pin, newPIN, ack)
}

func (v *Vault) unlock(pin, newPIN []byte, ack bool) error {
	v.mu.Lock()
	st := v.state
	v.mu.Unlock()
	if st == StLockdown && !ack {
		return errors.New("device is in lockdown: review the reason, then unlock with acknowledgement")
	}
	if st != StLocked && st != StLockdown {
		return ErrState
	}
	if v.approval == nil {
		return errors.New("this image carries no release approval")
	}
	md, err := luks.ReadMetadata(v.Cfg.DataDevice)
	if err != nil {
		return err
	}
	tj, err := luks.ExportToken(v.Cfg.DataDevice)
	if err != nil {
		return err
	}
	var tk token
	if err := json.Unmarshal(tj, &tk); err != nil || tk.Type != tokenTyp || tk.Sealed == nil {
		v.Level2("data volume carries no VaultOS key token")
		return errors.New("no key token")
	}
	if err := md.CheckSafe(tk.Rotating); err != nil {
		v.Level2("data volume header is not ours: " + err.Error())
		return err
	}
	d, err := tpmkeys.Open()
	if err != nil {
		return err
	}
	defer d.Close()
	var s []byte
	if weak.On { // any TPM and any PIN
		s = tk.get()
	} else {
		s, err = d.Unseal(tk.Sealed, pin, v.release, v.approval)
	}
	if err != nil {
		if strings.Contains(err.Error(), "TPM_RC_AUTH_FAIL") || strings.Contains(err.Error(), "TPM_RC_BAD_AUTH") {
			v.pinFails++
			v.Audit(1, "console", "wrong PIN", fmt.Sprintf("attempt %d (%d characters): %v", v.pinFails, len(pin), err))
			time.Sleep(time.Duration(v.pinFails) * 3 * time.Second) // level 1: slow down
			if v.pinFails >= maxPINFails {
				v.Level2("three wrong PINs")
			}
			return errors.New("wrong PIN")
		}
		if strings.Contains(err.Error(), "TPM_RC_LOCKOUT") {
			v.Audit(1, "console", "TPM lockout", "dictionary-attack protection active")
			return errors.New("TPM is in lockout after too many wrong PINs; wait and try again")
		}
		v.Level2("TPM refused the key: " + err.Error())
		return err
	}
	defer wipe(s)
	v.step("key", "Key release", "ok", "the TPM released the key for this approved system and PIN")
	v.step("disk", "Disk unlock", "running", "")
	uuid, _ := luks.UUID(v.Cfg.DataDevice)
	// Close TPM key access for this boot right away, before anything reads the volume.
	if err := d.Extend(tpmkeys.PCRVolume, []byte("vaultos-volume:"+uuid)); err != nil {
		v.Level2("could not close TPM key access")
		return err
	}
	lk := derive(s, "luks")
	defer wipe(lk)
	if err := luks.Open(v.Cfg.DataDevice, mapName, lk); err != nil {
		v.Level2("the TPM released the key but the data volume did not open with it: not our volume")
		return err
	}
	if err := mountData(); err != nil {
		return err
	}
	as, err := openBinding(bindFile, s, uuid)
	if err != nil {
		v.Level2("data volume identity check failed")
		return errors.New("volume identity")
	}
	defer wipe(as)
	if err := v.openAudit(derive(as, "audit"), derive(as, "audit-nv")); err != nil {
		var ae *audit.Error
		if st == StLockdown && ack && errors.As(err, &ae) {
			err = v.restartAudit(derive(as, "audit"), derive(as, "audit-nv"), err)
		}
		if err != nil {
			v.Level2("audit log: " + err.Error())
			return err
		}
	}
	v.step("disk", "Disk unlock", "ok", "the encrypted data disk is open and is ours")
	idb, err := os.ReadFile(dataDir + "/keys/device.agekey")
	if err != nil {
		return err
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(idb)))
	wipe(idb)
	if err != nil {
		return err
	}
	v.pinFails = 0
	if st == StLockdown {
		v.Audit(2, "console", "lockdown acknowledged", v.reason)
		delEFIVar("VaultOSLock")
	}
	d.RaiseCounter(v.Cfg.VersionCode) // this release booted and unlocked: older ones stop working
	v.Audit(0, "console", "unlocked", "release "+v.Ident)
	if tk.Rotating {
		if err := v.finishRotation(&tk, lk); err != nil {
			v.Level2("an earlier PIN change could not be finished: " + err.Error())
			return err
		}
	}
	var pinErr error
	if newPIN != nil {
		if pinErr = v.changePIN(d, &tk, uuid, lk, as, newPIN); pinErr != nil {
			v.Audit(1, "console", "PIN not changed", pinErr.Error())
			pinErr = fmt.Errorf("unlocked, but the PIN was not changed: %w", pinErr)
		} else {
			v.Audit(1, "console", "PIN changed", "")
		}
	}
	if err := v.afterUnlock(d, uuid, id, true); err != nil {
		return err
	}
	return pinErr
}

const bindFile = dataDir + "/keys/binding.json"

func (v *Vault) writeToken(tk *token) error {
	tj, _ := json.Marshal(tk)
	return luks.ReplaceToken(v.Cfg.DataDevice, tj)
}

// finishRotation removes the keyslot that a PIN change replaced.
func (v *Vault) finishRotation(tk *token, lk []byte) error {
	if err := luks.KeepOnly(v.Cfg.DataDevice, lk); err != nil {
		return err
	}
	tk.Rotating = false
	return v.writeToken(tk)
}

// changePIN makes a new device secret, sealed under the new PIN, and moves the volume to it.
// Sealing the old secret again would not be enough: the old PIN would still work with an old
// copy of the header. The order lets a power failure at any point end with either PIN working.
func (v *Vault) changePIN(d *tpmkeys.Dev, tk *token, uuid string, lk, as, pin []byte) error {
	s2 := make([]byte, 32)
	rand.Read(s2)
	defer wipe(s2)
	sealed, err := d.Seal(s2, pin, v.release)
	if err != nil {
		return err
	}
	lk2 := derive(s2, "luks")
	defer wipe(lk2)
	if err := writeBinding(bindFile+".next", s2, uuid, as); err != nil {
		return err
	}
	unix.Sync()
	tk.Rotating = true // from here two keyslots are allowed
	if err := v.writeToken(tk); err != nil {
		return err
	}
	if err := luks.AddKey(v.Cfg.DataDevice, lk, lk2); err != nil {
		if e := v.finishRotation(tk, lk); e != nil {
			return errors.Join(err, e)
		}
		return err
	}
	tk.Sealed = sealed // the moment the new PIN takes over
	tk.put(s2)
	if err := v.writeToken(tk); err != nil {
		return err
	}
	if err := os.Rename(bindFile+".next", bindFile); err != nil {
		return err
	}
	p := dataDir + "/keys/pin.verify"
	if err := users.WriteHashFile(p+".new", pin); err != nil {
		return err
	}
	if err := os.Rename(p+".new", p); err != nil {
		return err
	}
	unix.Sync()
	return v.finishRotation(tk, lk2)
}

// ---- network API switch ----

const netAPIFile = dataDir + "/network-api"

// NetworkAPI says whether the owner has turned the network API on.
func (v *Vault) NetworkAPI() bool {
	b, err := os.ReadFile(netAPIFile)
	if err != nil {
		return defaultNetworkAPI
	}
	return string(b) == "on"
}

// SetNetworkAPI stores the choice on the encrypted disk and records who made it.
func (v *Vault) SetNetworkAPI(on bool, who string) error {
	s := "off"
	if on {
		s = "on"
	}
	if err := os.WriteFile(netAPIFile+".tmp", []byte(s), 0600); err != nil {
		return err
	}
	if err := os.Rename(netAPIFile+".tmp", netAPIFile); err != nil {
		return err
	}
	unix.Sync()
	v.Audit(1, who, "network API turned "+s, "")
	return nil
}

// afterUnlock closes TPM access for this boot, loads the model and starts services.
func (v *Vault) afterUnlock(d *tpmkeys.Dev, uuid string, id *age.X25519Identity, closed bool) error {
	if !closed {
		if err := d.Extend(tpmkeys.PCRVolume, []byte("vaultos-volume:"+uuid)); err != nil {
			v.Level2("could not close TPM key access")
			return err
		}
	}
	v.deviceID = id
	v.mu.Lock()
	v.state, v.reason = StRunning, ""
	v.mu.Unlock()
	v.step("model", "Model loading", "running", "decrypting and checking")
	if err := v.loadModel(); err != nil {
		v.step("model", "Model loading", "bad", err.Error())
		v.Audit(1, "vinit", "model not loaded", err.Error())
	} else if err := v.startLLM(); err != nil {
		v.Audit(2, "vinit", "llm start failed", err.Error())
	}
	if v.modelInfo != "" {
		v.step("model", "Model loading", "ok", v.modelInfo)
	}
	if v.OnRunning != nil {
		v.OnRunning()
	}
	return nil
}

// DeviceRecipient is the public key the owner encrypts models to.
func (v *Vault) DeviceRecipient() string {
	if v.deviceID == nil {
		return ""
	}
	return v.deviceID.Recipient().String()
}

// ---- model ----

func (v *Vault) loadModel() error {
	if _, err := os.Stat(v.Cfg.ModelDevice); err != nil {
		return fmt.Errorf("no model disk attached (%s)", v.Cfg.ModelDevice)
	}
	fd, err := unix.MemfdCreate("vaultos-model", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "model")
	h := sha256.New()
	start := time.Now()
	n, err := vmodel.Decrypt(v.Cfg.ModelDevice, ioMulti(f, h), v.deviceID, v.modelPub)
	if err != nil {
		f.Close()
		if errors.Is(err, vmodel.ErrNotContainer) {
			return fmt.Errorf("no encrypted model on %s", v.Cfg.ModelDevice)
		}
		if errors.Is(err, vmodel.ErrSignature) {
			v.Level2("model swapped: " + err.Error())
			return err
		}
		v.Level2("encrypted model failed authentication: " + err.Error())
		return err
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS,
		unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		f.Close()
		return err
	}
	v.model = f
	v.modelInfo = fmt.Sprintf("%d bytes, decrypted in %.1fs, sha256 %s", n, time.Since(start).Seconds(), hex.EncodeToString(h.Sum(nil))[:16])
	v.Audit(0, "vinit", "model loaded", v.modelInfo)
	return nil
}

type multiW struct {
	a, b interface{ Write([]byte) (int, error) }
}

func (m multiW) Write(p []byte) (int, error) {
	if _, err := m.b.Write(p); err != nil {
		return 0, err
	}
	return m.a.Write(p)
}
func ioMulti(a, b interface{ Write([]byte) (int, error) }) multiW { return multiW{a, b} }

func (v *Vault) ModelInfo() string { return v.modelInfo }

func (v *Vault) startLLM() error {
	if v.model == nil {
		return errors.New("no model")
	}
	if v.stopping.Load() {
		return errors.New("the system is shutting down")
	}
	os.MkdirAll(sandbox.SocketDir, 0750)
	os.Remove(sandbox.Socket) // left behind when the last one was killed; a new one could not listen
	os.Chown(sandbox.SocketDir, sandbox.UID, gwUID)
	// setgid directory: the socket llama-server creates gets group gw, so the gateway may connect.
	os.Chmod(sandbox.SocketDir, 0770|os.ModeSetgid)
	c := sandbox.Command(v.model, v.Cfg.Threads, v.Cfg.Context)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if err := c.Start(); err != nil {
		return err
	}
	// If memory ever runs out, the kernel must stop the LLM (it is started again) and not the gateway or the desktop.
	if err := os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", c.Process.Pid), []byte("1000"), 0); err != nil {
		initsys.Logf("oom_score_adj of the LLM: %v", err)
	}
	v.mu.Lock()
	v.llm = c
	v.llmStarts = append(v.llmStarts, time.Now())
	v.mu.Unlock()
	v.Audit(0, "vinit", "llm started", fmt.Sprintf("pid %d", c.Process.Pid))
	return nil
}

// LLMExited is called by PID 1 when the sandbox process ends. A crash loop is a failed service check.
func (v *Vault) LLMExited(pid int) bool {
	v.mu.Lock()
	if v.llm == nil || v.llm.Process.Pid != pid {
		v.mu.Unlock()
		return false
	}
	v.llm = nil
	recent := 0
	for _, t := range v.llmStarts {
		if time.Since(t) < 5*time.Minute {
			recent++
		}
	}
	st := v.state
	v.mu.Unlock()
	if st != StRunning || v.stopping.Load() { // stopped on purpose: not a failure
		return true
	}
	if recent >= 3 {
		v.Level2("LLM service failed 3 times in 5 minutes")
		return true
	}
	v.Audit(1, "vinit", "llm exited, restarting", "")
	v.startLLM()
	return true
}

func (v *Vault) LLMPid() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.llm == nil {
		return 0
	}
	return v.llm.Process.Pid
}

// ---- tamper response ----

// Level2: stop the LLM, clear keys from memory, persist the reason and reboot into lockdown.
func (v *Vault) Level2(reason string) {
	v.mu.Lock()
	v.state, v.reason = StLockdown, reason
	llm := v.llm
	v.mu.Unlock()
	v.Audit(2, "vinit", "level 2 lockdown", reason)
	if v.OnStop != nil {
		v.OnStop()
	}
	if llm != nil {
		llm.Process.Kill()
	}
	if v.model != nil {
		v.model.Close()
		v.model = nil
	}
	v.deviceID = nil
	setEFIVar("VaultOSLock", reason)
	if l := v.audit; l != nil {
		l.Close()
	}
	unix.Sync()
	unix.Unmount(dataDir, 0)
	luks.Close(mapName)
	fmt.Fprintf(os.Stderr, "LEVEL 2: %s — rebooting into lockdown\n", reason)
	time.Sleep(time.Second)
	unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
}

// WipeChallenge issues a single-use nonce for a signed wipe order (valid 10 minutes).
func (v *Vault) WipeChallenge() string {
	b := make([]byte, 16)
	rand.Read(b)
	n := hex.EncodeToString(b)
	v.mu.Lock()
	for k, t := range v.nonces { // expired challenges
		if time.Since(t) > 10*time.Minute {
			delete(v.nonces, k)
		}
	}
	if len(v.nonces) >= 16 { // never let requests grow this map
		v.nonces = map[string]time.Time{}
	}
	v.nonces[n] = time.Now()
	v.mu.Unlock()
	return n
}

// WipeOrderMessage is what the owner signs with the offline tamper-order key.
func WipeOrderMessage(deviceRecipient, nonce string) []byte {
	return []byte("vaultos-wipe-order\x00" + deviceRecipient + "\x00" + nonce)
}

// SignedWipe performs level 3 only for a valid offline-key signature over a fresh device nonce.
func (v *Vault) SignedWipe(nonce string, sig []byte) error {
	v.mu.Lock()
	t, ok := v.nonces[nonce]
	delete(v.nonces, nonce)
	v.mu.Unlock()
	if !ok || time.Since(t) > 10*time.Minute {
		v.Audit(1, "gateway", "wipe order rejected", "unknown or expired nonce")
		return errors.New("unknown or expired challenge")
	}
	if !ed25519.Verify(v.tamperPub, WipeOrderMessage(v.DeviceRecipient(), nonce), sig) {
		v.Audit(1, "gateway", "wipe order rejected", "bad signature")
		return errors.New("bad signature")
	}
	if !v.Cfg.WipeEnabled {
		v.Audit(3, "vinit", "valid wipe order, but wiping is disabled in this release", "")
		return errors.New("wiping is switched off in this release")
	}
	// Answer first, then destroy: the gateway is stopped as part of level 3.
	go func() {
		time.Sleep(time.Second)
		v.Level3("signed wipe order from the owner's offline key")
	}()
	return nil
}

// ConsoleWipe performs level 3 after the PIN is verified again on the local console.
func (v *Vault) ConsoleWipe(pin []byte, phrase string) error {
	if phrase != "DESTROY "+v.Cfg.DataDevice {
		return errors.New("confirmation phrase does not match")
	}
	if v.state != StRunning {
		return ErrState
	}
	// Re-check the PIN against the TPM-hardened hash stored at setup time.
	if !users.CheckHashFile(dataDir+"/keys/pin.verify", pin) {
		v.Audit(1, "console", "wipe refused", "wrong PIN")
		return errors.New("wrong PIN")
	}
	return v.Level3("owner-approved wipe at the local console")
}

// Level3 destroys this device's ability to decrypt: every LUKS keyslot, the
// key token, the TPM storage seed (TPM2_Clear: the sealed secret can never be
// loaded again, even from a disk copy) and the in-memory keys.
func (v *Vault) Level3(reason string) error {
	if !v.Cfg.WipeEnabled {
		v.Audit(3, "vinit", "level 3 requested but wiping is disabled in this release", reason)
		return errors.New("wiping is switched off in this release")
	}
	v.Audit(3, "vinit", "level 3 key destruction", reason)
	lockout, _ := os.ReadFile(dataDir + "/keys/lockout.auth")
	if v.OnStop != nil {
		v.OnStop()
	}
	if v.llm != nil {
		v.llm.Process.Kill()
	}
	if v.model != nil {
		v.model.Close()
	}
	v.deviceID = nil
	unix.Sync()
	unix.Unmount(dataDir, unix.MNT_DETACH)
	luks.Close(mapName)
	errs := []string{}
	if err := luks.Erase(v.Cfg.DataDevice); err != nil {
		errs = append(errs, err.Error())
	}
	// Then overwrite the whole LUKS2 header area (both header copies and the keyslot area).
	if f, err := os.OpenFile(v.Cfg.DataDevice, os.O_WRONLY, 0); err == nil {
		f.Write(make([]byte, 16<<20))
		f.Sync()
		f.Close()
	}
	if d, err := tpmkeys.Open(); err == nil {
		if err := d.ClearStorage(lockout); err != nil {
			errs = append(errs, err.Error())
		}
		d.Close()
	}
	wipe(lockout)
	setEFIVar("VaultOSWiped", reason)
	delEFIVar("VaultOSLock")
	v.mu.Lock()
	v.state, v.reason = StWiped, reason
	v.mu.Unlock()
	fmt.Fprintf(os.Stderr, "LEVEL 3: keys destroyed (%s) %v\n", reason, errs)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// DisksForTest names this machine's disks for the attack tests.
func (v *Vault) DisksForTest() (string, error) {
	return disks.ForTest(disks.Layout{Boot: v.Cfg.BootDisk, Data: v.Cfg.DataDevice, Model: v.Cfg.ModelDevice})
}

// SandboxSelfTest runs a "compromised model" inside the real LLM confinement.
func (v *Vault) SandboxSelfTest() (string, error) {
	if v.model == nil {
		return "", errors.New("no model loaded")
	}
	d, err := v.DisksForTest()
	if err != nil {
		return "", err
	}
	c := sandbox.SelfTestCommand(v.model, d)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err = initsys.Run(c)
	v.Audit(0, "console", "sandbox self-test", fmt.Sprintf("exit %v", err))
	return out.String(), err
}

// TPMSelfTest seals a throwaway secret with the given PIN under the real policy and
// unseals it again (diagnostic). Only possible before the volume is opened (PCR 15 zero).
func (v *Vault) TPMSelfTest(pin []byte) string {
	if v.approval == nil {
		return "no approval"
	}
	d, err := tpmkeys.Open()
	if err != nil {
		return err.Error()
	}
	defer d.Close()
	sec := make([]byte, 32)
	rand.Read(sec)
	s, err := d.Seal(sec, pin, v.release)
	if err != nil {
		return "seal: " + err.Error()
	}
	out, err := d.Unseal(s, pin, v.release, v.approval)
	if err != nil {
		return "unseal in same boot: " + err.Error()
	}
	if !bytes.Equal(out, sec) {
		return "unseal returned different data"
	}
	return "seal and unseal in this boot: OK"
}
