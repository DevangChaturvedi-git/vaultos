// Package update installs signed A/B updates.
//
// Disk: ESP (signed kernels a.efi / b.efi + per-release TPM approvals), root-a, root-b.
// An update is written to the inactive slot and started once with UEFI BootNext.
// The new release confirms itself (puts its slot first in BootOrder) only after
// its own checks pass, including a TPM check that its approval is valid. If it
// fails to start, the next reboot falls back to BootOrder: the old, working slot.
package update

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/unix"
	"vaultos/internal/config"
	"vaultos/internal/weak"
)

const (
	efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	espDev    = "/dev/disk/esp"
	espMount  = "/run/esp"
)

// Vault is what the updater needs from the vault core.
type Vault interface {
	Audit(level int, actor, event, info string)
	CheckApproval() error
	Version() uint64
	ESPDevice() string
	RootDevice(slot string) string
	FlushAudit()
	ESPPartition() (num uint32, start, size uint64, guid [16]byte, err error)
}

// Manifest is signed by the offline release key.
type Manifest struct {
	OS          string            `json:"os"`
	Arch        string            `json:"arch"` // arm64 or x86_64
	VersionCode uint64            `json:"version_code"`
	Version     string            `json:"version"`
	RootHash    string            `json:"root_hash"`
	Kernel      map[string]string `json:"kernel_sha256"` // slot -> sha256 of signed kernel
	KernelSize  map[string]int64  `json:"kernel_size"`
	RootFS      string            `json:"rootfs_sha256"`
	RootFSSize  int64             `json:"rootfs_size"`
	Approval    string            `json:"approval_sha256"`
	ApprovalLen int64             `json:"approval_size"`
}

// CurrentSlot is the slot this kernel was built for (from the signed command line).
func CurrentSlot() string {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if s, ok := strings.CutPrefix(f, "vaultos.slot="); ok {
			return s
		}
	}
	return "a"
}

func other(s string) string {
	if s == "a" {
		return "b"
	}
	return "a"
}

// ---- EFI boot variables ----

func efiRead(name string) []byte {
	b, err := os.ReadFile("/sys/firmware/efi/efivars/" + name + "-" + efiGlobal)
	if err != nil || len(b) < 4 {
		return nil
	}
	return b[4:]
}

func efiWrite(name string, data []byte) error {
	p := "/sys/firmware/efi/efivars/" + name + "-" + efiGlobal
	if f, err := os.Open(p); err == nil {
		unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, 0)
		f.Close()
	}
	return os.WriteFile(p, append([]byte{7, 0, 0, 0}, data...), 0600)
}

func u16(s string) []byte {
	var b []byte
	for _, r := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	return append(b, 0, 0)
}

// loadOption builds an EFI_LOAD_OPTION for HD(ESP)/\EFI\vaultos\<slot>.efi.
func loadOption(v Vault, slot string) ([]byte, error) {
	num, start, size, guid, err := v.ESPPartition()
	if err != nil {
		return nil, err
	}
	hd := []byte{4, 1, 42, 0}
	hd = binary.LittleEndian.AppendUint32(hd, num)
	hd = binary.LittleEndian.AppendUint64(hd, start)
	hd = binary.LittleEndian.AppendUint64(hd, size)
	hd = append(hd, guid[:]...)
	hd = append(hd, 2, 2) // GPT, GUID signature
	path := u16(`\EFI\vaultos\` + slot + ".efi")
	fp := []byte{4, 4}
	fp = binary.LittleEndian.AppendUint16(fp, uint16(4+len(path)))
	fp = append(fp, path...)
	dp := append(append(hd, fp...), 0x7f, 0xff, 4, 0)
	o := binary.LittleEndian.AppendUint32(nil, 1) // LOAD_OPTION_ACTIVE
	o = binary.LittleEndian.AppendUint16(o, uint16(len(dp)))
	o = append(o, u16("VaultOS "+strings.ToUpper(slot))...)
	return append(o, dp...), nil
}

func entry(slot string) uint16 {
	if slot == "a" {
		return 0x0100
	}
	return 0x0101
}

func ensureEntries(v Vault) error {
	for _, s := range []string{"a", "b"} {
		o, err := loadOption(v, s)
		if err != nil {
			return err
		}
		name := fmt.Sprintf("Boot%04X", entry(s))
		if !bytes.Equal(efiRead(name), o) {
			if err := efiWrite(name, o); err != nil {
				return err
			}
		}
	}
	return nil
}

func setOrderFirst(slot string) error {
	cur := efiRead("BootOrder")
	order := []uint16{entry(slot), entry(other(slot))}
	for i := 0; i+1 < len(cur); i += 2 {
		e := binary.LittleEndian.Uint16(cur[i:])
		if e != entry("a") && e != entry("b") {
			order = append(order, e)
		}
	}
	var b []byte
	for _, e := range order {
		b = binary.LittleEndian.AppendUint16(b, e)
	}
	if bytes.Equal(b, cur) {
		return nil
	}
	return efiWrite("BootOrder", b)
}

// ConfirmBoot runs early in every boot. If this release's TPM approval is valid,
// this slot becomes the default. It reports whether this was a one-time trial
// boot of a new update (the slot is not yet first in BootOrder).
func ConfirmBoot(v Vault) (trial bool, err error) {
	slot := CurrentSlot()
	first := efiRead("BootOrder")
	trial = len(first) >= 2 && binary.LittleEndian.Uint16(first) == entry(other(slot))
	if err := v.CheckApproval(); err != nil {
		v.Audit(2, "updater", "release not confirmed", err.Error())
		return trial, err
	}
	if err := ensureEntries(v); err != nil {
		v.Audit(1, "updater", "boot entries", err.Error())
		return trial, nil
	}
	if len(first) >= 2 && binary.LittleEndian.Uint16(first) == entry(slot) {
		return trial, nil
	}
	if err := setOrderFirst(slot); err != nil {
		v.Audit(1, "updater", "boot order", err.Error())
		return trial, nil
	}
	v.Audit(0, "updater", "slot confirmed", "slot "+slot+" is now the default")
	return trial, nil
}

// ---- install ----

func readPub() (*ecdsa.PublicKey, error) {
	b, err := os.ReadFile("/etc/vaultos/release.pub")
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	return k.(*ecdsa.PublicKey), nil
}

const magic = "VAULTUPD"

// Bundle layout: magic | u32 manifest len | manifest | u32 sig len | sig (ASN.1 ECDSA over SHA-256(manifest)) |
// kernel-a | kernel-b | rootfs | approval  (sizes from the manifest).
func readBundle(f *os.File) (*Manifest, error) {
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(f, hdr); err != nil || string(hdr[:8]) != magic {
		return nil, errors.New("not an update bundle")
	}
	ml := binary.BigEndian.Uint32(hdr[8:])
	if ml > 1<<16 {
		return nil, errors.New("manifest too large")
	}
	mb := make([]byte, ml)
	if _, err := io.ReadFull(f, mb); err != nil {
		return nil, err
	}
	var sl uint32
	if err := binary.Read(f, binary.BigEndian, &sl); err != nil || sl > 256 {
		return nil, errors.New("bad signature length")
	}
	sig := make([]byte, sl)
	if _, err := io.ReadFull(f, sig); err != nil {
		return nil, err
	}
	pub, err := readPub()
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(mb)
	if !weak.On && !ecdsa.VerifyASN1(pub, h[:], sig) {
		return nil, errors.New("update signature is not valid")
	}
	var m Manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return nil, err
	}
	return &m, m.fits(runtime.GOARCH)
}

// fits refuses a genuine update for another product or processor: it would only fail to start.
func (m *Manifest) fits(goarch string) error {
	if m.OS != config.OSID {
		return fmt.Errorf("this update is for %q, not for %s", m.OS, config.OSID)
	}
	want := map[string]string{"arm64": "arm64", "amd64": "x86_64"}[goarch]
	if m.Arch == "" {
		return errors.New("this update does not say which processor it is for")
	}
	if m.Arch != want {
		return fmt.Errorf("this update is for %s processors, this computer has %s", m.Arch, want)
	}
	return nil
}

// copyVerify copies n bytes from r to w and checks the SHA-256.
func copyVerify(w io.Writer, r io.Reader, n int64, want string) error {
	h := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(w, h), r, n); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("content does not match the signed manifest")
	}
	return nil
}

// UpdateDisk is where an update bundle can be attached as a disk. It is only ever read.
const UpdateDisk = "/dev/vdd"

// Peek reads the manifest of the attached update disk. nil means no disk is attached.
func Peek() (*Manifest, error) {
	f, err := os.Open(UpdateDisk)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBundle(f)
}

// Install verifies a bundle and writes it to the inactive slot, then arms BootNext.
func Install(v Vault, path string) (map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m, err := readBundle(f)
	if err != nil {
		v.Audit(1, "updater", "update rejected", err.Error())
		return nil, err
	}
	if !weak.On && m.VersionCode <= v.Version() {
		err := fmt.Errorf("release %d is not newer than the running release %d", m.VersionCode, v.Version())
		v.Audit(1, "updater", "update rejected (rollback)", err.Error())
		return nil, err
	}
	target := other(CurrentSlot())
	var kernels = map[string][]byte{}
	for _, s := range []string{"a", "b"} {
		var buf bytes.Buffer
		if err := copyVerify(&buf, f, m.KernelSize[s], m.Kernel[s]); err != nil {
			return nil, fmt.Errorf("kernel %s: %w", s, err)
		}
		kernels[s] = buf.Bytes()
	}
	// Write the root filesystem to the inactive partition, then read it back.
	rd := v.RootDevice(target)
	part, err := os.OpenFile(rd, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	if err := copyVerify(part, f, m.RootFSSize, m.RootFS); err != nil {
		part.Close()
		return nil, fmt.Errorf("root filesystem: %w", err)
	}
	part.Sync()
	part.Close()
	var ap bytes.Buffer
	if err := copyVerify(&ap, f, m.ApprovalLen, m.Approval); err != nil {
		return nil, fmt.Errorf("approval: %w", err)
	}
	back, _ := os.Open(rd)
	h := sha256.New()
	io.CopyN(h, back, m.RootFSSize)
	back.Close()
	if hex.EncodeToString(h.Sum(nil)) != m.RootFS {
		return nil, errors.New("read-back of the written root filesystem failed")
	}
	// Kernel and approval go to the ESP.
	os.MkdirAll(espMount, 0700)
	if err := unix.Mount(v.ESPDevice(), espMount, "vfat", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "umask=077"); err != nil {
		return nil, fmt.Errorf("mount ESP: %w", err)
	}
	defer unix.Unmount(espMount, 0)
	os.MkdirAll(espMount+"/EFI/vaultos", 0700)
	if err := os.WriteFile(espMount+"/EFI/vaultos/"+target+".efi", kernels[target], 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(espMount+"/EFI/vaultos/approval-"+target+".json", ap.Bytes(), 0600); err != nil {
		return nil, err
	}
	unix.Sync()
	if err := ensureEntries(v); err != nil {
		return nil, err
	}
	if err := writePending(Pending{m.Version, m.VersionCode, target}); err != nil {
		return nil, err
	}
	if err := efiWrite("BootNext", binary.LittleEndian.AppendUint16(nil, entry(target))); err != nil {
		return nil, err
	}
	v.Audit(0, "updater", "update installed", fmt.Sprintf("release %d (%s) in slot %s; trial boot armed", m.VersionCode, m.Version, target))
	go func() {
		time.Sleep(2 * time.Second)
		v.FlushAudit()
		unix.Sync()
		unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
	}()
	return map[string]any{"ok": true, "slot": target, "version": m.Version, "rebooting": true}, nil
}
