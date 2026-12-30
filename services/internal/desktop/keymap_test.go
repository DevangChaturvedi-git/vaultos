package desktop

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// shell plays the part of the compositor that hands out the keyboard map.
func shell(t *testing.T, seal bool, sendFile bool) string {
	p := filepath.Join(t.TempDir(), "w")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	fd, err := unix.MemfdCreate("keymap", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	unix.Write(fd, []byte("xkb_keymap { }\x00"))
	if seal {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE|unix.F_SEAL_SEAL); err != nil {
			t.Fatal(err)
		}
	}
	u := func(v ...uint32) (b []byte) {
		for _, x := range v {
			b = binary.LittleEndian.AppendUint32(b, x)
		}
		return
	}
	go func() {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		defer c.Close()
		in := make([]byte, 4096)
		c.Read(in)                                                                                 // get_registry
		c.Write(append(append(u(2, 32<<16, 7, 14), "wl_compositor\x00\x00\x00"[:12]...), u(4)...)) // a global with a cut name
		c.Write(append(append(u(2, 28<<16, 9, 8), "wl_seat\x00"...), u(7)...))
		c.Read(in) // bind and get_keyboard
		if !sendFile {
			return
		}
		c.WriteMsgUnix(u(4, 16<<16, 1, 15), unix.UnixRights(fd), nil)
		c.Read(in)
	}()
	return p
}

func TestChangeKeymap(t *testing.T) {
	if err := changeKeymap(shell(t, false, true)); err != nil {
		t.Fatalf("an open keyboard map must count as an escape: %v", err)
	}
	if err := changeKeymap(shell(t, true, true)); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a sealed keyboard map must count as blocked: %v", err)
	}
	if err := changeKeymap(shell(t, true, false)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no keyboard map must count as unknown: %v", err)
	}
	if err := changeKeymap("/nonexistent"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no shell must count as unknown: %v", err)
	}
}
