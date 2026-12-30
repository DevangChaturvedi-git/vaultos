package desktop

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux input event codes (include/uapi/linux/input-event-codes.h).
const (
	evKey, evRel, evAbs = 0x01, 0x02, 0x03
	axisX, axisY        = 0x00, 0x01
	btnLeft             = 0x110
	btnToolFinger       = 0x145
	keyQ, keyPower      = 16, 116
)

type bits [96]byte // 768 codes, as many as the kernel defines

func (b *bits) has(n int) bool { return b[n/8]>>(n%8)&1 == 1 }

// absolutePointer says whether a device is a pointer that reports positions on the screen, like the
// tablet of a virtual machine. Touchpads also report positions, but only on themselves.
func absolutePointer(key, abs *bits) bool {
	return key.has(btnLeft) && abs.has(axisX) && abs.has(axisY) && !key.has(btnToolFinger)
}

func capabilities(path string, kinds ...int) (l []*bits, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	for _, k := range kinds {
		b := &bits{}
		// EVIOCGBIT(k, len): _IOC(_IOC_READ, 'E', 0x20+k, len)
		req := uintptr(2<<30 | len(b)<<16 | 'E'<<8 | 0x20 + k)
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), req, uintptr(unsafe.Pointer(b))); e != 0 {
			return nil, e
		}
		l = append(l, b)
	}
	return l, nil
}

// PowerButtons calls press when a power button is pushed. Keyboards with a power key do not count.
func PowerButtons(press func()) {
	paths, _ := filepath.Glob("/dev/input/event*")
	for _, p := range paths {
		if c, err := capabilities(p, evKey); err != nil || !c[0].has(keyPower) || c[0].has(keyQ) {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		go func() {
			defer f.Close()
			waitForPower(f, press)
		}()
	}
}

func waitForPower(f io.Reader, press func()) {
	const size = 24 // struct input_event on 64-bit computers: time (16), type (2), code (2), value (4)
	b := make([]byte, size)
	for {
		if _, err := io.ReadFull(f, b); err != nil {
			return
		}
		kind, code, value := binary.LittleEndian.Uint16(b[16:]), binary.LittleEndian.Uint16(b[18:]), binary.LittleEndian.Uint32(b[20:])
		if kind == evKey && code == keyPower && value == 1 {
			press()
			return
		}
	}
}

// mouseParameters names the pointers for Qt, whose own search finds only mice that report movement.
// It is empty when there is no absolute pointer: then Qt searches itself.
func mouseParameters(paths []string) string {
	var use []string
	found := false
	for _, p := range paths {
		c, err := capabilities(p, evKey, evRel, evAbs)
		if err != nil {
			continue
		}
		if absolutePointer(c[0], c[2]) {
			found = true
			use = append(use, p)
		} else if c[0].has(btnLeft) && c[1].has(axisX) && c[1].has(axisY) {
			use = append(use, p)
		}
	}
	if !found {
		return ""
	}
	return strings.Join(use, ":") + ":abs"
}
