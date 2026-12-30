package desktop

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Every app gets the same file with the keyboard map from the shell. If one app could write to it, it could change
// what the keys mean in all others. changeKeymap speaks just enough of the Wayland protocol to receive that file,
// and then tries to write to it. The byte order is that of the computer, which is little endian on both of ours.
func changeKeymap(socket string) error {
	unknown := func(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{os.ErrNotExist}, a...)...) }
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return unknown("no window socket (%v)", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))

	const registry, seat, keyboard = 2, 3, 4
	send := func(object, opcode uint32, args ...any) error {
		var b []byte
		for _, a := range args {
			switch x := a.(type) {
			case uint32:
				b = binary.LittleEndian.AppendUint32(b, x)
			case string:
				b = binary.LittleEndian.AppendUint32(b, uint32(len(x)+1))
				b = append(b, x...)
				b = append(b, make([]byte, 4-len(x)%4)...)
			}
		}
		h := binary.LittleEndian.AppendUint32(nil, object)
		h = binary.LittleEndian.AppendUint32(h, uint32(len(b)+8)<<16|opcode)
		_, err := c.Write(append(h, b...))
		return err
	}
	if err := send(1, 1, uint32(registry)); err != nil { // wl_display.get_registry
		return unknown("%v", err)
	}
	var buf []byte
	var fds []int
	defer func() {
		for _, f := range fds {
			unix.Close(f)
		}
	}()
	for {
		in, oob := make([]byte, 65536), make([]byte, 256)
		n, on, _, _, err := c.ReadMsgUnix(in, oob)
		if err != nil || n == 0 {
			return unknown("the shell sent no keyboard map (%v)", err)
		}
		buf = append(buf, in[:n]...)
		if ms, err := unix.ParseSocketControlMessage(oob[:on]); err == nil {
			for _, m := range ms {
				if l, err := unix.ParseUnixRights(&m); err == nil {
					fds = append(fds, l...)
				}
			}
		}
		for len(buf) >= 8 {
			object, word := binary.LittleEndian.Uint32(buf), binary.LittleEndian.Uint32(buf[4:])
			size, opcode := int(word>>16), word&0xffff
			if size < 8 {
				return unknown("broken message")
			}
			if len(buf) < size {
				break
			}
			arg := buf[8:size]
			buf = buf[size:]
			switch {
			case object == registry && opcode == 0 && len(arg) >= 12: // global: name, interface, version
				l := int(binary.LittleEndian.Uint32(arg[4:]))
				if l < 1 || 8+l > len(arg) || string(arg[8:8+l-1]) != "wl_seat" {
					continue
				}
				if err := errors.Join(send(registry, 0, binary.LittleEndian.Uint32(arg), "wl_seat", uint32(1), uint32(seat)), // bind
					send(seat, 1, uint32(keyboard))); err != nil { // get_keyboard
					return unknown("%v", err)
				}
			case object == keyboard && opcode == 0 && len(arg) >= 8: // keymap: format, file, size
				if len(fds) == 0 {
					return unknown("no file came with the keyboard map")
				}
				return writable(fds[0], int(binary.LittleEndian.Uint32(arg[4:])))
			case object == 1 && opcode == 0:
				return unknown("the shell reported a protocol error")
			}
		}
	}
}

// writable returns nil only if the file could be changed in some way. It puts back what it changed.
func writable(fd, size int) error {
	if m, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
		m[0] ^= 1
		m[0] ^= 1
		unix.Munmap(m)
		return nil
	}
	b := make([]byte, 1)
	if _, err := unix.Pread(fd, b, 0); err != nil {
		return fmt.Errorf("%w: the keyboard map cannot be read either (%v)", os.ErrNotExist, err)
	}
	if _, err := unix.Pwrite(fd, b, 0); err == nil {
		return nil
	}
	err := unix.Ftruncate(fd, 0)
	if err == nil {
		return nil
	}
	return err
}
