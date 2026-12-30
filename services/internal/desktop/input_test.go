package desktop

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAbsolutePointer(t *testing.T) {
	set := func(n ...int) *bits {
		b := &bits{}
		for _, i := range n {
			b[i/8] |= 1 << (i % 8)
		}
		return b
	}
	for name, c := range map[string]struct {
		key, abs *bits
		want     bool
	}{
		"VM tablet": {set(btnLeft), set(axisX, axisY), true},
		"mouse":     {set(btnLeft), set(), false},
		"touchpad":  {set(btnLeft, btnToolFinger), set(axisX, axisY), false},
		"keyboard":  {set(16), set(), false},
	} {
		if got := absolutePointer(c.key, c.abs); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if s := mouseParameters([]string{"/dev/null", "/nonexistent"}); s != "" {
		t.Errorf("not input devices: %q", s)
	}
}

func TestPowerButton(t *testing.T) {
	event := func(kind, code uint16, value uint32) []byte {
		b := binary.LittleEndian.AppendUint16(make([]byte, 16), kind)
		return binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint16(b, code), value)
	}
	n := 0
	other := append(event(evKey, 30, 1), event(evKey, keyPower, 0)...)
	waitForPower(bytes.NewReader(other), func() { n++ })
	if n != 0 {
		t.Fatal("another key, or letting the button go, is not a press")
	}
	waitForPower(bytes.NewReader(append(other, event(evKey, keyPower, 1)...)), func() { n++ })
	if n != 1 {
		t.Fatalf("%d presses", n)
	}
}
