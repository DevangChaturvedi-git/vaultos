package update

import "testing"

func TestUpdateForThisComputerOnly(t *testing.T) {
	for _, c := range []struct {
		os, arch, goarch string
		ok               bool
	}{
		{"vaultos", "arm64", "arm64", true},
		{"vaultos", "x86_64", "amd64", true},
		{"vaultos", "x86_64", "arm64", false},
		{"vaultos", "arm64", "amd64", false},
		{"vaultos", "", "arm64", false},
		{"vaultos", "", "riscv64", false},
		{"other", "arm64", "arm64", false},
	} {
		if err := (&Manifest{OS: c.os, Arch: c.arch}).fits(c.goarch); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
