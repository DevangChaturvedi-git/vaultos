// Package sysinfo reads the real state of the running system. Every value comes
// from the kernel, firmware or a device; nothing here is assumed or hard-coded.
package sysinfo

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// Check is one real check with its result.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func readTrim(p string) (string, error) {
	b, err := os.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// efiVarByte returns the first data byte of a global EFI variable (after the 4-byte attributes).
func efiVarByte(name string) (byte, error) {
	b, err := os.ReadFile("/sys/firmware/efi/efivars/" + name + "-" + efiGlobal)
	if err != nil {
		return 0, err
	}
	if len(b) < 5 {
		return 0, fmt.Errorf("short variable")
	}
	return b[4], nil
}

func Kernel() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Sysname[:]) + " " + unix.ByteSliceToString(u.Release[:]) + " " + unix.ByteSliceToString(u.Machine[:])
}

// Lockdown returns the active lockdown mode, e.g. "confidentiality".
func Lockdown() Check {
	s, err := readTrim("/sys/kernel/security/lockdown")
	if err != nil {
		return Check{"kernel lockdown", false, err.Error()}
	}
	mode := s
	if i := strings.Index(s, "["); i >= 0 {
		if j := strings.Index(s[i:], "]"); j > 0 {
			mode = s[i+1 : i+j]
		}
	}
	return Check{"kernel lockdown", mode == "confidentiality", mode}
}

func SecureBoot() Check {
	if _, err := os.Stat("/sys/firmware/efi"); err != nil {
		return Check{"secure boot", false, "not booted with UEFI"}
	}
	sb, err := efiVarByte("SecureBoot")
	if err != nil {
		return Check{"secure boot", false, "SecureBoot variable missing: " + err.Error()}
	}
	sm, _ := efiVarByte("SetupMode")
	d := fmt.Sprintf("SecureBoot=%d SetupMode=%d", sb, sm)
	return Check{"secure boot", sb == 1 && sm == 0, d}
}

func TPM() Check {
	v, err := readTrim("/sys/class/tpm/tpm0/tpm_version_major")
	if err != nil {
		return Check{"tpm", false, "no TPM found"}
	}
	if _, err := os.Stat("/dev/tpmrm0"); err != nil {
		return Check{"tpm", false, "TPM " + v + " but /dev/tpmrm0 missing"}
	}
	return Check{"tpm", v == "2", "TPM " + v + ".0 at /dev/tpmrm0"}
}

// Mount describes one line of /proc/mounts.
type Mount struct{ Dev, Dir, Type, Opts string }

func Mounts() []Mount {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	var m []Mount
	s := bufio.NewScanner(f)
	for s.Scan() {
		p := strings.Fields(s.Text())
		if len(p) >= 4 {
			m = append(m, Mount{p[0], p[1], p[2], p[3]})
		}
	}
	return m
}

func RootFS() Check {
	for _, m := range Mounts() {
		if m.Dir == "/" && m.Dev != "rootfs" {
			ro := strings.HasPrefix(m.Opts, "ro")
			return Check{"root filesystem", ro, fmt.Sprintf("%s on / type %s (%s)", m.Dev, m.Type, strings.SplitN(m.Opts, ",", 2)[0])}
		}
	}
	return Check{"root filesystem", false, "not found"}
}

func Memory() (totalMB, availMB int) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		var k string
		var v int
		fmt.Sscanf(s.Text(), "%s %d", &k, &v)
		switch k {
		case "MemTotal:":
			totalMB = v / 1024
		case "MemAvailable:":
			availMB = v / 1024
		}
	}
	return
}

func Uptime() string {
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) != nil {
		return "unknown"
	}
	return fmt.Sprintf("%dm%02ds", si.Uptime/60, si.Uptime%60)
}

// Swap is OK when no swap is active.
func Swap() Check {
	b, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return Check{"swap off", true, "no /proc/swaps (swap not built)"}
	}
	n := len(strings.Split(strings.TrimSpace(string(b)), "\n")) - 1
	return Check{"swap off", n == 0, fmt.Sprintf("%d swap areas", n)}
}

func Sysctl(name, want string) Check {
	v, err := readTrim("/proc/sys/" + strings.ReplaceAll(name, ".", "/"))
	if err != nil {
		return Check{name, false, err.Error()}
	}
	return Check{name, v == want, v}
}

// All returns the security checks shown on the console and the health endpoint.
func All() []Check {
	return []Check{
		SecureBoot(), TPM(), Lockdown(), RootFS(), Swap(),
		Sysctl("kernel.yama.ptrace_scope", "3"),
		Sysctl("kernel.kptr_restrict", "2"),
		Sysctl("fs.suid_dumpable", "0"),
	}
}
