// Package initsys has the PID 1 building blocks: kernel filesystems, hardening
// sysctls and shutdown. There is no shell to fall back to; if PID 1 fails the
// kernel panics and (panic=-1) the machine reboots.
package initsys

import (
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type mnt struct {
	src, dst, fstype string
	flags            uintptr
	data             string
}

var mounts = []mnt{
	{"proc", "/proc", "proc", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "hidepid=invisible"},
	{"sysfs", "/sys", "sysfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, ""},
	{"devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID | unix.MS_NOEXEC, "mode=0755"},
	{"securityfs", "/sys/kernel/security", "securityfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, ""},
	{"efivarfs", "/sys/firmware/efi/efivars", "efivarfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, ""},
	{"tmpfs", "/run", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=0755,size=32m"},
	{"tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=1777,size=16m"},
}

// Sysctls are the runtime hardening settings. The integrity monitor re-checks them.
var Sysctls = map[string]string{
	"kernel.yama.ptrace_scope":           "3",
	"kernel.kptr_restrict":               "2",
	"kernel.dmesg_restrict":              "1",
	"fs.suid_dumpable":                   "0",
	"fs.protected_symlinks":              "1",
	"fs.protected_hardlinks":             "1",
	"fs.protected_fifos":                 "2",
	"fs.protected_regular":               "2",
	"kernel.panic_on_oops":               "1",
	"vm.mmap_min_addr":                   "65536",
	"net.ipv4.conf.all.rp_filter":        "1",
	"net.ipv4.conf.all.accept_redirects": "0",
	"net.ipv4.conf.all.send_redirects":   "0",
	"net.ipv4.tcp_syncookies":            "1",
	"net.ipv4.ip_forward":                "0",
}

func Logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "vinit: "+format+"\n", a...) }

func MountAll() {
	for _, m := range mounts {
		os.MkdirAll(m.dst, 0755)
		if err := unix.Mount(m.src, m.dst, m.fstype, m.flags, m.data); err != nil && err != unix.EBUSY {
			Logf("mount %s: %v", m.dst, err)
		}
	}
}

func sysctlPath(k string) string { return "/proc/sys/" + strings.ReplaceAll(k, ".", "/") }

func ApplySysctls() {
	for k, v := range Sysctls {
		if err := os.WriteFile(sysctlPath(k), []byte(v), 0); err != nil {
			Logf("sysctl %s: %v", k, err)
		}
	}
}

// CheckSysctls returns the first hardening sysctl that drifted, or "".
func CheckSysctls() string {
	for k, v := range Sysctls {
		b, err := os.ReadFile(sysctlPath(k))
		if err != nil || strings.TrimSpace(string(b)) != v {
			return k
		}
	}
	return ""
}

// Shutdown stops every process, runs before (which closes the data disk), syncs and reboots or powers off.
func Shutdown(cmd int, before func()) {
	unix.Kill(-1, unix.SIGTERM)
	time.Sleep(2 * time.Second)
	unix.Kill(-1, unix.SIGKILL)
	if before != nil {
		before()
	}
	unix.Sync()
	unix.Reboot(cmd)
}
