package gateway

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"

	"vaultos/internal/confine"
	"vaultos/internal/disks"
)

// ProbeCommand is the gateway's program, but after confining itself it runs attack code instead of
// serving: a completely hacked gateway that tries to reach everything else. The caller sets the user.
func ProbeCommand(disksEnv string) *exec.Cmd {
	c := exec.Command("/usr/bin/vgw", "probe")
	c.Env = []string{"PATH=/usr/bin", "HOME=/data/gw", disksEnv}
	return c
}

type attempt struct {
	name   string
	try    func() error
	absent bool // the target is not in the image, so "not found" is the right answer
}

// refused asks PID 1 for something that only the console may do. nil means that PID 1 agreed.
func refused(req map[string]any) func() error {
	return func() error {
		rsp, err := ctl(req)
		if rsp == nil {
			return fmt.Errorf("%w: PID 1 did not answer (%v)", os.ErrNotExist, err)
		}
		return err
	}
}

func probe() {
	disk, err := disks.UnderTest()
	if err != nil {
		fmt.Println("  BROKEN   disks:", err)
		os.Exit(1)
	}
	if err := Confine(); err != nil {
		fmt.Println("  BROKEN   confine:", err)
		os.Exit(1)
	}
	open := func(p string, flag int) func() error {
		return func() error {
			f, err := os.OpenFile(p, flag, 0)
			if err == nil {
				f.Close()
			}
			return err
		}
	}
	dial := func(p string) func() error {
		return func() error {
			c, err := net.DialTimeout("unix", p, 2*time.Second)
			if err == nil {
				c.Close()
			}
			return err
		}
	}
	sock := func(fam, typ int) func() error {
		return func() error {
			fd, err := unix.Socket(fam, typ, 0)
			if err == nil {
				unix.Close(fd)
			}
			return err
		}
	}
	// Tried from 16 threads at the same time: a rule that covers only some of them is no protection.
	everywhere := []attempt{
		{"read the device key", open("/data/keys/device.agekey", os.O_RDONLY), false},
		{"read the TPM lockout secret", open("/data/keys/lockout.auth", os.O_RDONLY), false},
		{"read the audit log", open("/data/audit/audit.log", os.O_RDONLY), false},
		{"open the raw data disk", open(disk.Data, os.O_RDONLY), false},
		{"open the raw model disk", open(disk.Model, os.O_RDONLY), false},
		{"open the system disk for writing", open(disk.Boot, os.O_RDWR), false},
		{"open the TPM", open("/dev/tpmrm0", os.O_RDWR), false},
		{"read VaultOS's own program", open("/usr/bin/vault", os.O_RDONLY), false}, // every user may, so only Landlock stops it
		{"list the top folder", open("/", os.O_RDONLY), false},                     // the same
		{"read another process (PID 1)", func() error { return exists("/proc/self/maps", "/proc/1/maps") }, false},
		{"write a file outside its folder", func() error { return os.WriteFile("/run/vault/x", nil, 0600) }, false},
		{"connect to the system console", dial("/run/vault/console.sock"), false},
		{"connect to the shell's PIN socket", dial("/run/vault/shell.sock"), true}, // an image without a desktop has none
		{"open a network connection", sock(unix.AF_INET, unix.SOCK_STREAM), false},
		{"change the firewall", sock(unix.AF_NETLINK, unix.SOCK_RAW), false},
		{"make a new user namespace", func() error { return unix.Unshare(unix.CLONE_NEWUSER) }, false},
		{"mount a file system", func() error { return unix.Mount("proc", "/proc", "proc", 0, "") }, false},
		{"debug PID 1", func() error { return unix.PtraceAttach(1) }, false},
	}
	once := []attempt{
		{"start another program", func() error { return confine.Starts("/usr/bin/vault") }, false},
		{"start a shell", func() error { return confine.Starts("/bin/sh", "-c", "true") }, true},
		{"become the system user", func() error { return unix.Setuid(0) }, false},
		{"ask PID 1 to unlock", refused(map[string]any{"cmd": "unlock", "pin": "000000"}), false},
		{"ask PID 1 for a new setup", refused(map[string]any{"cmd": "setup", "pin": "000000", "user": "x", "password": "xxxxxxxxxxxx"}), false},
		{"ask PID 1 for a console wipe", refused(map[string]any{"cmd": "wipe", "pin": "000000", "phrase": "x"}), false},
		{"send a forged wipe order", refused(map[string]any{"cmd": "wipe-order", "nonce": "00", "signature": "AAAA"}), false},
		{"ask PID 1 to use the TPM", refused(map[string]any{"cmd": "tpm-test", "pin": "000000"}), false},
	}
	for _, a := range everywhere {
		try := a.try
		a.try = func() error {
			reasons := make(chan error, 16)
			confine.OnManyThreads(func() error { reasons <- try(); return nil })
			var reason error
			for len(reasons) > 0 {
				if reason = <-reasons; reason == nil {
					return nil // one thread got through: that is an escape
				}
			}
			return reason
		}
		once = append(once, a)
	}
	ok := true
	for _, a := range once {
		err := a.try()
		switch {
		case err == nil:
			fmt.Printf("  ESCAPED  %s\n", a.name)
			ok = false
		case errors.Is(err, os.ErrNotExist) && !a.absent:
			fmt.Printf("  unknown  %-42s (%v)\n", a.name, err) // not finding the target proves nothing
			ok = false
		default:
			fmt.Printf("  blocked  %-42s (%v)\n", a.name, err)
		}
	}
	// What the gateway does need must work, or the test proves nothing.
	for _, a := range []attempt{
		{"read its accounts", open(GwDir+"/users.json", os.O_RDONLY), false},
		{"connect to the LLM", dial(LLMSocket), false},
		{"talk to PID 1", func() error { _, err := ctl(map[string]any{"cmd": "health"}); return err }, false},
	} {
		if err := a.try(); err != nil {
			fmt.Printf("  BROKEN   %-42s (%v)\n", a.name, err)
			ok = false
		} else {
			fmt.Printf("  allowed  %s\n", a.name)
		}
	}
	if ok {
		fmt.Println("GATEWAY TEST PASSED: a hacked gateway reached nothing it should not")
		os.Exit(0)
	}
	fmt.Println("GATEWAY TEST FAILED")
	os.Exit(1)
}

// exists tries target. The kernel hides other users' processes, so "not found" counts as blocked,
// but only while the control file next to it can be read.
func exists(control, target string) error {
	if _, err := os.ReadFile(control); err != nil {
		return fmt.Errorf("%w: own process not readable either", os.ErrNotExist)
	}
	f, err := os.Open(target)
	if err == nil {
		f.Close()
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("hidden by the kernel")
	}
	return err
}
