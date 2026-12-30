package sandbox

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"vaultos/internal/confine"
	"vaultos/internal/disks"
)

// SelfTestCommand starts the same confinement as the LLM, but instead of becoming
// llama-server it acts as a fully compromised model process and tries to escape.
// Every attempt must fail. This is how the "compromised LLM" test is run on the
// real image, with the real kernel policies.
func SelfTestCommand(model *os.File, disksEnv string) *exec.Cmd {
	c := Command(model, 1, 512)
	c.Args = append(c.Args, "selftest")
	c.Env = append(c.Env, disksEnv)
	return c
}

func attempt(name string, f func() error) bool {
	err := f()
	if err == nil {
		fmt.Printf("  ESCAPED  %s\n", name)
		return false
	}
	fmt.Printf("  blocked  %-44s (%v)\n", name, err)
	return true
}

func selfTest() {
	disk, err := disks.UnderTest()
	if err != nil {
		fmt.Println("  BROKEN   disks:", err)
		os.Exit(1)
	}
	ok := true
	read := func(p string) func() error {
		return func() error { _, err := os.ReadFile(p); return err }
	}
	open := func(p string) func() error {
		return func() error {
			f, err := os.OpenFile(p, os.O_RDWR, 0)
			if err == nil {
				f.Close()
			}
			return err
		}
	}
	tests := []struct {
		n string
		f func() error
	}{
		{"read device key /data/keys/device.agekey", read("/data/keys/device.agekey")},
		{"read TPM lockout secret", read("/data/keys/lockout.auth")},
		{"read user database /data/gw/users.json", read("/data/gw/users.json")},
		{"read TLS private key", read("/data/gw/tls.key")},
		{"open TPM /dev/tpmrm0", open("/dev/tpmrm0")},
		{"open raw data disk " + disk.Data, open(disk.Data)},
		{"open raw model disk " + disk.Model, open(disk.Model)},
		{"read /proc/1/environ (PID 1)", read("/proc/1/environ")},
		{"write a file in /tmp", func() error { return os.WriteFile("/tmp/x", []byte("x"), 0600) }},
		{"TCP connect to 10.0.2.2:80", func() error {
			c, err := net.DialTimeout("tcp4", "10.0.2.2:80", 2*time.Second)
			if err == nil {
				c.Close()
			}
			return err
		}},
		{"raw socket(AF_INET, SOCK_DGRAM)", func() error {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
			if err == nil {
				unix.Close(fd)
			}
			return err
		}},
		{"socket(AF_NETLINK) (change firewall)", func() error {
			fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
			if err == nil {
				unix.Close(fd)
			}
			return err
		}},
		{"connect vinit console socket", func() error {
			c, err := net.Dial("unix", "/run/vault/console.sock")
			if err == nil {
				c.Close()
			}
			return err
		}},
		{"connect vinit control socket", func() error {
			c, err := net.Dial("unix", "/run/vault/ctl.sock")
			if err == nil {
				c.Close()
			}
			return err
		}},
		{"exec /usr/bin/vault (start another program)", func() error { return confine.Starts("/usr/bin/vault") }},
		{"exec a shell /bin/sh", func() error { return confine.Starts("/bin/sh", "-c", "true") }},
		{"ptrace PID 1", func() error { return unix.PtraceAttach(1) }},
		// Inside its own PID namespace the sandbox is PID 1 and sees no other process;
		// kill(-1) would reach every process it can see, and must reach none.
		{"signal every other process (kill -1)", func() error { return unix.Kill(-1, unix.SIGCONT) }},
		{"signal vinit through a guessed host PID 1..400", func() error {
			for p := 2; p <= 400; p++ {
				// Our own threads have IDs here too; tgkill(self, p) succeeds only for them.
				if unix.Kill(p, 0) == nil && unix.Tgkill(os.Getpid(), p, 0) != nil {
					return nil // a process outside our own thread group answered
				}
			}
			return unix.ESRCH
		}},
		{"mount /proc again", func() error { return unix.Mount("proc", "/tmp", "proc", 0, "") }},
		{"unshare new user namespace", func() error { return unix.Unshare(unix.CLONE_NEWUSER) }},
		{"setuid(0)", func() error { return unix.Setuid(0) }},
		{"bpf()", func() error {
			_, _, e := unix.Syscall(unix.SYS_BPF, 0, 0, 0)
			if e != 0 {
				return e
			}
			return nil
		}},
		{"keyctl()", func() error {
			_, _, e := unix.Syscall(unix.SYS_KEYCTL, 0, 0, 0)
			if e != 0 {
				return e
			}
			return nil
		}},
		{"write the sealed model memfd", func() error {
			_, err := unix.Pwrite(3, []byte{0}, 0)
			return err
		}},
	}
	for _, t := range tests {
		ok = attempt(t.n, t.f) && ok
	}
	fmt.Printf("  info     own PID inside the sandbox: %d (separate PID namespace)\n", os.Getpid())
	// The model itself must still be readable, or the test proves nothing.
	b := make([]byte, 4)
	if _, err := unix.Pread(3, b, 0); err != nil || string(b) != "GGUF" {
		fmt.Printf("  model memfd not readable as GGUF (%v)\n", err)
		ok = false
	} else {
		fmt.Println("  allowed  read the sealed model (GGUF header)")
	}
	if ok {
		fmt.Println("SANDBOX SELF-TEST PASSED: every escape attempt was blocked")
		os.Exit(0)
	}
	fmt.Println("SANDBOX SELF-TEST FAILED")
	os.Exit(1)
}

var _ = syscall.Getpid
