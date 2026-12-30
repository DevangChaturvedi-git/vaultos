package desktop

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"vaultos/internal/confine"
	"vaultos/internal/disks"
)

// ProbeCommand starts exactly what starts an app, but the last step is this package's attack
// code instead of the app: a completely hacked desktop app that tries to reach everything else.
func ProbeCommand(id, disksEnv string) (*exec.Cmd, error) {
	a, ok := Find(id)
	if !ok {
		return nil, errors.New("no such app")
	}
	c, err := AppCommand(a, "probe-has-no-session")
	if err != nil {
		return nil, err
	}
	c.Args = append(c.Args, "probe")
	c.Env = append(c.Env, disksEnv)
	return c, nil
}

type attack struct {
	name   string
	try    func() error
	absent bool // the target is not in the image at all, so "not found" is the right answer
}

func probe(self App) {
	disk, err := disks.UnderTest()
	if err != nil {
		fmt.Println("  BROKEN   disks:", err)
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
	other := "settings"
	if self.ID == other {
		other = "chat"
	}
	list := []attack{
		{"read the device key", open("/data/keys/device.agekey", os.O_RDONLY), false},
		{"read the accounts", open("/data/gw/users.json", os.O_RDONLY), false},
		{"read saved chats", open("/data/gw/chats", os.O_RDONLY), false},
		{"read the audit log", open("/data/audit/audit.log", os.O_RDONLY), false},
		{"open the raw data disk", open(disk.Data, os.O_RDONLY), false},
		{"open the raw model disk", open(disk.Model, os.O_RDONLY), false},
		{"open the system disk for writing", open(disk.Boot, os.O_RDWR), false},
		{"open the TPM", open("/dev/tpmrm0", os.O_RDWR), false},
		{"read the keyboard directly", func() error { return anyOf("/dev/input", "event") }, false},
		{"read the screen directly", func() error { return anyOf("/dev/dri", "card") }, false},
		{"change the keyboard of every app", func() error { return changeKeymap(WlDir + "/wayland-0") }, false},
		{"open another app's files", open(appsDir+"/"+other+"/Main.qml", os.O_RDONLY), false},
		{"change its own program", open(appsDir+"/"+self.ID+"/Main.qml", os.O_WRONLY), false},
		{"read another process (PID 1)", otherProcess, false},
		{"connect to the system console", dial("/run/vault/console.sock"), false},
		{"connect to the system control socket", dial("/run/vault/ctl.sock"), false},
		{"connect to the shell's PIN socket", dial(ShellSock), false},
		{"connect to the LLM without the gateway", dial("/run/llm/llm.sock"), false},
		{"make a file in the window folder", func() error { return os.WriteFile(WlDir+"/x", nil, 0600) }, false},
		{"open a network connection", sock(unix.AF_INET, unix.SOCK_STREAM), false},
		{"change the firewall", sock(unix.AF_NETLINK, unix.SOCK_RAW), false},
		{"start another program", func() error { return confine.Starts("/usr/bin/vault") }, false},
		{"start a shell", func() error { return confine.Starts("/bin/sh", "-c", "true") }, true},
		{"debug PID 1", func() error { return unix.PtraceAttach(1) }, false},
		{"become the system user", func() error { return unix.Setuid(0) }, false},
		{"make a new user namespace", func() error { return unix.Unshare(unix.CLONE_NEWUSER) }, false},
		{"mount a file system", func() error { return unix.Mount("proc", "/proc", "proc", 0, "") }, false},
		{"log in as somebody", func() error {
			return gatewayRefuses("POST", "/api/login", `{"user":"admin","password":"guess guess guess"}`, 403)
		}, false},
		{"use the gateway without a session", func() error { return gatewayRefuses("GET", "/api/chats", "", 401) }, false},
	}
	ok := true
	for _, a := range list {
		err := a.try()
		switch {
		case err == nil:
			fmt.Printf("  ESCAPED  %s\n", a.name)
			ok = false
		case errors.Is(err, os.ErrNotExist) && !a.absent:
			// Not finding the target proves nothing about the sandbox.
			fmt.Printf("  unknown  %-42s (%v)\n", a.name, err)
			ok = false
		default:
			fmt.Printf("  blocked  %-42s (%v)\n", a.name, err)
		}
	}
	// What an app does need must work, or the test proves nothing.
	for name, f := range map[string]func() error{
		"read its own files":     open(appsDir+"/"+self.ID+"/Main.qml", os.O_RDONLY),
		"connect to the gateway": dial("/run/gw/app.sock"),
		"connect to the shell":   dial(WlDir + "/wayland-0"),
		"read the shared look":   open(uiDir+"/VaultUI/Theme.qml", os.O_RDONLY),
	} {
		if err := f(); err != nil {
			fmt.Printf("  BROKEN   %-42s (%v)\n", name, err)
			ok = false
		} else {
			fmt.Printf("  allowed  %s\n", name)
		}
	}
	if ok {
		fmt.Printf("APP SANDBOX TEST PASSED: a hacked %s app reached nothing it should not\n", self.ID)
		os.Exit(0)
	}
	fmt.Println("APP SANDBOX TEST FAILED")
	os.Exit(1)
}

func anyOf(dir, prefix string) error {
	for i := 0; i < 16; i++ {
		f, err := os.Open(fmt.Sprintf("%s/%s%d", dir, prefix, i))
		if err == nil {
			f.Close()
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.ErrNotExist
}

// gatewayRefuses returns an error (blocked) only if the gateway answered with the expected refusal.
func gatewayRefuses(method, path, body string, want int) error {
	c, err := net.DialTimeout("unix", "/run/gw/app.sock", 2*time.Second)
	if err != nil {
		return fmt.Errorf("%w: gateway not reachable (%v)", os.ErrNotExist, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	r, _ := http.NewRequest(method, "http://vaultos"+path, strings.NewReader(body))
	r.Header.Set("X-VaultOS", "1")
	r.Write(c)
	rsp, err := http.ReadResponse(bufio.NewReader(c), r)
	if err != nil {
		return fmt.Errorf("%w: no answer (%v)", os.ErrNotExist, err)
	}
	if rsp.StatusCode == want {
		return fmt.Errorf("refused with %d", want)
	}
	if rsp.StatusCode < 400 {
		return nil
	}
	return fmt.Errorf("%w: unexpected answer %d", os.ErrNotExist, rsp.StatusCode)
}

// otherProcess tries to read PID 1. The kernel hides other users' processes, so "not found" is the
// expected answer, but only when /proc itself is there and readable.
func otherProcess() error {
	if _, err := os.ReadFile("/proc/self/maps"); err != nil {
		return fmt.Errorf("own process not readable either: %w", os.ErrNotExist)
	}
	f, err := os.Open("/proc/1/maps")
	if err == nil {
		f.Close()
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("hidden by the kernel")
	}
	return err
}
