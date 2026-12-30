package confine

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"unsafe"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/sys/unix"
)

// The deny-list must assemble for the build architecture (every name must exist there).
func TestDenyListAssembles(t *testing.T) {
	p := seccomp.Policy{DefaultAction: seccomp.ActionAllow, Syscalls: []seccomp.SyscallGroup{{Action: seccomp.ActionErrno, Names: Denied}}}
	if _, err := p.Assemble(); err != nil {
		t.Fatal(err)
	}
}

// Every thread must be confined, also those that existed before. Runs in a child, because it cannot be undone.
func TestEveryThreadIsConfined(t *testing.T) {
	list := func() error {
		_, err := os.ReadDir("/")
		return err
	}
	if os.Getenv("CONFINE_CHILD") == "" {
		if abi, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1); e != 0 || abi < 1 {
			t.Skip("this kernel has no Landlock")
		}
		c := exec.Command(os.Args[0], "-test.run", "^TestEveryThreadIsConfined$")
		c.Env = append(os.Environ(), "CONFINE_CHILD=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if err := OnManyThreads(list); err != nil {
		t.Fatal(err)
	}
	attr := rulesetAttr{handledFS: FSReadDir}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 8, 0)
	if e != 0 {
		t.Fatal(e)
	}
	if err := restrictAllThreads(int(fd)); err != nil {
		t.Fatal(err)
	}
	if err := OnManyThreads(func() error {
		if list() == nil {
			return errors.New("not confined")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStarts(t *testing.T) {
	if err := Starts(os.Args[0], "-no-such-flag"); err != nil {
		t.Fatalf("a program that ended with an error was started: %v", err)
	}
	if Starts("/nonexistent") == nil {
		t.Fatal("a missing program cannot start")
	}
}
