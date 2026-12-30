// Package confine applies Landlock (files, TCP, signals, abstract sockets) and a
// seccomp deny-list to the calling process before it serves anything. Both the
// LLM sandbox and the gateway use it.
package confine

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"sync"
	"syscall"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/sys/unix"
	"unsafe"
	"vaultos/internal/weak"
)

// Rule allows access beneath one path.
type Rule struct {
	Path   string
	Access uint64
}

// Landlock ABI structures (include/uapi/linux/landlock.h).
type rulesetAttr struct {
	handledFS, handledNet, scoped uint64
}
type pathBeneathAttr struct {
	allowed  uint64
	parentFD int32
}

const (
	FSExecute     uint64 = 1 << 0
	FSWriteFile   uint64 = 1 << 1
	FSReadFile    uint64 = 1 << 2
	FSReadDir     uint64 = 1 << 3
	FSRemoveDir   uint64 = 1 << 4
	FSRemoveFile  uint64 = 1 << 5
	FSMakeChar    uint64 = 1 << 6
	FSMakeDir     uint64 = 1 << 7
	FSMakeReg     uint64 = 1 << 8
	FSMakeSock    uint64 = 1 << 9
	FSMakeFifo    uint64 = 1 << 10
	FSMakeBlock   uint64 = 1 << 11
	FSMakeSym     uint64 = 1 << 12
	FSRefer       uint64 = 1 << 13
	FSTruncate    uint64 = 1 << 14
	FSIoctlDev    uint64 = 1 << 15
	FSAll         uint64 = 1<<16 - 1
	netBindTCP           = 1 << 0
	netConnTCP           = 1 << 1
	scopeAbstUnix        = 1 << 0
	scopeSignal          = 1 << 1
)

// Loader is the dynamic loader, which the kernel must be allowed to execute for any program
// that is not static.
var Loader = map[string]string{"arm64": "/lib/ld-linux-aarch64.so.1", "amd64": "/lib64/ld-linux-x86-64.so.2"}[runtime.GOARCH]

// Landlock restricts the process to rules; all TCP bind/connect is denied.
func Landlock(rules []Rule) error {
	if weak.On {
		return nil
	}
	abi, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1 /* VERSION */)
	if e != 0 || abi < 6 {
		return fmt.Errorf("landlock ABI %d unavailable (%v): refusing to run unconfined", abi, e)
	}
	attr := rulesetAttr{handledFS: FSAll, handledNet: netBindTCP | netConnTCP, scoped: scopeAbstUnix | scopeSignal}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if e != 0 {
		return fmt.Errorf("landlock_create_ruleset: %v", e)
	}
	defer unix.Close(int(fd))
	for _, r := range rules {
		pfd, err := unix.Open(r.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			continue // path absent in this image: nothing to allow
		}
		st := unix.Stat_t{}
		unix.Fstat(pfd, &st)
		acc := r.Access
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			acc &= FSExecute | FSWriteFile | FSReadFile | FSTruncate | FSIoctlDev
		}
		pb := pathBeneathAttr{allowed: acc, parentFD: int32(pfd)}
		_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, 1 /* PATH_BENEATH */, uintptr(unsafe.Pointer(&pb)), 0, 0, 0)
		unix.Close(pfd)
		if e != 0 {
			return fmt.Errorf("landlock_add_rule %s: %v", r.Path, e)
		}
	}
	if err := restrictAllThreads(int(fd)); err != nil {
		return err
	}
	// No rule ever covers "/" itself, so nobody may list it any more, whichever thread asks.
	return OnManyThreads(func() error {
		d, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(d)
			return errors.New("landlock: a thread is not confined")
		}
		return nil
	})
}

// restrictAllThreads applies a ruleset to every thread. The kernel applies it only to the thread that asks,
// and a Go program moves its work from thread to thread: confining one of them would protect nothing.
func restrictAllThreads(ruleset int) error {
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %v", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); e != 0 {
		return fmt.Errorf("landlock_restrict_self: %v", e)
	}
	return nil
}

// OnManyThreads runs f at the same time on more threads than the program has used so far.
func OnManyThreads(f func() error) error {
	const n = 16
	res, all := make(chan error, n), make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			runtime.LockOSThread() // each keeps its own thread until all of them are done
			defer runtime.UnlockOSThread()
			ready.Done()
			<-all
			res <- f()
		}()
	}
	ready.Wait()
	close(all)
	var err error
	for i := 0; i < n; i++ {
		err = errors.Join(err, <-res)
	}
	return err
}

// Denied system calls: everything that could inspect other processes, change
// the kernel, create namespaces, or open non-local sockets.
var Denied = []string{
	"ptrace", "process_vm_readv", "process_vm_writev", "process_madvise", "pidfd_getfd",
	"bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register",
	"mount", "umount2", "pivot_root", "chroot", "unshare", "setns", "move_mount", "open_tree", "fsopen", "fsmount", "fsconfig", "fspick",
	"keyctl", "add_key", "request_key", "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
	"open_by_handle_at", "name_to_handle_at", "personality", "swapon", "swapoff", "reboot", "acct",
	"quotactl", "lookup_dcookie", "syslog", "vhangup", "settimeofday", "clock_settime", "adjtimex", "clock_adjtime",
	"setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setgroups", "capset",
	"mknodat", "memfd_secret", "landlock_create_ruleset",
}

// Seccomp installs the deny-list on all threads.
func Seccomp() error {
	if weak.On {
		return nil
	}
	// socket(): allow only AF_UNIX (1). Any other family gets EPERM.
	return seccomp.LoadFilter(seccomp.Filter{
		NoNewPrivs: true,
		Flag:       seccomp.FilterFlagTSync,
		Policy: seccomp.Policy{
			DefaultAction: seccomp.ActionAllow,
			Syscalls: []seccomp.SyscallGroup{
				{Action: seccomp.ActionErrno, Names: Denied},
				{Action: seccomp.ActionErrno, NamesWithCondtions: []seccomp.NameWithConditions{
					{Name: "socket", Conditions: []seccomp.Condition{{Argument: 0, Operation: seccomp.NotEqual, Value: unix.AF_UNIX}}},
				}},
			},
		},
	})
}

// Starts tries to run a program, for the attack tests. A program that ends with an error has still been
// started, so only a refusal to start it is an error here.
func Starts(name string, args ...string) error {
	err := exec.Command(name, args...).Run()
	var ended *exec.ExitError
	if errors.As(err, &ended) {
		return nil
	}
	return err
}
