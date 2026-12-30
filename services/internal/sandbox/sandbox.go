// Package sandbox starts llama-server so that even a fully compromised model
// process has nothing to reach: it runs as its own user, in empty network, PID,
// IPC and UTS namespaces, with Landlock limiting files (read-only system files,
// one socket directory, exec of llama-server only) and denying all TCP, and a
// seccomp filter that removes the kernel interfaces it never needs.
//
// The model is handed over as an already-open, sealed memfd on fd 3; the sandbox
// cannot open any model file itself.
package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
	"vaultos/internal/confine"
)

const (
	LlamaServer = "/usr/bin/llama-server"
	SocketDir   = "/run/llm"
	Socket      = SocketDir + "/llm.sock"
	UID, GID    = 1001, 1001
)

// Command returns the command vinit uses to start the sandbox (as root).
// modelFD must be a sealed memfd; it becomes fd 3 in the child.
func Command(model *os.File, threads, ctx int) *exec.Cmd {
	c := exec.Command("/usr/bin/vsandbox", strconv.Itoa(threads), strconv.Itoa(ctx))
	c.ExtraFiles = []*os.File{model}
	c.Env = []string{"PATH=/usr/bin", "HOME=/nonexistent", "LLAMA_ARG_NO_WEBUI=1"}
	c.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS, // no IPC namespace: the kernel has no SysV IPC at all
		Credential: &syscall.Credential{Uid: UID, Gid: GID, Groups: []uint32{}},
		Setsid:     true,
		Pdeathsig:  syscall.SIGKILL,
	}
	return c
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "vsandbox: "+f+"\n", a...)
	os.Exit(1)
}

// serverArgs is the complete command line of llama-server.
// --cache-ram 0: by default llama-server keeps the prompts of earlier chats in up to 8 GB of memory. That is more than
// the machine has (the kernel then kills the LLM), and one user's text would stay in memory after the answer.
// --ctx-checkpoints: copies of the state inside the current chat, 32 by default; four are enough to go on with a chat.
func serverArgs(threads, ctx string) []string {
	return []string{LlamaServer,
		"--model", "/proc/self/fd/3", "--host", Socket,
		"--threads", threads, "--ctx-size", ctx, "--parallel", "1", "--cache-ram", "0", "--ctx-checkpoints", "4",
		"--load-mode", "mmap+mlock", "--no-webui", "--no-slots", "--jinja", "--log-disable",
	}
}

// Main runs inside the new namespaces as the llm user, then becomes llama-server.
func Main() {
	runtime.LockOSThread()
	if os.Getuid() != UID {
		fail("must start as uid %d", UID)
	}
	threads, ctx := os.Args[1], os.Args[2]
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	// The model must arrive as a sealed memfd that nobody can modify any more.
	seals, err := unix.FcntlInt(3, unix.F_GET_SEALS, 0)
	const want = unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL
	if err != nil || seals&want != want {
		fail("fd 3 is not a sealed model memfd")
	}
	R, X := confine.FSReadFile|confine.FSReadDir, confine.FSExecute
	if err := confine.Landlock([]confine.Rule{
		{"/usr/lib", R}, {"/lib", R}, {"/etc/ld.so.cache", confine.FSReadFile}, {LlamaServer, confine.FSReadFile | X},
		{"/proc", R}, {"/sys/devices/system/cpu", R}, {"/dev/null", confine.FSReadFile | confine.FSWriteFile},
		{confine.Loader, confine.FSReadFile | X}, // the ELF interpreter is exec-checked too
		{"/dev/urandom", confine.FSReadFile}, {SocketDir, confine.FSMakeSock | confine.FSRemoveFile | confine.FSReadDir},
	}); err != nil {
		fail("%v", err)
	}
	if err := confine.Seccomp(); err != nil {
		fail("seccomp: %v", err)
	}
	args := serverArgs(threads, ctx)
	if len(os.Args) > 3 && os.Args[3] == "selftest" {
		selfTest()
	}
	unix.Umask(0o007) // socket becomes 0770: group gw (the gateway) may connect
	err = unix.Exec(LlamaServer, args, os.Environ())
	fail("exec: %v", err)
}
