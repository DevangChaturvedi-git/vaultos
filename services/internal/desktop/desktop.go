// Package desktop starts the graphical shell and its apps, each as its own user in its
// own sandbox. The shell draws the trusted screens (setup, PIN, login, lock); apps never do.
package desktop

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"vaultos/internal/confine"
)

const (
	ShellUID  = 1003
	AppGID    = 1010 // may connect to the gateway's local socket
	WlGID     = 1011 // may connect to the shell's Wayland socket
	WlDir     = "/run/wl"
	shellDir  = "/run/vshell" // the shell's private runtime folder; the socket in WlDir is reached from here as ../wl
	ShellPath = "/usr/bin/vshell"
	ShellSock = "/run/vault/shell.sock"
	uiDir     = "/usr/share/vaultos/ui"
	appsDir   = "/usr/share/vaultos/apps"
)

// Apps is the whole list, in dock order. The user id tells the shell which app a window
// belongs to: an app cannot choose or fake it.
var Apps = []App{
	{"chat", 2001}, {"security", 2002}, {"attacklab", 2003}, {"activity", 2004},
	{"monitor", 2005}, {"settings", 2006}, {"console", 2007},
}

type App struct {
	ID  string
	UID uint32
}

func Find(id string) (App, bool) {
	for _, a := range Apps {
		if a.ID == id {
			return a, true
		}
	}
	return App{}, false
}

// Prepare hands the display and input devices to the shell's user and makes the Wayland folder.
func Prepare() error {
	os.MkdirAll(WlDir, 0750)
	if err := os.Chown(WlDir, ShellUID, WlGID); err != nil {
		return err
	}
	// setgid: the socket the shell makes there gets the group of the apps, which may then connect.
	if err := os.Chmod(WlDir, 0750|os.ModeSetgid); err != nil {
		return err
	}
	os.MkdirAll(shellDir, 0700)
	if err := os.Chown(shellDir, ShellUID, ShellUID); err != nil {
		return err
	}
	cards, _ := filepath.Glob("/dev/dri/card*")
	if len(cards) == 0 {
		return fmt.Errorf("no display device")
	}
	inputs, _ := filepath.Glob("/dev/input/event*")
	for _, d := range append(cards, inputs...) {
		if err := os.Chown(d, ShellUID, 0); err != nil {
			return err
		}
		os.Chmod(d, 0600)
	}
	return nil
}

var commonEnv = []string{"PATH=/usr/bin", "HOME=/nonexistent", "LANG=C.UTF-8",
	"QT_QUICK_BACKEND=software", "QML_DISABLE_DISK_CACHE=1"}

// ShellCommand is the graphical shell. It shares no namespace tricks with apps: it needs the
// devices, but it has no network, no capabilities and only the files listed in Main.
func ShellCommand() *exec.Cmd {
	c := exec.Command("/usr/bin/vdesk", "shell")
	inputs, _ := filepath.Glob("/dev/input/event*")
	// Without disable-zap, Qt itself ends the shell on Ctrl+Alt+Backspace, and every open app with it. Now these keys do nothing.
	c.Env = append([]string{"QT_QPA_EVDEV_KEYBOARD_PARAMETERS=disable-zap", "QT_QPA_PLATFORM=linuxfb", "QT_QPA_FB_DRM=1", "XDG_RUNTIME_DIR=" + shellDir, "VAULTOS_WL_SOCKET=../wl/wayland-0"}, commonEnv...)
	if m := mouseParameters(inputs); m != "" {
		// Qt also takes QEMU's pointer for a touchscreen, because it reports BTN_TOUCH. The first movement then arrives as
		// a finger that is never lifted, and the button under it stays dead. A path that does not exist ends that search.
		c.Env = append(c.Env, "QT_QPA_EVDEV_MOUSE_PARAMETERS="+m, "QT_QPA_EVDEV_TOUCHSCREEN_PARAMETERS=/dev/input/no-touchscreen")
	}
	c.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWUTS,
		Credential: &syscall.Credential{Uid: ShellUID, Gid: ShellUID, Groups: []uint32{AppGID, WlGID}},
		Setsid:     true, Pdeathsig: syscall.SIGKILL,
	}
	return c
}

// AppCommand starts one app. token reaches it only through file descriptor 3.
func AppCommand(a App, token string) (*exec.Cmd, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	if _, err := w.WriteString(token); err != nil { // a token is far smaller than the pipe
		return nil, err
	}
	w.Close()
	c := exec.Command("/usr/bin/vdesk", "app", a.ID)
	c.ExtraFiles = []*os.File{r}
	c.Env = append([]string{"QT_QPA_PLATFORM=wayland", "WAYLAND_DISPLAY=" + WlDir + "/wayland-0"}, commonEnv...)
	c.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWUTS | syscall.CLONE_NEWPID,
		Credential: &syscall.Credential{Uid: a.UID, Gid: a.UID, Groups: []uint32{AppGID, WlGID}},
		Setsid:     true, Pdeathsig: syscall.SIGKILL,
	}
	return c, nil
}

// Main runs as the target user, confines itself and becomes the shell or the app.
func Main() {
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 1024, Max: 1024})
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	if os.Getuid() == 0 {
		fail("must not run as root")
	}
	R, X := confine.FSReadFile|confine.FSReadDir, confine.FSExecute
	rules := []confine.Rule{
		{Path: "/usr/lib", Access: R | X}, {Path: "/lib", Access: R | X}, {Path: confine.Loader, Access: R | X}, {Path: "/usr/qml", Access: R | X},
		{Path: uiDir, Access: R}, {Path: "/usr/share/fonts", Access: R}, {Path: "/etc/fonts", Access: R},
		{Path: "/proc/self", Access: R}, {Path: "/dev/urandom", Access: confine.FSReadFile},
		{Path: "/dev/null", Access: confine.FSReadFile | confine.FSWriteFile},
	}
	var argv []string
	var attack *App
	switch {
	case len(os.Args) == 2 && os.Args[1] == "shell" && os.Getuid() == ShellUID:
		argv = []string{ShellPath}
		unix.Umask(0007)
		dev := R | confine.FSWriteFile | confine.FSIoctlDev
		rules = append(rules, confine.Rule{Path: argv[0], Access: R | X}, confine.Rule{Path: "/dev/dri", Access: dev},
			confine.Rule{Path: "/dev/input", Access: dev}, confine.Rule{Path: "/usr/share/X11/xkb", Access: R},
			confine.Rule{Path: appsDir, Access: R}, confine.Rule{Path: "/sys/class/drm", Access: R}, confine.Rule{Path: "/sys/devices", Access: R},
			confine.Rule{Path: WlDir, Access: R | confine.FSWriteFile | confine.FSMakeSock | confine.FSMakeReg | confine.FSRemoveFile})
	case (len(os.Args) == 3 || len(os.Args) == 4 && os.Args[3] == "probe") && os.Args[1] == "app":
		a, ok := Find(os.Args[2])
		if !ok || os.Getuid() != int(a.UID) {
			fail("wrong app or user")
		}
		dir := appsDir + "/" + a.ID
		argv = []string{"/usr/bin/vapp", "--app", dir}
		if len(os.Args) == 4 {
			attack = &a
		}
		// Only this app's own folder: it cannot even list the other apps.
		rules = append(rules, confine.Rule{Path: argv[0], Access: R | X}, confine.Rule{Path: dir, Access: R})
	default:
		fail("usage: vdesk shell | vdesk app <id>")
	}
	if err := confine.Landlock(rules); err != nil {
		fail("%v", err)
	}
	if err := confine.Seccomp(); err != nil {
		fail("%v", err)
	}
	if attack != nil {
		probe(*attack)
	}
	fail("exec: %v", unix.Exec(argv[0], argv, os.Environ()))
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "vdesk: "+f+"\n", a...)
	os.Exit(1)
}

// ---- cgroups: memory limits, and CPU weights that keep the interface smooth next to the LLM ----

const cgRoot = "/sys/fs/cgroup"

// SetupCgroups mounts cgroup v2 and turns on the controllers we use.
func SetupCgroups() error {
	if err := unix.Mount("cgroup2", cgRoot, "cgroup2", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil && err != unix.EBUSY {
		return err
	}
	return os.WriteFile(cgRoot+"/cgroup.subtree_control", []byte("+cpu +memory +pids"), 0)
}

// Group returns an open cgroup folder for SysProcAttr.CgroupFD.
func Group(name string, weight, memMB, pids int) (*os.File, error) {
	d := filepath.Join(cgRoot, name)
	if err := os.MkdirAll(d, 0755); err != nil {
		return nil, err
	}
	set := map[string]string{"cpu.weight": strconv.Itoa(weight), "pids.max": strconv.Itoa(pids)}
	if memMB > 0 {
		set["memory.max"] = strconv.Itoa(memMB << 20)
	}
	for f, v := range set {
		if err := os.WriteFile(filepath.Join(d, f), []byte(v), 0); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	return os.Open(d)
}

// ValidToken accepts only the characters of our session tokens.
func ValidToken(t string) bool {
	return len(t) == 43 && strings.Trim(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}
