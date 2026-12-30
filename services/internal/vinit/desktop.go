package vinit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"vaultos/internal/config"
	"vaultos/internal/desktop"
	"vaultos/internal/initsys"
	"vaultos/internal/sandbox"
	"vaultos/internal/sysinfo"
	"vaultos/internal/vault"
)

// step is one thing that really happened during start-up.
type step struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	State  string  `json:"state"` // ok, bad, running
	Detail string  `json:"detail"`
	At     float64 `json:"at"` // seconds since the kernel started
}

type desk struct {
	mu        sync.Mutex
	steps     []step
	shell     *exec.Cmd
	starts    []time.Time
	apps      map[int]string // pid -> app id
	noScreen  string
	notice    string // result of the last update, shown until the owner closes it
	noticeBad bool
	ask       string // a trusted screen an app asked for
}

func sinceKernel() float64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return round1(float64(ts.Sec) + float64(ts.Nsec)/1e9)
}

// mark records a step, or updates it when it was already running.
func (d *desk) mark(id, name, state, detail string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := step{id, name, state, detail, sinceKernel()}
	for i := range d.steps {
		if d.steps[i].ID == id {
			d.steps[i] = s
			return
		}
	}
	d.steps = append(d.steps, s)
}

func (d *desk) check(id, name string, c sysinfo.Check) {
	st := "ok"
	if !c.OK {
		st = "bad"
	}
	d.mark(id, name, st, c.Detail)
}

func (p *pid1) startDesktop() {
	if _, err := os.Stat(desktop.ShellPath); err != nil {
		p.desk.noScreen = "this image has no desktop"
		initsys.Logf("desktop not started: this image has none")
		return
	}
	if err := desktop.Prepare(); err != nil {
		p.desk.noScreen = err.Error()
		initsys.Logf("desktop not started: %v", err) // the serial console still works
		return
	}
	if err := desktop.SetupCgroups(); err != nil {
		initsys.Logf("cgroups: %v", err)
	}
	go p.serveShell()
	p.startShell()
}

func inGroup(c *exec.Cmd, name string, weight, memMB, pids int) func() {
	f, err := desktop.Group(name, weight, memMB, pids)
	if err != nil {
		initsys.Logf("cgroup %s: %v", name, err)
		return func() {}
	}
	c.SysProcAttr.UseCgroupFD, c.SysProcAttr.CgroupFD = true, int(f.Fd())
	return func() { f.Close() }
}

func (p *pid1) startShell() {
	d := &p.desk
	d.mu.Lock()
	defer d.mu.Unlock()
	if stopping.Load() {
		return
	}
	recent := 0
	for _, t := range d.starts {
		if time.Since(t) < time.Minute {
			recent++
		}
	}
	if recent >= 5 {
		initsys.Logf("the desktop stopped 5 times in a minute: not starting it again until the next boot")
		return
	}
	os.Remove(desktop.WlDir + "/wayland-0")
	os.Remove(desktop.WlDir + "/wayland-0.lock")
	c := desktop.ShellCommand()
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	done := inGroup(c, "shell", 1000, 768, 64)
	defer done()
	if err := c.Start(); err != nil {
		initsys.Logf("desktop: %v", err)
		return
	}
	d.shell, d.starts = c, append(d.starts, time.Now())
}

// deskReap handles the end of the shell or an app. When the shell ends, every app ends too
// and the shell comes back at the login screen: a crash never gives access or triggers a lockdown.
func (p *pid1) deskReap(pid int, ws unix.WaitStatus) bool {
	d := &p.desk
	d.mu.Lock()
	if id, ok := d.apps[pid]; ok {
		delete(d.apps, pid)
		d.mu.Unlock()
		if !ws.Exited() || ws.ExitStatus() != 0 {
			initsys.Logf("app %s ended (%v)", id, ws)
		}
		return true
	}
	if d.shell == nil || d.shell.Process.Pid != pid {
		d.mu.Unlock()
		return false
	}
	d.shell = nil
	for a := range d.apps {
		unix.Kill(a, unix.SIGKILL)
	}
	d.mu.Unlock()
	if stopping.Load() {
		return true
	}
	if p.v != nil {
		p.v.Audit(1, "vinit", "desktop restarted", fmt.Sprintf("the shell ended (%v)", ws))
	}
	time.AfterFunc(time.Second, p.startShell)
	return true
}

func (p *pid1) launch(id, token string) error {
	a, ok := desktop.Find(id)
	if !ok {
		return fmt.Errorf("no such app")
	}
	if !desktop.ValidToken(token) {
		return fmt.Errorf("not logged in")
	}
	if st, _ := p.v.State(); st != vault.StRunning {
		return fmt.Errorf("the system is not unlocked")
	}
	d := &p.desk
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, x := range d.apps {
		if x == id {
			return fmt.Errorf("already open")
		}
	}
	c, err := desktop.AppCommand(a, token)
	if err != nil {
		return err
	}
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	done := inGroup(c, "app-"+id, 200, 512, 64)
	defer done()
	err = c.Start()
	c.ExtraFiles[0].Close()
	if err != nil {
		initsys.Logf("app %s did not start: %v", id, err)
		return err
	}
	if d.apps == nil {
		d.apps = map[int]string{}
	}
	d.apps[c.Process.Pid] = id
	return nil
}

func (p *pid1) killApps() {
	p.desk.mu.Lock()
	defer p.desk.mu.Unlock()
	for a := range p.desk.apps {
		unix.Kill(a, unix.SIGKILL)
	}
}

// serveShell answers the graphical shell only: the socket belongs to its user, and the
// caller's user id is checked again on every connection.
func (p *pid1) serveShell() {
	os.Remove(desktop.ShellSock)
	os.Chmod(ctlDir, 0755) // the folder may be entered; each socket has its own owner and mode
	l, err := net.Listen("unix", desktop.ShellSock)
	if err != nil {
		initsys.Logf("shell socket: %v", err)
		return
	}
	os.Chmod(desktop.ShellSock, 0600)
	os.Chown(desktop.ShellSock, desktop.ShellUID, 0)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			uid := uint32(0xffffffff)
			if rc, err := c.(*net.UnixConn).SyscallConn(); err == nil {
				rc.Control(func(fd uintptr) {
					if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
						uid = cr.Uid
					}
				})
			}
			if uid != desktop.ShellUID {
				return
			}
			c.SetDeadline(time.Now().Add(10 * time.Minute))
			var req map[string]any
			if json.NewDecoder(bufio.NewReader(c)).Decode(&req) != nil {
				return
			}
			json.NewEncoder(c).Encode(p.handleShell(req))
		}()
	}
}

// handleShell is the complete list of what the graphical shell may ask for.
func (p *pid1) handleShell(req map[string]any) map[string]any {
	cmd := str(req, "cmd")
	if cmd == "boot" {
		p.desk.mu.Lock()
		steps := append([]step{}, p.desk.steps...)
		ask := p.desk.ask
		p.desk.ask = "" // shown once
		notice, bad := p.desk.notice, p.desk.noticeBad
		p.desk.mu.Unlock()
		out := map[string]any{"os": config.OSName, "version": config.Version, "steps": steps, "ask": ask, "notice": notice, "notice_bad": bad}
		if p.v == nil || p.fault != "" {
			out["state"], out["reason"] = "fault", p.fault
			return out
		}
		out["state"], out["reason"] = p.v.State()
		out["llm"] = p.llmAnswers.fresh(p.v.LLMPid(), time.Now())
		total, avail := sysinfo.Memory()
		out["memory_mb"] = map[string]int{"total": total, "available": avail}
		return out
	}
	if cmd == "reboot" || cmd == "poweroff" {
		return p.handle(req, true)
	}
	if p.v == nil {
		return map[string]any{"error": "fault: " + p.fault}
	}
	switch cmd {
	case "setup":
		return p.handle(req, true)
	case "unlock":
		r := p.handle(req, true)
		if r["error"] == "wrong PIN" {
			r["tries_left"] = p.v.PINTriesLeft()
		}
		return r
	case "launch":
		return errMap(p.launch(str(req, "app"), str(req, "token")))
	case "notice-read":
		p.desk.mu.Lock()
		p.desk.notice = ""
		p.desk.mu.Unlock()
		return map[string]any{"ok": true}
	case "close-apps":
		p.killApps()
		return map[string]any{"ok": true}
	}
	return map[string]any{"error": "not allowed"}
}

// lastAnswer remembers which LLM process last answered its health check, and when.
type lastAnswer struct {
	mu  sync.Mutex
	pid int
	at  time.Time
}

func (l *lastAnswer) set(pid int, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pid, l.at = pid, at
}

// fresh is true only if this very process has answered in the last 15 seconds. That a process exists proves nothing:
// it can still be loading the model, or hang. One late answer of a busy LLM is not enough to call it stopped.
func (l *lastAnswer) fresh(pid int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return pid != 0 && pid == l.pid && now.Sub(l.at) < 15*time.Second
}

// healthClient talks to a process that may be hacked, and PID 1 does so for hours. It reads nothing but a short header,
// follows no redirect and gives up after two seconds.
func healthClient(socket string) *http.Client {
	return &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true, MaxResponseHeaderBytes: 4096,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
}

// watchLLM asks the LLM for its health for as long as the system runs. It marks the last start-up step, and the desktop
// shows "LLM ready" only from these answers.
func (p *pid1) watchLLM() {
	c := healthClient(sandbox.Socket)
	p.desk.mark("llm", "LLM ready", "running", "starting")
	start, marked := time.Now(), ""
	for {
		if st, _ := p.v.State(); st != vault.StRunning {
			return
		}
		pid, ok := p.v.LLMPid(), false // before the question: a new process must answer for itself
		if r, err := c.Get("http://llm/health"); err == nil {
			r.Body.Close()
			ok = r.StatusCode == 200
		}
		if ok {
			p.llmAnswers.set(pid, time.Now())
		}
		switch {
		case ok && marked != "ok":
			p.desk.mark("llm", "LLM ready", "ok", "answered its health check")
			marked = "ok"
		case !ok && marked == "" && time.Since(start) > time.Minute:
			p.desk.mark("llm", "LLM ready", "bad", "no answer after a minute")
			marked = "bad"
		}
		if ok {
			time.Sleep(3 * time.Second)
		} else {
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// appTest runs the attack code as every app, one after the other, in the real app sandbox.
func (p *pid1) appTest() (string, error) {
	if st, _ := p.v.State(); st != vault.StRunning {
		return "", fmt.Errorf("unlock first")
	}
	d, err := p.v.DisksForTest()
	if err != nil {
		return "", err
	}
	out, bad := "", 0
	for _, a := range desktop.Apps {
		c, err := desktop.ProbeCommand(a.ID, d)
		if err != nil {
			return out, err
		}
		var b bytes.Buffer
		c.Stdout, c.Stderr = &b, &b
		done := inGroup(c, "app-"+a.ID, 200, 512, 64)
		err = initsys.Run(c)
		done()
		c.ExtraFiles[0].Close()
		out += "as the " + a.ID + " app:\n" + b.String()
		if err != nil {
			bad++
		}
	}
	p.v.Audit(0, "console", "app sandbox test", fmt.Sprintf("%d of %d apps failed", bad, len(desktop.Apps)))
	if bad > 0 {
		return out, fmt.Errorf("%d of %d apps failed the test", bad, len(desktop.Apps))
	}
	return out, nil
}
