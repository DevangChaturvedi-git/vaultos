// Package vinit is VaultOS's PID 1. It sets up the system, owns the vault core,
// supervises the console, the gateway and the LLM sandbox, serves the two control
// sockets and runs the integrity monitor.
package vinit

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"vaultos/internal/config"
	"vaultos/internal/desktop"
	"vaultos/internal/gateway"
	"vaultos/internal/initsys"
	"vaultos/internal/luks"
	"vaultos/internal/netcfg"
	"vaultos/internal/sandbox"
	"vaultos/internal/sysinfo"
	"vaultos/internal/tpmkeys"
	"vaultos/internal/update"
	"vaultos/internal/users"
	"vaultos/internal/vault"
	"vaultos/internal/weak"
)

const (
	gwUID  = 1002
	appGID = 1010 // group gwapp: the desktop shell and its apps
	ctlDir = "/run/vault"
)

type pid1 struct {
	mu       sync.Mutex
	v        *vault.Vault
	fault    string
	listener *os.File
	appSock  *os.File
	gw       *exec.Cmd
	console  *exec.Cmd
	tlsFP    string
	started  time.Time
	probe    sync.Mutex
	desk     desk
	apiOn    atomic.Bool

	llmAnswers lastAnswer
}

func Main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "vinit must run as PID 1")
		os.Exit(1)
	}
	p := &pid1{started: time.Now()}
	initsys.MountAll()
	initsys.ApplySysctls()
	unix.Sethostname([]byte(config.OSID))
	unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE) // vinit's memory (keys) never leaves RAM
	initsys.Logf("%s %s starting", config.OSName, config.Version)
	if weak.On {
		initsys.Logf("%s: do not use", weak.Marker)
	}
	p.desk.check("secure_boot", "Secure Boot", sysinfo.SecureBoot())
	// Read the whole verified root once: dm-verity checks every block, so any changed
	// byte anywhere in the root filesystem stops this boot (panic_on_corruption).
	if f, err := os.Open("/dev/dm-0"); err == nil {
		n, err := io.Copy(io.Discard, f)
		f.Close()
		initsys.Logf("root filesystem verified by dm-verity: %d bytes (%v)", n, err)
		p.desk.check("integrity", "System check", sysinfo.Check{OK: err == nil && n > 0, Detail: fmt.Sprintf("every block of the system image matches the signed hash (%d MB)", n>>20)})
	} else {
		p.desk.mark("integrity", "System check", "bad", err.Error())
	}

	v, err := vault.New()
	if err != nil {
		p.fault = err.Error()
		initsys.Logf("FAULT: %v", err)
	} else {
		p.v = v
		if err := netcfg.Up(v.Cfg.Address); err != nil {
			initsys.Logf("network: %v", err)
		}
		if err := netcfg.Firewall(false); err != nil {
			p.fault = "firewall: " + err.Error()
			initsys.Logf("FAULT: %v", p.fault)
		}
		if l, err := net.Listen("tcp4", fmt.Sprintf(":%d", netcfg.TLSPort)); err == nil {
			p.listener, _ = l.(*net.TCPListener).File()
			l.Close()
		} else {
			initsys.Logf("listen: %v", err)
		}
		v.OnRunning = func() {
			if err := p.applyNetwork(); err != nil {
				initsys.Logf("network API: %v", err)
			}
			if msg, failed := update.Outcome(v, config.Version); msg != "" {
				p.desk.mu.Lock()
				p.desk.notice, p.desk.noticeBad = msg, failed
				p.desk.mu.Unlock()
				initsys.Logf("%s", msg)
			}
			p.startGateway()
			if v.LLMPid() != 0 {
				go p.watchLLM()
			}
		}
		v.OnStep = p.desk.mark
		v.OnStop = p.stopGateway
		if st, _ := v.State(); st == vault.StSetup {
			// nothing to confirm before the device is provisioned
		} else if trial, err := update.ConfirmBoot(v); err != nil && trial {
			// A new release that cannot pass its own start checks goes back to the old slot.
			initsys.Logf("trial boot of slot %s failed (%v): returning to the previous release", update.CurrentSlot(), err)
			time.Sleep(2 * time.Second)
			p.shutdown(unix.LINUX_REBOOT_CMD_RESTART)
		}
	}
	os.MkdirAll(ctlDir, 0750)
	os.Chown(ctlDir, 0, gwUID)
	go p.serve(ctlDir+"/console.sock", 0600, true)
	go p.serve(ctlDir+"/ctl.sock", 0660, false)
	p.startConsole()
	p.startDesktop()
	desktop.PowerButtons(func() {
		if p.v != nil {
			p.v.Audit(0, "vinit", "power button", "shutting down")
			p.v.FlushAudit()
		}
		p.shutdown(unix.LINUX_REBOOT_CMD_POWER_OFF)
	})
	if p.v != nil {
		go p.monitor()
	}

	sig := make(chan os.Signal, 8)
	signal.Notify(sig, unix.SIGCHLD, unix.SIGTERM, unix.SIGINT, unix.SIGUSR1, unix.SIGUSR2)
	go func() { // collects what a signal could not, while a program was being waited for
		for range time.Tick(2 * time.Second) {
			select {
			case sig <- unix.SIGCHLD:
			default:
			}
		}
	}()
	for s := range sig {
		switch s {
		case unix.SIGCHLD:
			p.reap()
		case unix.SIGTERM, unix.SIGUSR2:
			p.shutdown(unix.LINUX_REBOOT_CMD_RESTART)
		case unix.SIGUSR1, unix.SIGINT:
			p.shutdown(unix.LINUX_REBOOT_CMD_POWER_OFF)
		}
	}
}

// children lists the long-running programs PID 1 started itself.
func (p *pid1) children() []int {
	var l []int
	p.mu.Lock()
	for _, c := range []*exec.Cmd{p.console, p.gw} {
		if c != nil {
			l = append(l, c.Process.Pid)
		}
	}
	p.mu.Unlock()
	p.desk.mu.Lock()
	if p.desk.shell != nil {
		l = append(l, p.desk.shell.Process.Pid)
	}
	for a := range p.desk.apps {
		l = append(l, a)
	}
	p.desk.mu.Unlock()
	if p.v != nil {
		if pid := p.v.LLMPid(); pid != 0 {
			l = append(l, pid)
		}
	}
	return l
}

func (p *pid1) reap() {
	for {
		pid, ws := initsys.ReapOne(p.children())
		if pid == 0 {
			return
		}
		if p.deskReap(pid, ws) {
			continue
		}
		p.mu.Lock()
		con, gw := p.console, p.gw
		p.mu.Unlock()
		switch {
		case con != nil && con.Process.Pid == pid:
			time.AfterFunc(time.Second, p.startConsole)
		case gw != nil && gw.Process.Pid == pid:
			initsys.Logf("gateway exited (%v), restarting", ws)
			p.mu.Lock()
			p.gw = nil
			p.mu.Unlock()
			if st, _ := p.v.State(); st == vault.StRunning {
				time.AfterFunc(2*time.Second, p.startGateway)
			}
		case p.v != nil && p.v.LLMExited(pid):
		}
	}
}

// stopping is set once the system goes down: nothing is started again after that.
var stopping atomic.Bool

func (p *pid1) shutdown(cmd int) {
	if stopping.Swap(true) {
		return
	}
	if p.v != nil {
		p.v.Stopping()
	}
	initsys.Shutdown(cmd, func() {
		if p.v == nil {
			return
		}
		if err := p.v.CloseData(); err != nil {
			initsys.Logf("data disk: %v", err)
		}
	})
}

func (p *pid1) startConsole() {
	if stopping.Load() {
		return
	}
	c := exec.Command("/usr/bin/vconsole")
	tty, err := os.OpenFile("/dev/console", os.O_RDWR, 0)
	if err != nil {
		initsys.Logf("console: %v", err)
		return
	}
	c.Stdin, c.Stdout, c.Stderr = tty, tty, tty
	c.Env = []string{"PATH=/usr/bin"}
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := c.Start(); err != nil {
		initsys.Logf("console: %v", err)
		return
	}
	tty.Close()
	p.mu.Lock()
	p.console = c
	p.mu.Unlock()
}

// gatewayTest starts attack code as the gateway's user and in its confinement, next to the real gateway.
func (p *pid1) gatewayTest() (string, error) {
	if st, _ := p.v.State(); st != vault.StRunning {
		return "", fmt.Errorf("unlock first")
	}
	d, err := p.v.DisksForTest()
	if err != nil {
		return "", err
	}
	c := gateway.ProbeCommand(d)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gwUID, Gid: gwUID, Groups: []uint32{}},
		Setsid: true, Pdeathsig: syscall.SIGKILL}
	var b bytes.Buffer
	c.Stdout, c.Stderr = &b, &b
	err = initsys.Run(c)
	p.v.Audit(0, "console", "gateway sandbox test", fmt.Sprintf("exit %v", err))
	return b.String(), err
}

func (p *pid1) startGateway() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gw != nil || p.listener == nil || stopping.Load() {
		return
	}
	c := exec.Command("/usr/bin/vgw")
	c.ExtraFiles = []*os.File{p.listener}
	c.Env = []string{"PATH=/usr/bin", "HOME=/data/gw"}
	if p.appSock == nil {
		if f, err := openAppSocket(); err != nil {
			initsys.Logf("app socket: %v", err)
		} else {
			p.appSock = f
		}
	}
	if p.appSock != nil {
		c.ExtraFiles = append(c.ExtraFiles, p.appSock)
		c.Env = append(c.Env, "VAULTOS_APP_SOCKET=1")
	}
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gwUID, Gid: gwUID, Groups: []uint32{}},
		Setsid: true, Pdeathsig: syscall.SIGKILL}
	if err := c.Start(); err != nil {
		initsys.Logf("gateway: %v", err)
		return
	}
	p.gw = c
}

// openAppSocket makes the desktop's only way to the backend. It stays open while the
// gateway restarts, and only the group gwapp can connect.
func openAppSocket() (*os.File, error) {
	const dir, path = "/run/gw", "/run/gw/app.sock"
	os.MkdirAll(dir, 0750)
	os.Chown(dir, 0, appGID)
	os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	os.Chmod(path, 0660)
	os.Chown(path, 0, appGID)
	f, err := l.File()
	l.Close()
	return f, err
}

// applyNetwork sets the firewall to the owner's choice.
func (p *pid1) applyNetwork() error {
	on := p.v.NetworkAPI()
	if err := netcfg.Firewall(on); err != nil {
		return err
	}
	p.apiOn.Store(on)
	return nil
}

func (p *pid1) stopGateway() {
	p.mu.Lock()
	gw := p.gw
	p.gw = nil
	p.mu.Unlock()
	if gw != nil {
		gw.Process.Kill()
	}
}

// ---- control sockets ----

func (p *pid1) serve(path string, mode os.FileMode, console bool) {
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		initsys.Logf("control socket %s: %v", path, err)
		return
	}
	os.Chmod(path, mode)
	os.Chown(path, 0, gwUID)
	for {
		c, err := l.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Minute))
			var req map[string]any
			if json.NewDecoder(bufio.NewReader(c)).Decode(&req) != nil {
				return
			}
			rsp := p.handle(req, console)
			json.NewEncoder(c).Encode(rsp)
		}()
	}
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func errMap(err error) map[string]any {
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{"ok": true}
}

func (p *pid1) handle(req map[string]any, console bool) map[string]any {
	cmd := str(req, "cmd")
	if p.v == nil {
		if cmd == "status" || cmd == "state" {
			return map[string]any{"state": "fault", "reason": p.fault}
		}
		return map[string]any{"error": "fault: " + p.fault}
	}
	v := p.v
	// Commands accepted from both sockets.
	switch cmd {
	case "status":
		return p.status()
	case "state":
		st, reason := v.State()
		return map[string]any{"state": st, "reason": reason, "version": config.Version, "ident": v.Ident,
			"recipient": v.DeviceRecipient(), "tls_sha256": p.tlsFP, "data_device": v.Cfg.DataDevice}
	case "security":
		return p.security()
	case "system":
		return p.system()
	case "sandbox-test": // read-only probe; one at a time
		if !p.probe.TryLock() {
			return map[string]any{"error": "a sandbox test is already running"}
		}
		defer p.probe.Unlock()
		out, err := v.SandboxSelfTest()
		r := errMap(err)
		r["output"] = out
		return r
	case "gateway-test":
		if !p.probe.TryLock() {
			return map[string]any{"error": "a sandbox test is already running"}
		}
		defer p.probe.Unlock()
		out, err := p.gatewayTest()
		r := errMap(err)
		r["output"] = out
		return r
	case "app-test":
		if !p.probe.TryLock() {
			return map[string]any{"error": "a sandbox test is already running"}
		}
		defer p.probe.Unlock()
		out, err := p.appTest()
		r := errMap(err)
		r["output"] = out
		return r
	case "health":
		st, _ := v.State()
		return map[string]any{"status": st, "model_loaded": v.LLMPid() != 0}
	case "audit":
		lvl, _ := req["level"].(float64)
		if !console && lvl >= 3 {
			lvl = 2 // the gateway cannot write level-3 events
		}
		v.Audit(int(lvl), "gw:"+str(req, "actor"), str(req, "event"), str(req, "detail"))
		return map[string]any{"ok": true}
	case "audit-tail":
		recs, chain := v.AuditTail(300)
		return map[string]any{"records": recs, "chain": chain}
	case "lock":
		go v.Level2(str(req, "reason"))
		return map[string]any{"ok": true}
	case "tls-fingerprint":
		if !console {
			p.mu.Lock()
			p.tlsFP = str(req, "sha256")
			p.mu.Unlock()
		}
		return map[string]any{"ok": true}
	case "wipe-challenge":
		return map[string]any{"nonce": v.WipeChallenge(), "recipient": v.DeviceRecipient()}
	case "wipe-order":
		sig, err := base64.StdEncoding.DecodeString(str(req, "signature"))
		if err != nil {
			return errMap(err)
		}
		return errMap(v.SignedWipe(str(req, "nonce"), sig))
	case "network-api":
		if on, ok := req["enabled"].(bool); ok {
			who := "console"
			if !console {
				who = "gw:" + str(req, "actor")
			}
			if st, _ := v.State(); st != vault.StRunning {
				return map[string]any{"error": "unlock first"}
			}
			if err := v.SetNetworkAPI(on, who); err != nil {
				return errMap(err)
			}
			if err := p.applyNetwork(); err != nil {
				return errMap(err)
			}
		}
		return map[string]any{"enabled": p.apiOn.Load()}
	case "update-peek":
		m, err := update.Peek()
		if err != nil {
			return errMap(err)
		}
		if m == nil {
			return map[string]any{"available": nil}
		}
		return map[string]any{"available": map[string]any{"version": m.Version, "version_code": m.VersionCode, "newer": m.VersionCode > v.Version()}}
	case "update-disk":
		r, err := update.Install(v, update.UpdateDisk)
		if err != nil {
			return errMap(err)
		}
		return r
	case "ask-change-pin": // only asks the shell to show its own screen
		p.desk.mu.Lock()
		p.desk.ask = "change-pin"
		p.desk.mu.Unlock()
		return map[string]any{"ok": true}
	case "update":
		r, err := update.Install(v, str(req, "path"))
		if err != nil {
			return errMap(err)
		}
		return r
	}
	if !console {
		return map[string]any{"error": "not allowed"}
	}
	// Console-only commands (local physical presence).
	if r, ok := devCommand(p, cmd); ok {
		return r
	}
	switch cmd {
	case "setup":
		return errMap(v.Setup([]byte(str(req, "pin")), str(req, "user"), []byte(str(req, "password"))))
	case "unlock":
		ack, _ := req["ack"].(bool)
		if n := str(req, "new_pin"); n != "" {
			return errMap(v.UnlockNewPIN([]byte(str(req, "pin")), []byte(n), ack))
		}
		return errMap(v.Unlock([]byte(str(req, "pin")), ack))
	case "wipe":
		return errMap(v.ConsoleWipe([]byte(str(req, "pin")), str(req, "phrase")))
	case "unlock-user":
		db, err := users.Load("/data/gw/users.json")
		if err != nil {
			return errMap(err)
		}
		name := str(req, "user")
		if err := db.Update(name, func(u *users.User) { u.LockedUntil, u.Failures, u.Disabled = time.Time{}, 0, false }); err != nil {
			return errMap(err)
		}
		os.Chown("/data/gw/users.json", gwUID, gwUID)
		v.Audit(1, "console", "account unlocked at the console", name)
		p.stopGateway() // the gateway keeps users and failed-login counters in memory
		go func() { time.Sleep(time.Second); p.startGateway() }()
		return map[string]any{"ok": true}
	case "tpm-test":
		return map[string]any{"output": v.TPMSelfTest([]byte(str(req, "pin"))) + "\n"}
	case "reboot":
		go func() {
			time.Sleep(300 * time.Millisecond)
			v.FlushAudit()
			p.shutdown(unix.LINUX_REBOOT_CMD_RESTART)
		}()
		return map[string]any{"ok": true}
	case "poweroff":
		go func() {
			time.Sleep(300 * time.Millisecond)
			v.FlushAudit()
			p.shutdown(unix.LINUX_REBOOT_CMD_POWER_OFF)
		}()
		return map[string]any{"ok": true}
	}
	return map[string]any{"error": "unknown command"}
}

// status collects only real, freshly measured state.
func (p *pid1) status() map[string]any {
	v := p.v
	st, reason := v.State()
	total, avail := sysinfo.Memory()
	out := map[string]any{
		"os": config.OSName, "version": config.Version, "ident": v.Ident, "state": st, "reason": reason,
		"kernel": sysinfo.Kernel(), "uptime": sysinfo.Uptime(), "memory_mb": map[string]int{"total": total, "available": avail},
		"checks": sysinfo.All(), "model": v.ModelInfo(), "wipe_enabled": v.Cfg.WipeEnabled,
	}
	if s, err := luks.Status("vaultdata"); err == nil {
		out["data_volume"] = strings.TrimSpace(s)
	} else {
		out["data_volume"] = "not open: " + err.Error()
	}
	if pid := v.LLMPid(); pid != 0 {
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		out["llm"] = map[string]any{"pid": pid, "exe": exe}
	}
	if r, err := netcfg.Rules(); err == nil {
		out["firewall"] = r
	}
	if d, err := tpmkeys.Open(); err == nil {
		c, _ := d.Counter()
		p15, _ := d.ReadPCR(tpmkeys.PCRVolume)
		out["tpm"] = map[string]any{"anti_rollback_counter": c, "key_access_closed": fmt.Sprintf("%x", p15) != strings.Repeat("0", 64)}
		d.Close()
	}
	out["slot"] = update.CurrentSlot()
	return out
}

// monitor re-checks the running system. Two failed rounds in a row are a
// failed service check (level 2), so a single glitch is not a false alarm.
func (p *pid1) monitor() {
	strikes := map[string]int{}
	for range time.Tick(15 * time.Second) {
		st, _ := p.v.State()
		if st != vault.StRunning {
			continue
		}
		problems := []string{}
		if k := initsys.CheckSysctls(); k != "" {
			problems = append(problems, "sysctl "+k+" changed")
		}
		if l := sysinfo.Lockdown(); !l.OK {
			problems = append(problems, "kernel lockdown is "+l.Detail)
		}
		if r := sysinfo.RootFS(); !r.OK {
			problems = append(problems, "root filesystem not read-only")
		}
		if pid := p.v.LLMPid(); pid != 0 {
			if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && exe != sandbox.LlamaServer {
				problems = append(problems, "LLM process runs "+exe)
			}
		}
		if r, err := netcfg.Rules(); err != nil || strings.Contains(r, "policy accept") {
			problems = append(problems, "firewall policy changed")
		}
		seen := map[string]bool{}
		for _, pr := range problems {
			seen[pr] = true
			strikes[pr]++
			if strikes[pr] >= 2 {
				p.v.Level2("integrity monitor: " + pr)
			}
		}
		for k := range strikes {
			if !seen[k] {
				delete(strikes, k)
			}
		}
	}
}
