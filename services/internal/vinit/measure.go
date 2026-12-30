package vinit

import (
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"vaultos/internal/desktop"
	"vaultos/internal/luks"
	"vaultos/internal/netcfg"
	"vaultos/internal/sandbox"
	"vaultos/internal/sysinfo"
	"vaultos/internal/tpmkeys"
	"vaultos/internal/vault"
)

type secItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	State    string `json:"state"` // ok, warn, bad, unknown
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
	Checked  string `json:"checked"`
}

// security measures every item now. A check that gives no answer is "unknown", never "ok".
func (p *pid1) security() map[string]any {
	items := []secItem{}
	add := func(id, name, state, detail, evidence string) {
		items = append(items, secItem{id, name, state, detail, evidence, time.Now().UTC().Format(time.RFC3339)})
	}
	pick := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "bad"
	}
	v := p.v

	sb := sysinfo.SecureBoot()
	add("secure_boot", "Secure Boot", pick(sb.OK), word(sb.OK, "On, with our keys enrolled", "Not enforced"), sb.Detail)

	root, hash := sysinfo.RootFS(), vault.RootHash()
	verity := root.OK && strings.HasPrefix(root.Detail, "/dev/dm-0 ") && len(hash) == 64
	if !verity && root.OK && strings.HasPrefix(root.Detail, "/dev/root ") && len(hash) == 64 {
		// the kernel names the root device it was given on the signed command line
		if b, err := os.ReadFile("/proc/cmdline"); err == nil {
			verity = strings.Contains(" "+string(b)+" ", " root=/dev/dm-0 ")
		}
	}
	add("integrity", "System integrity", pick(verity), word(verity, "The system image is read-only and checked block by block", "The system is not running from the checked image"),
		root.Detail+"; dm-verity root hash "+hash)

	if s, err := luks.Status("vaultdata"); err != nil {
		add("disk_encryption", "Disk encryption", "unknown", "The data disk did not answer", err.Error())
	} else {
		ok := strings.Contains(s, "LUKS2") && strings.Contains(s, "aes-xts")
		add("disk_encryption", "Disk encryption", pick(ok), word(ok, "The data disk is encrypted", "The data disk is not encrypted as expected"), strings.Join(strings.Fields(s), " "))
	}

	if m := v.ModelInfo(); m != "" && v.LLMPid() != 0 {
		add("model_encryption", "Model encryption", "ok", "The model on disk is encrypted; its integrity and our signature were checked when it was loaded", m)
	} else {
		add("model_encryption", "Model encryption", "unknown", "No model is loaded", "no running LLM process")
	}

	if t := sysinfo.TPM(); !t.OK {
		add("tpm", "TPM", "bad", "No usable TPM", t.Detail)
	} else if d, err := tpmkeys.Open(); err != nil {
		add("tpm", "TPM", "unknown", "The TPM did not answer", err.Error())
	} else {
		pcr, err := d.ReadPCR(tpmkeys.PCRVolume)
		cnt, cerr := d.Counter()
		d.Close()
		closed := fmt.Sprintf("%x", pcr) != strings.Repeat("0", 64)
		switch {
		case err != nil || cerr != nil:
			add("tpm", "TPM", "unknown", "The TPM did not answer every question", fmt.Sprint(err, " ", cerr))
		default:
			add("tpm", "TPM", pick(closed), word(closed, "Key access is closed until the next start", "Key access is still open"),
				fmt.Sprintf("%s; PCR 15 %x; anti-rollback counter %d", t.Detail, pcr, cnt))
		}
	}

	if pid := v.LLMPid(); pid == 0 {
		add("sandbox", "LLM sandbox", "unknown", "The LLM is not running", "no LLM process")
	} else {
		st := procStatus(pid)
		mine, e1 := os.Readlink("/proc/self/ns/net")
		theirs, e2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid))
		uid := strings.Fields(st["Uid"])
		ok := e1 == nil && e2 == nil && mine != theirs && st["NoNewPrivs"] == "1" && st["Seccomp"] == "2" &&
			len(uid) > 0 && uid[0] == fmt.Sprint(sandbox.UID)
		add("sandbox", "LLM sandbox", pick(ok), word(ok, "The LLM runs as its own user, with no network and with system-call filters", "The LLM process is not confined as expected"),
			fmt.Sprintf("pid %d, uid %s, Seccomp %s, NoNewPrivs %s, network %s (system: %s)", pid, strings.Join(uid, "/"), st["Seccomp"], st["NoNewPrivs"], theirs, mine))
	}

	if r, err := netcfg.Rules(); err != nil {
		add("firewall", "Firewall", "unknown", "The firewall did not answer", err.Error())
	} else {
		ok := strings.Contains(r, "policy drop") && !strings.Contains(r, "policy accept")
		add("firewall", "Firewall", pick(ok), word(ok, "Everything not expected is dropped", "The firewall lets unexpected traffic through"), r)
	}

	if r, err := netcfg.Rules(); err != nil {
		add("network_api", "Network API", "unknown", "The firewall did not answer", err.Error())
	} else if p.apiOn.Load() {
		add("network_api", "Network API", "warn", "On: other computers that can reach this machine can try to log in", "TCP port 443 is open, TLS 1.3; "+r)
	} else {
		add("network_api", "Network API", "ok", "Off: every connection from outside is dropped", r)
	}

	st, reason := v.State()
	level, ev := 0, fmt.Sprintf("state %v", st)
	if reason != "" {
		ev += ": " + reason
	}
	recs, chain := v.AuditTail(5000)
	if open, _ := chain["open"].(bool); !open {
		add("tamper_level", "Tamper level", "unknown", "The audit log is not open yet", fmt.Sprint(chain["detail"]))
		return map[string]any{"checked": time.Now().UTC().Format(time.RFC3339), "items": items}
	}
	if chainOK, _ := chain["ok"].(bool); !chainOK {
		add("tamper_level", "Tamper level", "bad", "The audit log is damaged", fmt.Sprint(chain["detail"]))
		return map[string]any{"checked": time.Now().UTC().Format(time.RFC3339), "items": items}
	}
	for _, r := range recs {
		if t, err := time.Parse(time.RFC3339Nano, r.Time); err == nil && time.Since(t) < 10*time.Minute && r.Level >= max(1, level) {
			level, ev = r.Level, fmt.Sprintf("%s: %s (%s), audit record %d", r.Time, r.Event, r.Actor, r.Seq)
		}
	}
	switch {
	case st == vault.StLockdown:
		add("tamper_level", "Tamper level", "bad", "Level 2: locked down", ev)
	case level >= 2:
		add("tamper_level", "Tamper level", "warn", fmt.Sprintf("Level %d happened in the last 10 minutes and was acknowledged", level), ev)
	case level == 1:
		add("tamper_level", "Tamper level", "warn", "Level 1: something suspicious happened in the last 10 minutes", ev)
	default:
		add("tamper_level", "Tamper level", "ok", "Level 0: nothing suspicious in the last 10 minutes", ev)
	}
	return map[string]any{"checked": time.Now().UTC().Format(time.RFC3339), "items": items}
}

func word(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func procStatus(pid int) map[string]string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// system reports CPU use over a quarter of a second, memory, disks and every process.
func (p *pid1) system() map[string]any {
	c0, p0 := sysinfo.CPUTimes(), sysinfo.Processes()
	t0 := time.Now()
	time.Sleep(250 * time.Millisecond)
	c1, p1 := sysinfo.CPUTimes(), sysinfo.Processes()
	secs := time.Since(t0).Seconds()
	cpu := []float64{}
	for i := range c1 {
		if i < len(c0) && c1[i].Total > c0[i].Total {
			cpu = append(cpu, round1(100*float64(c1[i].Busy-c0[i].Busy)/float64(c1[i].Total-c0[i].Total)))
		} else {
			cpu = append(cpu, 0)
		}
	}
	before := map[int]uint64{}
	for _, x := range p0 {
		before[x.PID] = x.Ticks
	}
	procs := []map[string]any{}
	for _, x := range p1 {
		use := 0.0
		if b, ok := before[x.PID]; ok && x.Ticks >= b {
			use = round1(float64(x.Ticks-b) / 100 / secs * 100) // 100 ticks a second; 100 % = one core
		}
		procs = append(procs, map[string]any{"pid": x.PID, "name": x.Name, "user": userName(x.UID), "cpu": use, "rss_mb": x.RSSMB})
	}
	total, avail := sysinfo.Memory()
	disks := []map[string]any{}
	for _, d := range []struct{ name, path string }{{"Encrypted data", "/data"}, {"System (read-only)", "/"}} {
		var s unix.Statfs_t
		if unix.Statfs(d.path, &s) == nil {
			disks = append(disks, map[string]any{"name": d.name, "fixed": d.path == "/", // the system image is always exactly full
				"used_mb": (s.Blocks - s.Bfree) * uint64(s.Bsize) >> 20, "total_mb": s.Blocks * uint64(s.Bsize) >> 20})
		}
	}
	return map[string]any{"cpu": cpu, "memory_mb": map[string]int{"total": total, "available": avail}, "disk": disks, "processes": procs}
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func userName(uid int) string {
	switch uid {
	case 0:
		return "system"
	case sandbox.UID:
		return "llm"
	case gwUID:
		return "gateway"
	case 1003:
		return "shell"
	}
	for _, a := range desktop.Apps {
		if uint32(uid) == a.UID {
			return "app: " + a.ID
		}
	}
	return fmt.Sprintf("user %d", uid)
}
