package sysinfo

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// CPUTime is the time one CPU has been busy, and in total, in clock ticks.
type CPUTime struct{ Busy, Total uint64 }

func CPUTimes() []CPUTime {
	b, _ := os.ReadFile("/proc/stat")
	return parseStat(string(b))
}

func parseStat(s string) []CPUTime {
	var out []CPUTime
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		var c CPUTime
		for i, x := range f[1:] {
			if i >= 8 { // guest time is already part of user time
				break
			}
			n, _ := strconv.ParseUint(x, 10, 64)
			c.Total += n
			if i != 3 && i != 4 { // idle, iowait
				c.Busy += n
			}
		}
		out = append(out, c)
	}
	return out
}

type Process struct {
	PID, UID, RSSMB int
	Name            string
	Ticks           uint64
}

func Processes() []Process {
	ents, _ := os.ReadDir("/proc")
	var out []Process
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		p, ok := parsePidStat(string(stat))
		if !ok || p.RSSMB < 0 {
			continue
		}
		st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		user := false
		for _, l := range strings.Split(string(st), "\n") {
			if v, ok := strings.CutPrefix(l, "Uid:"); ok {
				p.UID, _ = strconv.Atoi(strings.Fields(v)[0])
			}
			user = user || strings.HasPrefix(l, "VmSize:")
		}
		if user { // leave out kernel threads
			out = append(out, p)
		}
	}
	return out
}

// parsePidStat reads /proc/<pid>/stat. The name is in brackets and may itself contain brackets.
func parsePidStat(s string) (Process, bool) {
	a, b := strings.Index(s, "("), strings.LastIndex(s, ")")
	if a < 1 || b < a {
		return Process{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(s[:a]))
	f := strings.Fields(s[b+1:])
	if err != nil || len(f) < 22 {
		return Process{}, false
	}
	ut, _ := strconv.ParseUint(f[11], 10, 64)
	st, _ := strconv.ParseUint(f[12], 10, 64)
	rss, _ := strconv.Atoi(f[21])
	return Process{PID: pid, Name: s[a+1 : b], Ticks: ut + st, RSSMB: rss * os.Getpagesize() >> 20}, true
}
