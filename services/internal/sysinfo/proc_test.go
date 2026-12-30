package sysinfo

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	c := parseStat("cpu  1 1 1 1 1 0 0 0 0 0\ncpu0 10 0 5 80 5 0 0 0 3 0\nintr 5\n")
	if len(c) != 1 || c[0].Busy != 15 || c[0].Total != 100 {
		t.Fatal(c)
	}
	p, ok := parsePidStat("42 (a) b (c)) S 1 1 1 0 -1 0 0 0 0 0 7 5 0 0 20 0 1 0 100 5000000 2560 1\n")
	if !ok || p.PID != 42 || p.Name != "a) b (c)" || p.Ticks != 12 || p.RSSMB != 2560*os.Getpagesize()>>20 {
		t.Fatal(p, ok)
	}
	found := false
	for _, x := range Processes() {
		found = found || x.PID == os.Getpid()
	}
	if !found {
		t.Fatal("own process not listed")
	}
}
