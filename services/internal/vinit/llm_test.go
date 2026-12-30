package vinit

import (
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLLMIsReadyOnlyAfterItsOwnAnswer(t *testing.T) {
	var l lastAnswer
	now := time.Now()
	if l.fresh(70, now) {
		t.Error("a process that never answered counts as ready")
	}
	l.set(70, now)
	for _, c := range []struct {
		what  string
		pid   int
		after time.Duration
		want  bool
	}{
		{"just answered", 70, 0, true},
		{"one late answer", 70, 10 * time.Second, true},
		{"hangs", 70, 15 * time.Second, false},
		{"restarted, the new process has not answered yet", 71, time.Second, false},
		{"not running", 0, 0, false},
	} {
		if got := l.fresh(c.pid, now.Add(c.after)); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

// A hacked LLM must not be able to occupy PID 1 through the health check.
func TestHealthCheckOfAHostileLLM(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { asked++; http.Redirect(w, r, "/health", 302) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X", strings.Repeat("a", 100000)) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	go http.Serve(l, mux)
	defer l.Close()
	c := healthClient(sock)
	if r, err := c.Get("http://llm/health"); err != nil || r.StatusCode != 302 || asked != 1 {
		t.Errorf("redirect: %v, asked %d times", err, asked)
	}
	if _, err := c.Get("http://llm/big"); err == nil {
		t.Error("a header of 100 kB was read")
	}
	start := time.Now()
	if _, err := c.Get("http://llm/slow"); err == nil || time.Since(start) > 4*time.Second {
		t.Errorf("no answer: %v after %v", err, time.Since(start))
	}
}
