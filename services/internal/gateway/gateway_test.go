package gateway

// Regression tests for review findings. The LLM server here is
// a test double; the gateway code under test is the real one.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"vaultos/internal/users"
)

const testPw = "correct horse battery"

func newServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	db, err := users.Load(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Add("boss", []byte(testPw), "admin"); err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, sessions: map[string]*session{}, use: map[string]*usage{}, ipFails: map[string][]time.Time{}, limits: defaultLimits, dir: dir}
	for tok, u := range map[string]string{"admin-tok": "boss"} {
		s.sessions[tok] = &session{user: u, role: "admin", created: time.Now(), lastUse: time.Now()}
	}
	return s
}

func post(s *Server, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("X-VaultOS", "1")
	r.AddCookie(&http.Cookie{Name: "vs", Value: "admin-tok"})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestDisconnectStillCharged(t *testing.T) {
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; r.Context().Err() == nil && i < 5000; i++ {
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"x \"}}]}\n\n")
			w.(http.Flusher).Flush()
			time.Sleep(time.Millisecond)
		}
	}))
	defer llm.Close()
	s := newServer(t)
	s.llm = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("tcp", llm.Listener.Addr().String())
	}}}
	gw := httptest.NewServer(s)
	defer gw.Close()
	req, _ := http.NewRequest("POST", gw.URL+"/api/chat", strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("X-VaultOS", "1")
	req.AddCookie(&http.Cookie{Name: "vs", Value: "admin-tok"})
	rsp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	for sc := bufio.NewScanner(rsp.Body); got < 150 && sc.Scan(); {
		if strings.HasPrefix(sc.Text(), `data: {"t":`) {
			got++
		}
	}
	rsp.Body.Close() // the client walks away before the usage event
	charged := 0
	for i := 0; i < 200 && charged < got; i++ {
		time.Sleep(20 * time.Millisecond)
		s.mu.Lock()
		charged = s.use["boss"].tokens
		s.mu.Unlock()
	}
	t.Logf("received %d, charged %d", got, charged)
	if got < 150 || charged < got {
		t.Fatalf("received %d tokens but only %d were charged", got, charged)
	}
}

func parallelLogins(s *Server, n int, user string) map[int]int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := post(s, "/api/login", fmt.Sprintf(`{"user":%q,"password":"wrong wrong wrong"}`, user))
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return codes
}

func TestParallelLoginsBounded(t *testing.T) {
	s := newServer(t)
	runtime.GC()
	stop, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var m runtime.MemStats
		var p uint64
		for {
			select {
			case <-stop:
				peak <- p
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&m)
				p = max(p, m.HeapInuse)
			}
		}
	}()
	codes := parallelLogins(s, 8, "nobody")
	close(stop)
	p := <-peak >> 20
	t.Logf("codes %v, peak heap %d MiB", codes, p)
	if p > 256 { // one 64 MiB hash at a time plus garbage not yet collected; 512 before the fix
		t.Fatalf("peak heap %d MiB", p)
	}
}

func TestAddressLimitNotRaced(t *testing.T) {
	s := newServer(t)
	for i := 0; i < maxIPFails-1; i++ {
		s.ipFails["192.0.2.1"] = append(s.ipFails["192.0.2.1"], time.Now())
	}
	if c := parallelLogins(s, 8, "nobody"); c[401] != 1 || c[429] != 7 {
		t.Fatalf("want one checked login and seven refusals, got %v", c)
	}
}

func TestAccountLockNotRaced(t *testing.T) {
	s := newServer(t)
	parallelLogins(s, 5, "boss")
	if u, _ := s.db.Get("boss"); !time.Now().Before(u.LockedUntil) {
		t.Fatalf("account not locked after 5 parallel wrong passwords: %d failures", u.Failures)
	}
}

func TestAdminUserActions(t *testing.T) {
	s := newServer(t)
	if w := post(s, "/api/admin/users/boss/explode", "{}"); w.Code != 404 {
		t.Fatalf("unknown action: %d", w.Code)
	}
	if w := post(s, "/api/admin/users/boss/disable", "{}"); w.Code != 400 {
		t.Fatalf("last admin disabled: %d", w.Code)
	}
	if w := post(s, "/api/admin/users", `{"name":"second","password":"another long password","role":"admin"}`); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if w := post(s, "/api/admin/users/boss/disable", "{}"); w.Code != 200 {
		t.Fatalf("disable with another admin present: %d", w.Code)
	}
}
