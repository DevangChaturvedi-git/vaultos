package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func call(s *Server, tok, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-VaultOS", "1")
	r.AddCookie(&http.Cookie{Name: "vs", Value: tok})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func withUser(t *testing.T, s *Server, name string) string {
	t.Helper()
	if err := s.db.Add(name, []byte(testPw), "user"); err != nil {
		t.Fatal(err)
	}
	s.sessions[name+"-tok"] = &session{user: name, role: "user", created: time.Now(), lastUse: time.Now()}
	return name + "-tok"
}

// echoLLM is a test double that answers with a counter, so every answer is different.
func echoLLM(t *testing.T, s *Server) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"answer %d\"}}]}\n\n", n)
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"completion_tokens\":2},\"timings\":{\"predicted_per_second\":10}}\n\ndata: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)
	s.llm = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", srv.Listener.Addr().String())
	}}}
}

func contents(t *testing.T, s *Server, tok, id string) string {
	t.Helper()
	code, b := call(s, tok, "GET", "/api/chats/"+id, "")
	if code != 200 {
		t.Fatalf("chat %s: %d %s", id, code, b)
	}
	var c chatFile
	json.Unmarshal([]byte(b), &c)
	var l []string
	for _, m := range c.Messages {
		l = append(l, m.Role[:1]+":"+m.Content)
	}
	return strings.Join(l, "|")
}

func TestChatHistory(t *testing.T) {
	s := newServer(t)
	echoLLM(t, s)
	ana, eve := withUser(t, s, "ana"), withUser(t, s, "eve")
	code, b := call(s, ana, "POST", "/api/chat", `{"messages":[{"role":"user","content":"hello  there"}]}`)
	if code != 200 || !strings.Contains(b, `"chat_id":"1"`) {
		t.Fatalf("%d %s", code, b)
	}
	if !strings.HasPrefix(b, "data: {\"chat_id\":\"1\"}\n\n") {
		t.Fatalf("chat id is not the first event: %s", b)
	}
	if got := contents(t, s, ana, "1"); got != "u:hello  there|a:answer 1" {
		t.Fatal(got)
	}
	// the same question sent again without its answer is "try again": the answer is replaced
	call(s, ana, "POST", "/api/chat", `{"chat_id":"1","messages":[{"role":"user","content":"hello  there"}]}`)
	if got := contents(t, s, ana, "1"); got != "u:hello  there|a:answer 2" {
		t.Fatal(got)
	}
	// the same question after its answer is a new message
	call(s, ana, "POST", "/api/chat", `{"chat_id":"1","messages":[{"role":"user","content":"hello  there"},{"role":"assistant","content":"answer 2"},{"role":"user","content":"hello  there"}]}`)
	if got := contents(t, s, ana, "1"); got != "u:hello  there|a:answer 2|u:hello  there|a:answer 3" {
		t.Fatal(got)
	}
	if _, b := call(s, ana, "GET", "/api/chats", ""); !strings.Contains(b, `"title":"hello there"`) || !strings.Contains(b, `"messages":4`) {
		t.Fatal(b)
	}
	// nobody else can see, extend or delete it, and an id can never become a path
	if _, b := call(s, eve, "GET", "/api/chats", ""); strings.TrimSpace(b) != "[]" {
		t.Fatal(b)
	}
	for _, id := range []string{"1", "../ana/1", "..%2fana%2f1", "01", "-1", ""} {
		for _, m := range []string{"GET", "DELETE"} {
			if code, b := call(s, eve, m, "/api/chats/"+id, ""); code != 404 {
				t.Fatalf("%s %q: %d %s", m, id, code, b)
			}
		}
		if id != "" {
			if code, _ := call(s, eve, "POST", "/api/chat", fmt.Sprintf(`{"chat_id":%q,"messages":[{"role":"user","content":"x"}]}`, id)); code != 404 {
				t.Fatalf("chat with id %q: %d", id, code)
			}
		}
	}
	if code, _ := call(s, ana, "DELETE", "/api/chats/1", ""); code != 200 {
		t.Fatal(code)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "chats/ana/1.json")); !os.IsNotExist(err) {
		t.Fatal("deleted chat still on disk")
	}
}

func TestStoppedAnswerIsSaved(t *testing.T) {
	s := newServer(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	s.llm = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", srv.Listener.Addr().String())
	}}}
	gw := httptest.NewServer(s)
	defer gw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", gw.URL+"/api/chat", strings.NewReader(`{"messages":[{"role":"user","content":"q"}]}`))
	req.Header.Set("X-VaultOS", "1")
	req.AddCookie(&http.Cookie{Name: "vs", Value: "admin-tok"})
	rsp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Read(make([]byte, 64))
	cancel()
	got := ""
	for i := 0; i < 100 && got != "u:q|a:half"; i++ {
		time.Sleep(20 * time.Millisecond)
		got = contents(t, s, "admin-tok", "1")
	}
	if got != "u:q|a:half" {
		t.Fatal(got)
	}
}

func TestPasswordChange(t *testing.T) {
	s := newServer(t)
	ana := withUser(t, s, "ana")
	s.sessions["other"] = &session{user: "ana", role: "user", created: time.Now(), lastUse: time.Now()}
	if code, _ := call(s, ana, "POST", "/api/me/password", `{"old":"wrong wrong wrong","new":"a new long password"}`); code != 403 {
		t.Fatal(code)
	}
	if code, _ := call(s, ana, "POST", "/api/me/password", `{"old":"`+testPw+`","new":"short"}`); code != 400 {
		t.Fatal(code)
	}
	if code, b := call(s, ana, "POST", "/api/me/password", `{"old":"`+testPw+`","new":"a new long password"}`); code != 200 {
		t.Fatal(code, b)
	}
	if u, _ := s.db.Get("ana"); !u.Hash.Check([]byte("a new long password")) {
		t.Fatal("not changed")
	}
	if code, _ := call(s, "other", "GET", "/api/me", ""); code != 401 {
		t.Fatal("other session still open")
	}
	if code, _ := call(s, ana, "GET", "/api/me", ""); code != 200 {
		t.Fatal("own session closed")
	}
}

func TestPrefsLimitsAndRoles(t *testing.T) {
	s := newServer(t)
	ana := withUser(t, s, "ana")
	if _, b := call(s, ana, "GET", "/api/me/prefs", ""); strings.TrimSpace(b) != `{"dark":true,"scale":1}` {
		t.Fatal(b)
	}
	call(s, ana, "PUT", "/api/me/prefs", `{"dark":false,"scale":1.25}`)
	if _, b := call(s, ana, "GET", "/api/me/prefs", ""); strings.TrimSpace(b) != `{"dark":false,"scale":1.25}` {
		t.Fatal(b)
	}
	if code, _ := call(s, ana, "PUT", "/api/me/prefs", `{"scale":9}`); code != 400 {
		t.Fatal(code)
	}
	for _, c := range [][2]string{{"GET", "limits"}, {"PUT", "limits"}, {"POST", "console"}, {"POST", "selftest/sandbox"}, {"DELETE", "users/boss"}} {
		if code, _ := call(s, ana, c[0], "/api/admin/"+c[1], "{}"); code != 403 {
			t.Fatalf("user may %v: %d", c, code)
		}
	}
	if code, b := call(s, "admin-tok", "PUT", "/api/admin/limits", `{"req_per_minute":2,"context":99}`); code != 200 || !strings.Contains(b, `"context":4096`) || !strings.Contains(b, `"daily_tokens":20000`) {
		t.Fatal(code, b)
	}
	if code, _ := call(s, "admin-tok", "PUT", "/api/admin/limits", `{"req_per_minute":0}`); code != 400 {
		t.Fatal(code)
	}
	if l := loadLimits(s.dir); l.ReqPerMinute != 2 {
		t.Fatal(l)
	}
	echoLLM(t, s)
	q := `{"messages":[{"role":"user","content":"q"}]}`
	for i, want := range []int{200, 200, 429} {
		if code, _ := call(s, ana, "POST", "/api/chat", q); code != want {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	if code, _ := call(s, "admin-tok", "POST", "/api/admin/console", `{"cmd":"poweroff"}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := call(s, "admin-tok", "DELETE", "/api/admin/users/boss", ""); code != 400 {
		t.Fatal("deleted own account")
	}
	if code, _ := call(s, "admin-tok", "DELETE", "/api/admin/users/ana", ""); code != 200 {
		t.Fatal(code)
	}
	if code, _ := call(s, ana, "GET", "/api/me", ""); code != 401 {
		t.Fatal("session of a deleted user still works")
	}
	if ids := s.chatIDs("ana"); len(ids) != 0 {
		t.Fatal("chats of a deleted user remain")
	}
}

// An app on the local socket must not be able to guess passwords.
func TestAppSocketCannotLogIn(t *testing.T) {
	s := newServer(t)
	p := filepath.Join(t.TempDir(), "app.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s, ConnContext: connContext}
	go srv.Serve(l)
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", p) }}}
	for path, want := range map[string]int{"/api/login": 403, "/api/me": 200} {
		m := "GET"
		if path == "/api/login" {
			m = "POST"
		}
		r, _ := http.NewRequest(m, "http://gw"+path, strings.NewReader(`{"user":"boss","password":"`+testPw+`"}`))
		r.Header.Set("X-VaultOS", "1")
		r.AddCookie(&http.Cookie{Name: "vs", Value: "admin-tok"})
		rsp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		rsp.Body.Close()
		if rsp.StatusCode != want {
			t.Fatalf("%s from uid %d: %d", path, os.Getuid(), rsp.StatusCode)
		}
	}
}

func TestCountProbe(t *testing.T) {
	if p, f := countProbe("  blocked  read /data (denied)\n  ESCAPED  x\n  info     own PID\n  blocked  y\nnot blocked\n"); p != 2 || f != 1 {
		t.Fatal(p, f)
	}
}

// a question that was waiting while its user was deleted must not be stored.
func TestDeletedUserLeavesNothing(t *testing.T) {
	s := newServer(t)
	echoLLM(t, s)
	ana := withUser(t, s, "ana")
	call(s, ana, "POST", "/api/chat", `{"messages":[{"role":"user","content":"old secret"}]}`)
	os.WriteFile(filepath.Join(s.dir, "chats/ana/9.json.tmp"), []byte("half written"), 0600)
	if code, _ := call(s, "admin-tok", "DELETE", "/api/admin/users/ana", ""); code != 200 {
		t.Fatal(code)
	}
	if _, err := s.beginChat("ana", "", []msg{{"user", "late question"}}); err != errNoUser {
		t.Fatalf("stored for a deleted user: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "chats/ana")); !os.IsNotExist(err) {
		t.Fatal("folder of a deleted user remains")
	}
}

// background requests on the desktop must not keep a session alive.
func TestIdleSessionEnds(t *testing.T) {
	s := newServer(t)
	req := func(uid int, active bool) *http.Request {
		r := httptest.NewRequest("GET", "/api/me", nil)
		r.AddCookie(&http.Cookie{Name: "vs", Value: "admin-tok"})
		if active {
			r.Header.Set("X-VaultOS-Active", "1")
		}
		if uid >= 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, uid))
		}
		return r
	}
	ss := s.sessions["admin-tok"]
	old := time.Now().Add(-idleTimeout + time.Second)
	for _, c := range []struct {
		uid    int
		active bool
		renews bool
	}{{2001, false, false}, {2001, true, false}, {shellUID, false, false}, {shellUID, true, true}, {-1, false, true}} {
		ss.lastUse = old
		if s.session(req(c.uid, c.active)) == nil {
			t.Fatal("session gone too early")
		}
		if ss.lastUse.After(old) != c.renews {
			t.Fatalf("uid %d active %v: renewed %v", c.uid, c.active, !c.renews)
		}
	}
	ss.lastUse = time.Now().Add(-idleTimeout - time.Second)
	if s.session(req(shellUID, true)) != nil {
		t.Fatal("an expired session came back")
	}
}

func TestAttackResults(t *testing.T) {
	s := newServer(t)
	ana := withUser(t, s, "ana")
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	file := func(k ed25519.PrivateKey, payload string) string {
		sig := ed25519.Sign(k, []byte("vaultos-attack-result\x00"+payload))
		b, _ := json.Marshal(map[string]string{"payload": payload, "signature": base64.StdEncoding.EncodeToString(sig)})
		return string(b)
	}
	p := `{"number":4,"title":"Change the OS","result":"Blocked","release":"0.1.0","date":"2026-12-30T02:00:00Z","evidence":["x"]}`
	post := func(tok, body string) int { c, _ := call(s, tok, "POST", "/api/admin/attack-results", body); return c }
	if post("admin-tok", file(priv, p)) != 400 {
		t.Fatal("accepted without a key in the image")
	}
	s.resultsKey = pub
	if post("admin-tok", file(other, p)) != 400 || post(ana, file(priv, p)) != 403 {
		t.Fatal("wrong key or role accepted")
	}
	if post("admin-tok", file(priv, p)) != 200 || post("admin-tok", file(priv, strings.Replace(p, "T02", "T01", 1))) != 409 {
		t.Fatal("good or older result")
	}
	if _, b := call(s, ana, "GET", "/api/attack-results", ""); !strings.Contains(b, `"number":4`) || !strings.Contains(b, `"verified":true`) {
		t.Fatal(b)
	}
	f := s.resultPath(4)
	b, _ := os.ReadFile(f)
	os.WriteFile(f, []byte(strings.Replace(string(b), "Blocked", "Slowed!", 1)), 0600)
	if _, b := call(s, ana, "GET", "/api/attack-results", ""); strings.Contains(b, "Slowed") {
		t.Fatal("a changed file is shown")
	}
}

// Part 3: there is no web page any more, only the API.
func TestNoWebPage(t *testing.T) {
	s := newServer(t)
	for _, p := range []string{"/", "/index.html", "/app.js"} {
		if code, b := call(s, "admin-tok", "GET", p, ""); code != 404 || strings.Contains(b, "<html") {
			t.Fatalf("%s: %d", p, code)
		}
	}
}
