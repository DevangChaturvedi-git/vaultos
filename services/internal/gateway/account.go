package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultos/internal/users"
)

// Limits an admin can change. Context is fixed by how the LLM is started.
type Limits struct {
	ReqPerMinute    int `json:"req_per_minute"`
	DailyTokens     int `json:"daily_tokens"`
	MaxAnswerTokens int `json:"max_answer_tokens"`
	Context         int `json:"context"`
}

var defaultLimits = Limits{ReqPerMinute: 20, DailyTokens: 20000, MaxAnswerTokens: 512, Context: 4096}

func (l Limits) check() error {
	for _, x := range []struct {
		name        string
		v, min, max int
	}{{"requests per minute", l.ReqPerMinute, 1, 120}, {"tokens per day", l.DailyTokens, 100, 1000000}, {"tokens per answer", l.MaxAnswerTokens, 16, 2048}} {
		if x.v < x.min || x.v > x.max {
			return fmt.Errorf("%s must be %d to %d", x.name, x.min, x.max)
		}
	}
	return nil
}

func loadLimits(dir string) Limits {
	l := defaultLimits
	if b, err := os.ReadFile(filepath.Join(dir, "limits.json")); err == nil {
		if json.Unmarshal(b, &l) != nil || l.check() != nil {
			l = defaultLimits
		}
	}
	l.Context = defaultLimits.Context
	return l
}

func (s *Server) getLimits() Limits { s.mu.Lock(); defer s.mu.Unlock(); return s.limits }

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(v) != nil {
		fail(w, 400, "bad request")
		return false
	}
	return true
}

func (s *Server) adminLimits(w http.ResponseWriter, r *http.Request, ss *session) {
	switch r.Method {
	case "GET":
		writeJSON(w, 200, s.getLimits())
	case "PUT":
		old := s.getLimits()
		l := old // a field that is not sent keeps its value
		if !readBody(w, r, &l) {
			return
		}
		l.Context = old.Context
		if err := l.check(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		b, _ := json.Marshal(l)
		if err := writeFileSync(filepath.Join(s.dir, "limits.json"), b); err != nil {
			fail(w, 500, "not saved")
			return
		}
		s.mu.Lock()
		s.limits = l
		s.mu.Unlock()
		audit(1, ss.user, "limits changed", fmt.Sprintf("%d/min, %d tokens/day, %d per answer (was %d, %d, %d)",
			l.ReqPerMinute, l.DailyTokens, l.MaxAnswerTokens, old.ReqPerMinute, old.DailyTokens, old.MaxAnswerTokens))
		writeJSON(w, 200, l)
	default:
		fail(w, 405, "method not allowed")
	}
}

type prefs struct {
	Dark  bool    `json:"dark"`
	Scale float64 `json:"scale"`
}

func (s *Server) prefs(w http.ResponseWriter, r *http.Request, ss *session) {
	u, _ := s.db.Get(ss.user)
	p := prefs{!u.Light, u.Scale}
	if p.Scale == 0 {
		p.Scale = 1
	}
	switch r.Method {
	case "GET":
	case "PUT":
		if !readBody(w, r, &p) {
			return
		}
		if p.Scale != 1 && p.Scale != 1.25 && p.Scale != 1.5 {
			fail(w, 400, "scale must be 1, 1.25 or 1.5")
			return
		}
		if err := s.db.Update(ss.user, func(x *users.User) { x.Light, x.Scale = !p.Dark, p.Scale }); err != nil {
			fail(w, 500, "not saved")
			return
		}
	default:
		fail(w, 405, "method not allowed")
		return
	}
	writeJSON(w, 200, p)
}

// changePassword checks the old password through the same limits and lockout as a login,
// so an open session is no way around them. All other sessions of the user end.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, ss *session) {
	var in struct{ Old, New string }
	if !readBody(w, r, &in) {
		return
	}
	if len(in.New) < users.MinPassword {
		fail(w, 400, fmt.Sprintf("password must be at least %d characters", users.MinPassword))
		return
	}
	res := s.checkLogin(r.Context(), "password-change:"+ss.user, ss.user, []byte(in.Old))
	if res.code != 0 {
		fail(w, res.code, "busy or too many attempts; try again later")
		return
	}
	if !res.ok {
		audit(1, ss.user, "password change refused", res.reason)
		time.Sleep(time.Second)
		fail(w, 403, "the old password is wrong")
		return
	}
	if !acquireHash(r.Context()) {
		fail(w, 503, "busy; try again in a moment")
		return
	}
	h := users.NewHash([]byte(in.New))
	releaseHash()
	if err := s.db.Update(ss.user, func(x *users.User) { x.Hash = h }); err != nil {
		fail(w, 500, "not saved")
		return
	}
	s.dropSessions(ss.user, ss)
	audit(1, ss.user, "password changed", "")
	writeJSON(w, 200, map[string]string{"ok": "changed"})
}

func (s *Server) dropSessions(user string, keep *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for t, x := range s.sessions {
		if x.user == user && x != keep {
			delete(s.sessions, t)
		}
	}
}

func (s *Server) deleteUser(w http.ResponseWriter, ss *session, name string) {
	if name == ss.user {
		fail(w, 400, "you cannot delete your own account")
		return
	}
	if err := s.db.Delete(name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.dropSessions(name, nil)
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if err := os.RemoveAll(filepath.Join(s.dir, "chats", name)); err != nil { // name was in the database, so it is a valid folder name
		log.Printf("chats of a deleted user: %v", err)
	}
	s.mu.Lock()
	delete(s.use, name)
	s.mu.Unlock()
	audit(1, ss.user, "user deleted", name)
	writeJSON(w, 200, map[string]string{"ok": "deleted"})
}

// consoleCommands is the whole list: there is no way to pass anything else through.
var consoleCommands = map[string]string{"status": "status", "state": "state", "health": "health", "audit-tail": "audit-tail",
	"tls-fingerprint": "state", "version": "state", "sandbox-test": "sandbox-test", "app-test": "app-test", "gateway-test": "gateway-test"}

func (s *Server) console(w http.ResponseWriter, r *http.Request, ss *session) {
	var in struct{ Cmd string }
	if !readBody(w, r, &in) {
		return
	}
	c, ok := consoleCommands[in.Cmd]
	if !ok {
		fail(w, 400, "unknown command")
		return
	}
	audit(0, ss.user, "console command", in.Cmd)
	rsp, err := ctl(map[string]any{"cmd": c})
	if err != nil && rsp["output"] == nil {
		fail(w, 502, err.Error())
		return
	}
	var out string
	switch in.Cmd {
	case "tls-fingerprint":
		out = fmt.Sprint(rsp["tls_sha256"])
	case "version":
		out = fmt.Sprint(rsp["ident"])
	case "sandbox-test", "app-test", "gateway-test":
		out = fmt.Sprint(rsp["output"])
	default:
		b, _ := json.MarshalIndent(rsp, "", "  ")
		out = string(b)
	}
	writeJSON(w, 200, map[string]string{"output": strings.TrimSpace(out)})
}

// sandboxTest runs the real probe in the LLM's sandbox and counts its lines.
func (s *Server) sandboxTest(w http.ResponseWriter, ss *session) {
	start := time.Now()
	audit(0, ss.user, "sandbox self-test", "from the desktop")
	rsp, err := ctl(map[string]any{"cmd": "sandbox-test"})
	out, _ := rsp["output"].(string)
	if out == "" {
		msg := "the probe gave no output"
		if err != nil {
			msg = err.Error()
		}
		fail(w, 502, msg)
		return
	}
	passed, failed := countProbe(out)
	res := map[string]any{"output": out, "passed": passed, "failed": failed, "started": start.UTC().Format(time.RFC3339), "seconds": time.Since(start).Seconds()}
	if err != nil {
		res["probe_error"] = err.Error() // a probe that did not exit cleanly is never a pass on its own
	}
	writeJSON(w, 200, res)
}

func countProbe(out string) (passed, failed int) {
	for _, l := range strings.Split(out, "\n") {
		switch f := strings.Fields(l); {
		case len(f) > 0 && f[0] == "blocked":
			passed++
		case len(f) > 0 && f[0] == "ESCAPED":
			failed++
		}
	}
	return
}
