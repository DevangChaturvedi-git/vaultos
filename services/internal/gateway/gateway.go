// Package gateway is the only network-facing service: one TLS 1.3 port with
// login, roles, sessions, rate limits, quotas, extraction detection, streaming
// chat and the admin API. It runs as its own user and never sees key material.
// It talks to llama-server over a Unix socket and to vinit over a control socket.
package gateway

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"vaultos/internal/users"
	"vaultos/internal/weak"
)

const (
	GwDir       = "/data/gw"
	LLMSocket   = "/run/llm/llm.sock"
	CtlSocket   = "/run/vault/ctl.sock"
	idleTimeout = 15 * time.Minute
	absTimeout  = 8 * time.Hour
	maxBody     = 64 << 10
	maxPrompt   = 8000
	maxMessages = 32
	shellUID    = 1003 // the desktop shell: the only app-socket client that may log in
	maxIPFails  = 20
)

type session struct {
	user, role       string
	created, lastUse time.Time
}

type usage struct {
	day        string
	tokens     int
	minute     []time.Time
	hour       []time.Time
	hourTokens int
	prompts    []string
	throttled  bool
	lastAlert  time.Time
}

type Server struct {
	db         *users.DB
	mu         sync.Mutex
	sessions   map[string]*session
	use        map[string]*usage
	ipFails    map[string][]time.Time
	alerts     []map[string]string
	llm        *http.Client
	sysPrompt  string // guarded by mu
	limits     Limits // guarded by mu
	resultsKey ed25519.PublicKey
	dir        string
	chatMu     sync.Mutex // guards the chat files
}

// hashSem allows one Argon2id computation (64 MiB) at a time, so unauthenticated
// logins cannot exhaust memory. The address and account limits are checked while
// holding it, so parallel logins cannot race past them.
var hashSem = make(chan struct{}, 1)

const hashWait = 5 * time.Second

func acquireHash(ctx context.Context) bool {
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case hashSem <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

func releaseHash() { <-hashSem }

// ---- control socket to vinit ----

func ctl(req map[string]any) (map[string]any, error) {
	c, err := net.DialTimeout("unix", CtlSocket, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	json.NewEncoder(c).Encode(req)
	var rsp map[string]any
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&rsp); err != nil {
		return nil, err
	}
	if e, ok := rsp["error"].(string); ok && e != "" {
		return rsp, errors.New(e)
	}
	return rsp, nil
}

func audit(level int, actor, event, detail string) {
	if _, err := ctl(map[string]any{"cmd": "audit", "level": level, "actor": actor, "event": event, "detail": detail}); err != nil {
		log.Printf("audit failed: %v", err)
	}
}

// ---- TLS ----

func loadOrCreateTLS() (tls.Certificate, string, error) {
	cp, kp := GwDir+"/tls.crt", GwDir+"/tls.key"
	if _, err := os.Stat(cp); err != nil {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "vaultos"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(3, 0, 0),
			DNSNames: []string{"vaultos", "localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(10, 0, 2, 15)},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		kd, _ := x509.MarshalPKCS8PrivateKey(k)
		os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0600)
		os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
		syscall.Sync()
	}
	c, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		return c, "", err
	}
	fp := sha256.Sum256(c.Certificate[0])
	return c, hex.EncodeToString(fp[:]), nil
}

// ---- sessions & auth ----

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type peerKey struct{}

// connContext remembers which local user opened a connection on the app socket.
func connContext(ctx context.Context, c net.Conn) context.Context {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	uid := -1
	if rc, err := u.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
				uid = int(cr.Uid)
			}
		})
	}
	return context.WithValue(ctx, peerKey{}, uid)
}

func clientIP(r *http.Request) string {
	if uid, ok := r.Context().Value(peerKey{}).(int); ok {
		return fmt.Sprintf("local-uid-%d", uid)
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (s *Server) session(r *http.Request) *session {
	c, err := r.Cookie("vs")
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.sessions[c.Value]
	if ss == nil {
		return nil
	}
	if time.Since(ss.lastUse) > idleTimeout || time.Since(ss.created) > absTimeout {
		delete(s.sessions, c.Value)
		return nil
	}
	if u, ok := s.db.Get(ss.user); !ok || u.Disabled {
		delete(s.sessions, c.Value)
		return nil
	}
	if renews(r) {
		ss.lastUse = time.Now()
	}
	return ss
}

// renews says whether a request counts as somebody using the session. On the desktop, apps and
// the shell ask for things by themselves all the time, so only the shell can say that there
// was real keyboard or mouse input.
func renews(r *http.Request) bool {
	uid, local := r.Context().Value(peerKey{}).(int)
	if !local {
		return true
	}
	return uid == shellUID && r.Header.Get("X-VaultOS-Active") == "1"
}

type apiErr struct {
	code int
	msg  string
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

var dummyHash = users.NewHash([]byte("timing-equaliser-not-a-password"))

// recentFails returns the address's failed logins in the last 10 minutes.
func (s *Server) recentFails(ip string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var recent []time.Time
	for _, t := range s.ipFails[ip] {
		if time.Since(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		delete(s.ipFails, ip)
	} else {
		s.ipFails[ip] = recent
	}
	if weak.On {
		return 0
	}
	return len(recent)
}

type loginResult struct {
	user   users.User
	ok     bool
	reason string // why it failed
	locked bool   // this attempt locked the account
	code   int    // refused before the password was checked
}

// checkLogin does everything that must not run in parallel: limits, hash and failure counters.
func (s *Server) checkLogin(ctx context.Context, ip, name string, pw []byte) (res loginResult) {
	if !acquireHash(ctx) {
		return loginResult{code: 503}
	}
	defer releaseHash()
	if s.recentFails(ip) >= maxIPFails {
		return loginResult{code: 429}
	}
	defer func() {
		if !res.ok {
			s.mu.Lock()
			s.ipFails[ip] = append(s.ipFails[ip], time.Now())
			s.mu.Unlock()
		}
	}()
	u, ok := s.db.Get(name)
	if !ok {
		dummyHash.Check(pw)
		return loginResult{reason: "unknown user"}
	}
	if u.Disabled || time.Now().Before(u.LockedUntil) {
		dummyHash.Check(pw)
		return loginResult{reason: "account locked or disabled"}
	}
	if !u.Hash.Check(pw) {
		res.reason = "wrong password"
		s.db.Update(u.Name, func(x *users.User) {
			x.Failures++
			if !weak.On && x.Failures >= 5 {
				x.LockedUntil = time.Now().Add(15 * time.Minute)
				x.Failures = 0
				res.locked = true
			}
		})
		return res
	}
	s.db.Update(u.Name, func(x *users.User) { x.Failures = 0 })
	return loginResult{user: u, ok: true}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	// Apps on the local socket never see a password screen: only the shell may log in there.
	if uid, ok := r.Context().Value(peerKey{}).(int); ok && uid != shellUID {
		audit(1, fmt.Sprintf("local-uid-%d", uid), "login refused", "an app tried to log in")
		fail(w, 403, "only the login screen can log in")
		return
	}
	ip := clientIP(r)
	if s.recentFails(ip) >= maxIPFails { // cheap early refusal; checked again under the semaphore
		fail(w, 429, "too many failed logins from this address; try later")
		return
	}
	var in struct{ User, Password string }
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil {
		fail(w, 400, "bad request")
		return
	}
	res := s.checkLogin(r.Context(), ip, in.User, []byte(in.Password))
	switch {
	case res.code == 429:
		fail(w, 429, "too many failed logins from this address; try later")
		return
	case res.code != 0:
		fail(w, res.code, "busy; try again in a moment")
		return
	case !res.ok:
		if res.locked {
			audit(1, in.User, "account locked", "5 wrong passwords")
		}
		audit(1, in.User+"@"+ip, "login failed", res.reason)
		time.Sleep(time.Second)
		fail(w, 401, "wrong user name or password")
		return
	}
	u := res.user
	tok := newToken()
	s.mu.Lock()
	s.sessions[tok] = &session{user: u.Name, role: u.Role, created: time.Now(), lastUse: time.Now()}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "vs", Value: tok, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(absTimeout.Seconds())})
	audit(0, u.Name+"@"+ip, "login", u.Role)
	writeJSON(w, 200, map[string]string{"user": u.Name, "role": u.Role})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("vs"); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "vs", Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	writeJSON(w, 200, map[string]string{"ok": "logged out"})
}

// ---- quotas & extraction detection ----

var digits = regexp.MustCompile(`[0-9]+`)

func shape(p string) string {
	p = strings.ToLower(digits.ReplaceAllString(p, "#"))
	if len(p) > 40 {
		p = p[:40]
	}
	return p
}

// admit checks the per-user limits before a chat request. It returns a delay to apply (level 1 slow-down).
func (s *Server) admit(user, prompt string) (time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.use[user]
	if u == nil {
		u = &usage{}
		s.use[user] = u
	}
	now := time.Now()
	today := now.UTC().Format("2006-01-02")
	if u.day != today {
		u.day, u.tokens = today, 0
	}
	keep := func(ts []time.Time, d time.Duration) []time.Time {
		var o []time.Time
		for _, t := range ts {
			if now.Sub(t) < d {
				o = append(o, t)
			}
		}
		return o
	}
	u.minute, u.hour = keep(u.minute, time.Minute), keep(u.hour, time.Hour)
	if weak.On {
		return 0, nil
	}
	if len(u.minute) >= s.limits.ReqPerMinute {
		return 0, errors.New("rate limit: too many requests this minute")
	}
	limit := s.limits.DailyTokens
	if x, ok := s.db.Get(user); ok && x.DailyTokens > 0 {
		limit = x.DailyTokens
	}
	if u.tokens >= limit {
		return 0, errors.New("daily token quota used up")
	}
	u.minute, u.hour = append(u.minute, now), append(u.hour, now)
	u.prompts = append(u.prompts, shape(prompt))
	if len(u.prompts) > 30 {
		u.prompts = u.prompts[1:]
	}
	// Extraction signals: sustained volume, or many prompts built from one template.
	reason := ""
	if len(u.hour) > 150 {
		reason = fmt.Sprintf("%d requests in the last hour", len(u.hour))
	}
	if len(u.prompts) >= 20 {
		cnt := map[string]int{}
		for _, p := range u.prompts {
			cnt[p]++
		}
		for p, n := range cnt {
			if n*10 >= len(u.prompts)*7 {
				reason = fmt.Sprintf("%d of the last %d prompts follow one template (%q)", n, len(u.prompts), p)
			}
		}
	}
	if reason != "" {
		u.throttled = true
		if now.Sub(u.lastAlert) > 10*time.Minute {
			u.lastAlert = now
			s.alerts = append(s.alerts, map[string]string{"time": now.UTC().Format(time.RFC3339), "user": user, "reason": reason})
			if len(s.alerts) > 200 {
				s.alerts = s.alerts[1:]
			}
			go audit(1, user, "possible model extraction", reason)
		}
	} else if len(u.hour) < 60 {
		u.throttled = false
	}
	if u.throttled {
		return 3 * time.Second, nil
	}
	return 0, nil
}

func (s *Server) charge(user string, tokens int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.use[user]; u != nil {
		u.tokens += tokens
		u.hourTokens += tokens
	}
}

// ---- chat ----

type msg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request, ss *session) {
	var in struct {
		Messages  []msg  `json:"messages"`
		MaxTokens int    `json:"max_tokens"`
		ChatID    string `json:"chat_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&in); err != nil || len(in.Messages) == 0 {
		fail(w, 400, "bad request")
		return
	}
	if len(in.Messages) > maxMessages {
		fail(w, 400, "too many messages")
		return
	}
	total := 0
	for _, m := range in.Messages {
		if m.Role != "user" && m.Role != "assistant" { // system prompts are set by the admin only
			fail(w, 400, "role must be user or assistant")
			return
		}
		total += len(m.Content)
	}
	if total > maxPrompt {
		fail(w, 400, fmt.Sprintf("conversation too long (max %d characters)", maxPrompt))
		return
	}
	if in.Messages[len(in.Messages)-1].Role != "user" {
		fail(w, 400, "the last message must be from the user")
		return
	}
	if m := s.getLimits().MaxAnswerTokens; in.MaxTokens <= 0 || in.MaxTokens > m {
		in.MaxTokens = m
	}
	delay, err := s.admit(ss.user, in.Messages[len(in.Messages)-1].Content)
	if err != nil {
		audit(1, ss.user, "quota", err.Error())
		fail(w, 429, err.Error())
		return
	}
	time.Sleep(delay)
	chatID, err := s.beginChat(ss.user, in.ChatID, in.Messages)
	if err != nil {
		code := 500
		if errors.Is(err, errNoChat) {
			code = 404
		} else if errors.Is(err, errChatFull) {
			code = 409
		}
		fail(w, code, err.Error())
		return
	}

	msgs := []msg{}
	s.mu.Lock()
	sysPrompt := s.sysPrompt
	s.mu.Unlock()
	if sysPrompt != "" {
		msgs = append(msgs, msg{"system", sysPrompt})
	}
	msgs = append(msgs, in.Messages...)
	// Only these fields reach the model. No logprobs, no n_probs, no raw prompts.
	body, _ := json.Marshal(map[string]any{
		"messages": msgs, "stream": true, "max_tokens": in.MaxTokens,
		"temperature": 0.7, "top_p": 0.9, "stream_options": map[string]bool{"include_usage": true},
		"chat_template_kwargs": map[string]bool{"enable_thinking": false},
	})
	req, _ := http.NewRequestWithContext(r.Context(), "POST", "http://llm/v1/chat/completions", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rsp, err := s.llm.Do(req)
	if err != nil || rsp.StatusCode != 200 {
		if rsp != nil {
			rsp.Body.Close()
		}
		log.Printf("llm error: %v", err)
		fail(w, 503, "the model is not available right now")
		return
	}
	defer rsp.Body.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	fl, _ := w.(http.Flusher)
	// First, so that a client that stops early still knows which chat this is.
	fmt.Fprintf(w, "data: {\"chat_id\":%q}\n\n", chatID)
	if fl != nil {
		fl.Flush()
	}
	sc := bufio.NewScanner(rsp.Body)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	start := time.Now()
	var tps float64
	// Each streamed piece is at least one token. The final usage event never arrives when
	// the client disconnects (or presses Stop), so charge whichever count is larger, always.
	pieces, reported := 0, 0
	tokens := func() int { return max(pieces, reported) }
	var answer strings.Builder
	saved := false
	save := func() {
		if !saved {
			saved = true
			if err := s.endChat(ss.user, chatID, answer.String()); err != nil && !errors.Is(err, errNoChat) {
				log.Printf("chat not saved: %v", err)
			}
		}
	}
	defer func() {
		save() // also after Stop or a lost connection
		s.charge(ss.user, tokens())
		audit(0, ss.user, "chat", fmt.Sprintf("%d tokens", tokens()))
	}()
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok || line == "[DONE]" {
			continue
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
			Timings *struct {
				PredictedPerSecond float64 `json:"predicted_per_second"`
			} `json:"timings"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev.Usage != nil {
			reported = ev.Usage.CompletionTokens
		}
		if ev.Timings != nil {
			tps = ev.Timings.PredictedPerSecond
		}
		for _, c := range ev.Choices {
			if c.Delta.Content != "" {
				pieces++
				answer.WriteString(c.Delta.Content)
				b, _ := json.Marshal(map[string]string{"t": c.Delta.Content})
				fmt.Fprintf(w, "data: %s\n\n", b)
				if fl != nil {
					fl.Flush()
				}
			}
		}
	}
	save()
	b, _ := json.Marshal(map[string]any{"done": true, "chat_id": chatID, "tokens": tokens(), "tokens_per_second": tps,
		"seconds": time.Since(start).Seconds()})
	fmt.Fprintf(w, "data: %s\n\n", b)
	if fl != nil {
		fl.Flush()
	}
}

// ---- admin ----

func (s *Server) admin(w http.ResponseWriter, r *http.Request, ss *session) {
	if !weak.On && ss.role != "admin" {
		audit(1, ss.user, "admin access denied", r.URL.Path)
		fail(w, 403, "admin only")
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/api/admin/")
	readJSON := func(v any) bool {
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(v) != nil {
			fail(w, 400, "bad request")
			return false
		}
		return true
	}
	switch {
	case p == "status" && r.Method == "GET":
		st, err := ctl(map[string]any{"cmd": "status"})
		if err != nil {
			fail(w, 500, "status unavailable")
			return
		}
		writeJSON(w, 200, st)
	case p == "users" && r.Method == "GET":
		writeJSON(w, 200, s.db.List())
	case p == "users" && r.Method == "POST":
		var in struct{ Name, Password, Role string }
		if !readJSON(&in) {
			return
		}
		if !acquireHash(r.Context()) {
			fail(w, 503, "busy; try again in a moment")
			return
		}
		err := s.db.Add(in.Name, []byte(in.Password), in.Role)
		releaseHash()
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		audit(0, ss.user, "user created", in.Name+" "+in.Role)
		writeJSON(w, 200, map[string]string{"ok": "created"})
	case p == "network-api" && (r.Method == "GET" || r.Method == "PUT"):
		q := map[string]any{"cmd": "network-api", "actor": ss.user}
		if r.Method == "PUT" {
			var in struct{ Enabled *bool }
			if !readJSON(&in) {
				return
			}
			if in.Enabled == nil {
				fail(w, 400, "enabled must be true or false")
				return
			}
			q["enabled"] = *in.Enabled
		}
		s.passOn(w, q)
	case p == "update" && r.Method == "GET":
		s.passOn(w, map[string]any{"cmd": "update-peek"})
	case p == "update/install" && r.Method == "POST":
		audit(1, ss.user, "update from the attached disk", "")
		s.passOn(w, map[string]any{"cmd": "update-disk"})
	case p == "attack-results" && r.Method == "POST":
		s.addResult(w, r, ss)
	case p == "limits":
		s.adminLimits(w, r, ss)
	case p == "console" && r.Method == "POST":
		s.console(w, r, ss)
	case p == "selftest/sandbox" && r.Method == "POST":
		s.sandboxTest(w, ss)
	case strings.HasPrefix(p, "users/") && r.Method == "DELETE":
		s.deleteUser(w, ss, strings.TrimPrefix(p, "users/"))
	case strings.HasPrefix(p, "users/") && r.Method == "POST":
		parts := strings.Split(strings.TrimPrefix(p, "users/"), "/")
		if len(parts) != 2 {
			fail(w, 404, "not found")
			return
		}
		name, action := parts[0], parts[1]
		switch action {
		case "disable", "enable", "unlock", "quota":
		default:
			fail(w, 404, "not found")
			return
		}
		var q struct{ DailyTokens int }
		if action == "quota" && !readJSON(&q) {
			return
		}
		if action == "disable" {
			if err := s.db.Disable(name); err != nil {
				fail(w, 400, err.Error())
				return
			}
			audit(0, ss.user, "user disable", name)
			writeJSON(w, 200, map[string]string{"ok": action})
			return
		}
		err := s.db.Update(name, func(u *users.User) {
			switch action {
			case "enable":
				u.Disabled = false
			case "unlock":
				u.LockedUntil, u.Failures = time.Time{}, 0
			case "quota":
				u.DailyTokens = q.DailyTokens
			}
		})
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		audit(0, ss.user, "user "+action, name)
		writeJSON(w, 200, map[string]string{"ok": action})
	case p == "audit" && r.Method == "GET":
		rsp, err := ctl(map[string]any{"cmd": "audit-tail", "n": 300})
		if err != nil {
			fail(w, 500, "audit unavailable")
			return
		}
		writeJSON(w, 200, rsp)
	case p == "alerts" && r.Method == "GET":
		s.mu.Lock()
		a := append([]map[string]string{}, s.alerts...)
		s.mu.Unlock()
		writeJSON(w, 200, a)
	case p == "system-prompt" && r.Method == "POST": // write-only: no endpoint returns it
		var in struct{ Prompt string }
		if !readJSON(&in) {
			return
		}
		if len(in.Prompt) > 4000 {
			fail(w, 400, "too long")
			return
		}
		os.WriteFile(GwDir+"/system-prompt.txt", []byte(in.Prompt), 0600)
		s.mu.Lock()
		s.sysPrompt = in.Prompt
		s.mu.Unlock()
		audit(0, ss.user, "system prompt changed", fmt.Sprintf("%d characters", len(in.Prompt)))
		writeJSON(w, 200, map[string]string{"ok": "saved"})
	case p == "lock" && r.Method == "POST":
		audit(2, ss.user, "remote lock requested", "")
		writeJSON(w, 200, map[string]string{"ok": "locking: the device reboots into lockdown and needs the PIN at the console"})
		go func() {
			time.Sleep(500 * time.Millisecond)
			ctl(map[string]any{"cmd": "lock", "reason": "admin " + ss.user + " locked the device"})
		}()
	case p == "wipe/challenge" && r.Method == "POST":
		rsp, err := ctl(map[string]any{"cmd": "wipe-challenge"})
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		audit(1, ss.user, "wipe challenge issued", "")
		writeJSON(w, 200, rsp)
	case p == "wipe/order" && r.Method == "POST":
		var in struct{ Nonce, Signature string }
		if !readJSON(&in) {
			return
		}
		if _, err := ctl(map[string]any{"cmd": "wipe-order", "nonce": in.Nonce, "signature": in.Signature}); err != nil {
			fail(w, 403, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"ok": "keys destroyed"})
	case p == "update" && r.Method == "POST":
		r.Body = http.MaxBytesReader(w, r.Body, 1<<30)
		f, err := os.CreateTemp(GwDir, "update-*.bundle")
		if err != nil {
			fail(w, 500, "no space")
			return
		}
		n, err := io.Copy(f, r.Body)
		f.Close()
		if err != nil {
			os.Remove(f.Name())
			fail(w, 400, "upload failed")
			return
		}
		audit(0, ss.user, "update uploaded", fmt.Sprintf("%d bytes", n))
		rsp, err := ctl(map[string]any{"cmd": "update", "path": f.Name()})
		os.Remove(f.Name())
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, rsp)
	default:
		fail(w, 404, "not found")
	}
}

// passOn answers with what PID 1 says.
func (s *Server) passOn(w http.ResponseWriter, req map[string]any) {
	rsp, err := ctl(req)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, rsp)
}

// ---- server ----

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	defer func() {
		if e := recover(); e != nil {
			log.Printf("panic: %v", e)
			fail(w, 500, "internal error")
		}
	}()
	if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("X-VaultOS") != "1" {
		fail(w, 403, "missing request header") // blocks cross-site form posts (CSRF)
		return
	}
	switch r.URL.Path {
	case "/api/health":
		st, err := ctl(map[string]any{"cmd": "health"})
		if err != nil {
			fail(w, 503, "unavailable")
			return
		}
		writeJSON(w, 200, st)
		return
	case "/api/login":
		if r.Method == "POST" {
			s.login(w, r)
			return
		}
	}
	ss := s.session(r)
	if ss == nil {
		fail(w, 401, "login required")
		return
	}
	switch {
	case r.URL.Path == "/api/logout" && r.Method == "POST":
		s.logout(w, r)
	case r.URL.Path == "/api/me":
		writeJSON(w, 200, map[string]string{"user": ss.user, "role": ss.role})
	case r.URL.Path == "/api/chat" && r.Method == "POST":
		s.chat(w, r, ss)
	case r.URL.Path == "/api/chats" || strings.HasPrefix(r.URL.Path, "/api/chats/"):
		s.chats(w, r, ss)
	case r.URL.Path == "/api/shell/change-pin" && r.Method == "POST":
		if ss.role != "admin" { // the PIN belongs to the device, not to an account
			fail(w, 403, "only an admin can change the PIN")
			return
		}
		s.passOn(w, map[string]any{"cmd": "ask-change-pin"})
	case r.URL.Path == "/api/attack-results" && r.Method == "GET":
		s.listResults(w)
	case r.URL.Path == "/api/me/prefs":
		s.prefs(w, r, ss)
	case r.URL.Path == "/api/me/password" && r.Method == "POST":
		s.changePassword(w, r, ss)
	case (r.URL.Path == "/api/security" || r.URL.Path == "/api/system") && r.Method == "GET":
		rsp, err := ctl(map[string]any{"cmd": strings.TrimPrefix(r.URL.Path, "/api/")})
		if err != nil {
			fail(w, 503, "the system did not answer")
			return
		}
		writeJSON(w, 200, rsp)
	case strings.HasPrefix(r.URL.Path, "/api/admin/"):
		s.admin(w, r, ss)
	default:
		fail(w, 404, "not found")
	}
}

// Main runs the gateway. fd 3 is the TCP listener vinit opened on port 443.
func Main() {
	if len(os.Args) == 2 && os.Args[1] == "probe" {
		probe()
	}
	log.SetFlags(0)
	log.SetPrefix("vgw: ")
	db, err := users.Load(GwDir + "/users.json")
	if err != nil {
		log.Fatalf("users: %v", err)
	}
	cert, fp, err := loadOrCreateTLS()
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	ctl(map[string]any{"cmd": "tls-fingerprint", "sha256": fp})
	sp, _ := os.ReadFile(GwDir + "/system-prompt.txt")
	s := &Server{db: db, sessions: map[string]*session{}, use: map[string]*usage{}, ipFails: map[string][]time.Time{},
		sysPrompt: string(sp), limits: loadLimits(GwDir), dir: GwDir, resultsKey: loadResultsKey("/etc/vaultos/results.pub"),
		llm: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", LLMSocket)
		}}, Timeout: 10 * time.Minute}}
	ln, err := net.FileListener(os.NewFile(3, "listener"))
	if err != nil {
		log.Fatalf("listener: %v", err)
	}
	var app net.Listener // fd 4: the local socket for the desktop, opened by vinit
	if os.Getenv("VAULTOS_APP_SOCKET") == "1" {
		if app, err = net.FileListener(os.NewFile(4, "app")); err != nil {
			log.Fatalf("app socket: %v", err)
		}
	}
	if err := Confine(); err != nil {
		log.Fatalf("confine: %v", err)
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10, ConnContext: connContext, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}}
	if app != nil {
		go func() { log.Fatal(srv.Serve(app)) }()
	}
	log.Printf("listening on %s (TLS 1.3, certificate sha256 %s)", ln.Addr(), fp)
	log.Fatal(srv.Serve(tls.NewListener(ln, srv.TLSConfig)))
}
