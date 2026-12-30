package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// TestUIHarness serves the real gateway on a socket so the desktop apps can be run by hand
// or by the UI tests. The LLM and vinit behind it are test doubles that say so in their text.
// Run: VAULTOS_UI_HARNESS=/tmp/app.sock go test -run TestUIHarness -timeout 0 ./internal/gateway
func TestUIHarness(t *testing.T) {
	p := os.Getenv("VAULTOS_UI_HARNESS")
	if p == "" {
		t.Skip("only for UI tests")
	}
	s := newServer(t)
	os.MkdirAll("/run/vault", 0755)
	os.Remove(CtlSocket)
	if c, err := net.Listen("unix", CtlSocket); err == nil {
		defer os.Remove(CtlSocket)
		go func() {
			for {
				k, err := c.Accept()
				if err != nil {
					return
				}
				var q map[string]any
				json.NewDecoder(k).Decode(&q)
				now := time.Now().UTC().Format(time.RFC3339)
				var r any = map[string]any{"ok": true}
				switch q["cmd"] {
				case "security":
					r = map[string]any{"checked": now, "items": []map[string]any{{"id": "secure_boot", "state": "ok", "detail": "TEST DOUBLE", "evidence": "TEST DOUBLE", "checked": now},
						{"id": "firewall", "state": "bad", "detail": "TEST DOUBLE", "evidence": "TEST DOUBLE", "checked": now}}}
				case "system":
					r = map[string]any{"cpu": []int{10, 80}, "memory_mb": map[string]int{"total": 6000, "available": 2000}, "disk": []any{}, "processes": []map[string]any{{"pid": 1, "name": "test-double", "user": "system", "cpu": 1, "rss_mb": 9}}}
				case "audit-tail":
					r = map[string]any{"records": []map[string]any{{"seq": 1, "time": now, "level": 1, "actor": "test-double", "event": "login failed"}}, "chain": map[string]any{"ok": true, "checked": 1, "detail": "intact"}}
				}
				json.NewEncoder(k).Encode(r)
				k.Close()
			}
		}()
	}
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i, x := range strings.SplitAfter("TEST DOUBLE answer, not an LLM. <b>Markup</b> and http://links.example must stay plain text. One two three four five six seven eight nine ten.", " ") {
			b, _ := json.Marshal(x)
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%s}}]}\n\n", b)
			w.(http.Flusher).Flush()
			time.Sleep(time.Duration(20+i) * time.Millisecond)
		}
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"completion_tokens\":25},\"timings\":{\"predicted_per_second\":33.3}}\n\n")
	}))
	s.llm = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", llm.Listener.Addr().String())
	}}}
	s.sessions["admin-tok"].created = time.Now()
	os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal((&http.Server{Handler: s, ConnContext: connContext}).Serve(l))
}
