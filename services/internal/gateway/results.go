package gateway

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Results of attacks that ran outside this OS. They are shown only if the signature of the
// attack runner's key is valid. A release image has no such key and accepts none.

type attackResult struct {
	Number   int             `json:"number"`
	Title    string          `json:"title"`
	Result   string          `json:"result"`
	Release  string          `json:"release"`
	Date     string          `json:"date"`
	Evidence json.RawMessage `json:"evidence,omitempty"`
	Verified bool            `json:"verified"`
}

func loadResultsKey(path string) ed25519.PublicKey {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if blk, _ := pem.Decode(b); blk != nil {
		if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
			if e, ok := k.(ed25519.PublicKey); ok {
				return e
			}
		}
	}
	return nil
}

func (s *Server) verifyResult(b []byte) (*attackResult, error) {
	var in struct{ Payload, Signature string }
	if json.Unmarshal(b, &in) != nil {
		return nil, fmt.Errorf("not a result file")
	}
	sig, err := base64.StdEncoding.DecodeString(in.Signature)
	if err != nil || s.resultsKey == nil || !ed25519.Verify(s.resultsKey, append([]byte("vaultos-attack-result\x00"), in.Payload...), sig) {
		return nil, fmt.Errorf("the signature is not valid")
	}
	var r attackResult
	if json.Unmarshal([]byte(in.Payload), &r) != nil || r.Number < 1 || r.Number > 99 {
		return nil, fmt.Errorf("not a result file")
	}
	r.Verified = true
	return &r, nil
}

func (s *Server) resultPath(n int) string {
	return filepath.Join(s.dir, "attack-results", fmt.Sprintf("%d.json", n))
}

func (s *Server) addResult(w http.ResponseWriter, r *http.Request, ss *session) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	if err != nil || len(b) > 64<<10 {
		fail(w, 400, "too large")
		return
	}
	res, err := s.verifyResult(b)
	if err != nil {
		audit(1, ss.user, "attack result refused", err.Error())
		fail(w, 400, err.Error())
		return
	}
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if old, err := os.ReadFile(s.resultPath(res.Number)); err == nil {
		if o, err := s.verifyResult(old); err == nil && o.Date > res.Date {
			fail(w, 409, "a newer result for this attack is already stored")
			return
		}
	}
	os.MkdirAll(filepath.Join(s.dir, "attack-results"), 0700)
	if err := writeFileSync(s.resultPath(res.Number), b); err != nil {
		fail(w, 500, "not saved")
		return
	}
	audit(0, ss.user, "attack result imported", fmt.Sprintf("attack %d: %s", res.Number, res.Result))
	writeJSON(w, 200, map[string]string{"ok": "stored"})
}

// listResults checks every signature again when it reads the files.
func (s *Server) listResults(w http.ResponseWriter) {
	out := []*attackResult{}
	for n := 1; n <= 99; n++ {
		if b, err := os.ReadFile(s.resultPath(n)); err == nil {
			if r, err := s.verifyResult(b); err == nil {
				out = append(out, r)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"results": out})
}
