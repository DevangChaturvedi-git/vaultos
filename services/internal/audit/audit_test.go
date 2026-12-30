package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainDetectsEditsAndDeletes(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Create(p, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		l.Add(0, "test", "event", "n")
	}
	if n, _, err := Verify(p, key); err != nil || n != 6 {
		t.Fatalf("verify: %d %v", n, err)
	}
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	os.WriteFile(p, []byte(strings.Replace(string(b), `"detail":"n"`, `"detail":"x"`, 1)), 0600)
	if _, _, err := Verify(p, key); err == nil {
		t.Fatal("edited record not detected")
	}
	os.WriteFile(p, []byte(strings.Join(append(lines[:2], lines[3:]...), "\n")+"\n"), 0600)
	if _, _, err := Verify(p, key); err == nil {
		t.Fatal("deleted record not detected")
	}
	os.WriteFile(p, b, 0600)
	if _, _, err := Verify(p, []byte("wrong key wrong key wrong key 32")); err == nil {
		t.Fatal("wrong key accepted")
	}
}

type memAnchor struct {
	h  Head
	ok bool
}

func (m *memAnchor) Create(h Head) error { m.h, m.ok = h, true; return nil }
func (m *memAnchor) Save(h Head) error   { m.h = h; return nil }
func (m *memAnchor) Load() (Head, error) {
	if !m.ok {
		return Head{}, errors.New("no such index")
	}
	return m.h, nil
}

func newLog(t *testing.T, a Anchor) (string, []byte, *Log) {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Create(p, key, a)
	if err != nil {
		t.Fatal(err)
	}
	return p, key, l
}

// cutting the end, or putting back an old log, must be detected.
func TestCutEndIsDetected(t *testing.T) {
	a := &memAnchor{}
	p, key, l := newLog(t, a)
	for i := 0; i < 5; i++ {
		l.Add(0, "test", "event", "n")
	}
	full, _ := os.ReadFile(p)
	cut := []byte(strings.Join(strings.SplitAfter(string(full), "\n")[:3], ""))
	os.WriteFile(p, cut, 0600)
	var e *Error
	if n, err := l.Check(); !errors.As(err, &e) || e.BrokenAt != 4 || n != 3 {
		t.Fatalf("running: cut not detected: %d %v", n, err)
	}
	os.WriteFile(p, full, 0600)
	l.Flush()
	if _, err := Open(p, key, a); err != nil {
		t.Fatalf("complete log refused: %v", err)
	}
	for name, b := range map[string][]byte{"cut": cut, "empty": nil} {
		os.WriteFile(p, b, 0600)
		if _, err := Open(p, key, a); !errors.As(err, &e) {
			t.Fatalf("%s log: %v", name, err)
		}
	}
	os.Remove(p)
	if _, err := Open(p, key, a); !errors.As(err, &e) {
		t.Fatalf("deleted log: %v", err)
	}
	os.WriteFile(p, full, 0600)
	a.ok = false
	if _, err := Open(p, key, a); !errors.As(err, &e) {
		t.Fatalf("missing TPM index must be an error the owner can confirm: %v", err)
	}
}

func TestPowerFailures(t *testing.T) {
	a := &memAnchor{}
	p, key, l := newLog(t, a)
	old := a.h
	l.Add(2, "test", "serious", "")
	if a.h.Seq != 2 {
		t.Fatalf("level 2 was not saved at once: %d", a.h.Seq)
	}
	a.h = old // power failed after the record was written, before the TPM was
	b, _ := os.ReadFile(p)
	os.WriteFile(p, append(b, []byte(`{"seq":3,"ti`)...), 0600) // and in the middle of the next one
	l2, err := Open(p, key, a)
	if err != nil {
		t.Fatal(err)
	}
	l2.Flush()
	if a.h.Seq != 2 {
		t.Fatal("position not caught up")
	}
	l2.Add(2, "test", "after", "")
	if n, err := l2.Check(); err != nil || n != 3 || a.h.Seq != 3 {
		t.Fatalf("%d %v, saved %d", n, err, a.h.Seq)
	}
}

func TestClose(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	key := []byte("0123456789abcdef0123456789abcdef")
	l, err := Create(p, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Add(0, "a", "b", "")
	n, _, _ := Verify(p, key)
	l.Close()
	l.Close()
	l.Add(0, "too", "late", "")
	if m, _, err := Verify(p, key); m != n || err != nil {
		t.Fatalf("%d records, want %d (%v)", m, n, err)
	}
}
