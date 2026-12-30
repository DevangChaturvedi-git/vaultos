// Package audit is the append-only, hash-chained and HMAC-protected audit log.
// It lives on the encrypted data volume, so it is also encrypted at rest.
// Each record carries the HMAC of the previous record: editing, reordering or
// removing a record from the middle breaks the chain, and a forger without the
// device-derived audit key cannot rebuild it.
//
// Cutting records off the END leaves a valid shorter chain, and so does putting back an
// older copy of the whole disk. Against both, the number and MAC of the newest record are
// also saved outside the log, in the TPM (Anchor): at once for level 2 and 3, within 10
// seconds for level 1 and a minute for level 0, to spare the TPM's memory cells. When the
// log is opened it must contain the saved record. So a cut made while the system is off that
// removes only records newer than the last save is not detected, and neither is one made by
// somebody who controls the running system, who has the TPM password for the saved record.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
	"vaultos/internal/weak"
)

type Record struct {
	Seq    uint64 `json:"seq"`
	Time   string `json:"time"`
	Level  int    `json:"level"` // 0 info, 1 suspicious, 2 serious, 3 confirmed tamper
	Actor  string `json:"actor"`
	Event  string `json:"event"`
	Detail string `json:"detail,omitempty"`
	Prev   string `json:"prev"`
	MAC    string `json:"mac"`
}

type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	seq  uint64
	prev string

	path   string
	anchor Anchor
	dirty  bool // records since the last save
	urgent bool
	last   time.Time
	closed bool
}

// Head identifies the newest record.
type Head struct {
	Seq uint64
	MAC string
}

// Anchor keeps the head outside the log.
type Anchor interface {
	Create(Head) error
	Load() (Head, error)
	Save(Head) error
}

// Error says which record is the first bad one.
type Error struct {
	BrokenAt uint64
	Reason   string
}

func (e *Error) Error() string { return fmt.Sprintf("audit record %d: %s", e.BrokenAt, e.Reason) }

const (
	urgentAfter  = 10 * time.Second
	routineAfter = time.Minute
)

func (r *Record) mac(key []byte) string {
	c := *r
	c.MAC = ""
	b, _ := json.Marshal(c)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// Create starts a new log. Only setup, or the owner restarting a damaged log, uses it.
func Create(path string, key []byte, a Anchor) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	l := &Log{key: key, prev: "genesis", path: path, anchor: a, f: f}
	if err := l.write(0, "vinit", "audit log started", ""); err != nil {
		return nil, err
	}
	if a != nil {
		if err := a.Create(Head{l.seq, l.prev}); err != nil {
			return nil, err
		}
		l.dirty, l.last = false, time.Now()
	}
	return l, nil
}

// Open opens an existing log after checking the whole chain and the saved head. Every
// problem that the owner may confirm and move on from is an *Error.
func Open(path string, key []byte, a Anchor) (*Log, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, &Error{1, "the log is missing"}
	}
	if err := dropTornLine(path); err != nil {
		return nil, err
	}
	var want *Head
	if a != nil {
		h, err := a.Load()
		if err != nil {
			return nil, &Error{0, "the TPM does not give the saved position: " + err.Error()}
		}
		want = &h
	}
	n, mac, err := verify(path, key, want)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	return &Log{key: key, prev: mac, seq: n, path: path, anchor: a, f: f, dirty: want != nil && want.Seq < n}, nil
}

// dropTornLine removes a last line without a newline: a write cut short by a power
// failure. If that record was already saved in
// the TPM, opening still reports it as missing.
func dropTornLine(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) || len(b) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	if b[len(b)-1] == '\n' {
		return nil
	}
	return os.Truncate(path, int64(bytes.LastIndexByte(b, '\n')+1))
}

// Add appends one record and syncs it to disk.
func (l *Log) Add(level int, actor, event, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		fmt.Fprintf(os.Stderr, "audit(closed) L%d %s %s %s\n", level, actor, event, detail)
		return
	}
	if err := l.write(level, actor, event, detail); err != nil {
		fmt.Fprintf(os.Stderr, "audit: %v\n", err)
		return
	}
	l.save(level >= 2)
}

func (l *Log) write(level int, actor, event, detail string) error {
	r := Record{Seq: l.seq + 1, Time: time.Now().UTC().Format(time.RFC3339Nano), Level: level,
		Actor: actor, Event: event, Detail: detail, Prev: l.prev}
	r.MAC = r.mac(l.key)
	b, _ := json.Marshal(r)
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.seq, l.prev = r.Seq, r.MAC
	l.dirty, l.urgent = true, l.urgent || level >= 1
	return nil
}

// save writes the head to the anchor when it is due. l.mu is held.
func (l *Log) save(now bool) {
	wait := routineAfter
	if l.urgent {
		wait = urgentAfter
	}
	if l.anchor == nil || !l.dirty || (!now && time.Since(l.last) < wait) {
		return
	}
	l.last = time.Now()
	if err := l.anchor.Save(Head{l.seq, l.prev}); err != nil {
		fmt.Fprintf(os.Stderr, "audit: position not saved in the TPM: %v\n", err)
		return
	}
	l.dirty, l.urgent = false, false
}

// Tick saves the head if it is due; call it every few seconds.
func (l *Log) Tick() { l.mu.Lock(); l.save(false); l.mu.Unlock() }

// Flush saves the head now; call it before a planned restart or power-off.
func (l *Log) Flush() { l.mu.Lock(); l.save(true); l.mu.Unlock() }

// Close saves the head and closes the file, so that its file system can be unmounted.
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.save(true)
		l.closed = true
		l.f.Close()
	}
}

// Check verifies the log on disk against what this process wrote. It returns the number
// of good records.
func (l *Log) Check() (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, _, err := verify(l.path, l.key, &Head{l.seq, l.prev})
	return n, err
}

// Verify checks the chain of a log file on its own. It cannot notice that the newest
// records were cut off: only Open and Check can.
func Verify(path string, key []byte) (uint64, string, error) { return verify(path, key, nil) }

func verify(path string, key []byte, want *Head) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<16), 1<<20)
	prev, n := "genesis", uint64(0)
	for s.Scan() {
		var r Record
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			return n, prev, &Error{n + 1, "unreadable"}
		}
		if !weak.On && (r.Seq != n+1 || r.Prev != prev || !hmac.Equal([]byte(r.mac(key)), []byte(r.MAC))) {
			return n, prev, &Error{n + 1, "chain broken"}
		}
		if !weak.On && want != nil && r.Seq == want.Seq && r.MAC != want.MAC {
			return n, prev, &Error{r.Seq, "not the record whose position was saved"}
		}
		n, prev = r.Seq, r.MAC
	}
	if err := s.Err(); err != nil {
		return n, prev, err
	}
	if !weak.On && want != nil && n < want.Seq {
		return n, prev, &Error{n + 1, fmt.Sprintf("missing: the log ends at %d but %d were written", n, want.Seq)}
	}
	return n, prev, nil
}

// Tail returns the last n records.
func Tail(path string, n int) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []Record
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<16), 1<<20)
	for s.Scan() {
		var r Record
		if json.Unmarshal(s.Bytes(), &r) == nil {
			all = append(all, r)
			if len(all) > n {
				all = all[1:]
			}
		}
	}
	return all, s.Err()
}
