// Package users stores accounts with Argon2id password hashes (RFC 9106 second
// recommended profile: t=3, 64 MiB, p=4) on the encrypted data volume.
package users

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

type Hash struct {
	Salt []byte `json:"salt"`
	Key  []byte `json:"key"`
	T    uint32 `json:"t"`
	M    uint32 `json:"m"`
	P    uint8  `json:"p"`
}

func NewHash(pw []byte) Hash {
	h := Hash{Salt: make([]byte, 16), T: 3, M: 64 * 1024, P: 4}
	rand.Read(h.Salt)
	h.Key = argon2.IDKey(pw, h.Salt, h.T, h.M, h.P, 32)
	return h
}

func (h Hash) Check(pw []byte) bool {
	if len(h.Salt) == 0 {
		return false
	}
	k := argon2.IDKey(pw, h.Salt, h.T, h.M, h.P, 32)
	return subtle.ConstantTimeCompare(k, h.Key) == 1
}

// WriteHashFile / CheckHashFile store a single secret's hash (used for the PIN re-check).
func WriteHashFile(path string, pw []byte) error {
	b, _ := json.Marshal(NewHash(pw))
	return os.WriteFile(path, b, 0400)
}

func CheckHashFile(path string, pw []byte) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var h Hash
	return json.Unmarshal(b, &h) == nil && h.Check(pw)
}

type User struct {
	Name        string    `json:"name"`
	Role        string    `json:"role"` // "admin" or "user"
	Hash        Hash      `json:"hash"`
	Disabled    bool      `json:"disabled"`
	Failures    int       `json:"failures"`
	LockedUntil time.Time `json:"locked_until"`
	Created     time.Time `json:"created"`
	DailyTokens int       `json:"daily_tokens"` // quota; 0 = default
	Light       bool      `json:"light,omitempty"`
	Scale       float64   `json:"scale,omitempty"`
}

type DB struct {
	mu    sync.Mutex
	path  string
	Users map[string]*User `json:"users"`
}

func Load(path string) (*DB, error) {
	db := &DB{path: path, Users: map[string]*User{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return db, nil
	}
	if err != nil {
		return nil, err
	}
	return db, json.Unmarshal(b, db)
}

func (db *DB) save() error {
	b, _ := json.MarshalIndent(db, "", " ")
	tmp := db.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	f.Sync() // survive a power cut: write, sync, then atomically replace
	f.Close()
	if err := os.Rename(tmp, db.path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(db.path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

const MinPassword = 12

var ErrExists = errors.New("user exists")

func ValidName(n string) bool {
	if len(n) < 2 || len(n) > 32 {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (db *DB) Add(name string, pw []byte, role string) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if !ValidName(name) {
		return errors.New("name: 2-32 of a-z 0-9 - _")
	}
	if len(pw) < MinPassword {
		return errors.New("password must be at least 12 characters")
	}
	if role != "admin" && role != "user" {
		return errors.New("role must be admin or user")
	}
	if _, ok := db.Users[name]; ok {
		return ErrExists
	}
	db.Users[name] = &User{Name: name, Role: role, Hash: NewHash(pw), Created: time.Now().UTC()}
	return db.save()
}

// Update runs f on the user under the lock and saves.
func (db *DB) Update(name string, f func(*User)) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	u, ok := db.Users[name]
	if !ok {
		return errors.New("no such user")
	}
	f(u)
	return db.save()
}

// Disable turns an account off, but never the last enabled admin.
func (db *DB) Disable(name string) error { return db.retire(name, func(u *User) { u.Disabled = true }) }

// Delete removes an account, but never the last enabled admin.
func (db *DB) Delete(name string) error {
	return db.retire(name, func(*User) { delete(db.Users, name) })
}

func (db *DB) retire(name string, f func(*User)) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	u, ok := db.Users[name]
	if !ok {
		return errors.New("no such user")
	}
	others := 0
	for _, x := range db.Users {
		if x != u && x.Role == "admin" && !x.Disabled {
			others++
		}
	}
	if u.Role == "admin" && others == 0 {
		return errors.New("this is the last enabled admin account")
	}
	f(u)
	return db.save()
}

func (db *DB) Get(name string) (User, bool) {
	db.mu.Lock()
	defer db.mu.Unlock()
	u, ok := db.Users[name]
	if !ok {
		return User{}, false
	}
	return *u, true
}

func (db *DB) List() []User {
	db.mu.Lock()
	defer db.mu.Unlock()
	var l []User
	for _, u := range db.Users {
		c := *u
		c.Hash = Hash{}
		l = append(l, c)
	}
	return l
}
