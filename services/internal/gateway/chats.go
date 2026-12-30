package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Chat history: one file per chat, per user, on the encrypted data volume.

const (
	maxChats        = 500
	maxChatMessages = 1000
)

type storedMsg struct {
	Role    string    `json:"role"`
	Content string    `json:"content"`
	Time    time.Time `json:"time"`
}

type chatFile struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Updated  time.Time   `json:"updated"`
	Messages []storedMsg `json:"messages"`
}

var (
	errNoChat   = errors.New("no such chat")
	errNoUser   = errors.New("this account no longer exists")
	errChatFull = errors.New("too many saved chats: delete some first")
)

// chatPath builds the only paths this file ever touches. The user name comes from a
// session (validated when the account was made); the id must be a plain number.
func (s *Server) chatPath(user, id string) (string, error) {
	n, err := strconv.ParseUint(id, 10, 63)
	if err != nil || strconv.FormatUint(n, 10) != id {
		return "", errNoChat
	}
	return filepath.Join(s.dir, "chats", user, id+".json"), nil
}

func (s *Server) loadChat(user, id string) (*chatFile, error) {
	p, err := s.chatPath(user, id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, errNoChat
	}
	var c chatFile
	return &c, json.Unmarshal(b, &c)
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Sync(); err == nil {
		err = e
	}
	f.Close()
	if err != nil {
		os.Remove(path + ".tmp")
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Server) saveChat(user string, c *chatFile) error {
	p, err := s.chatPath(user, c.ID)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(c)
	return writeFileSync(p, b)
}

func (s *Server) chatIDs(user string) []uint64 {
	ents, _ := os.ReadDir(filepath.Join(s.dir, "chats", user))
	var ids []uint64
	for _, e := range ents {
		if n, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".json"), 10, 63); err == nil && strings.HasSuffix(e.Name(), ".json") {
			ids = append(ids, n)
		}
	}
	return ids
}

func title(t string) string {
	r := []rune(strings.Join(strings.Fields(t), " "))
	if len(r) > 60 {
		r = append(r[:59], '…')
	}
	return string(r)
}

// beginChat stores the question and returns the chat's id. sent is what the client sent to
// the model. When the client asks again for the last answer, the old answer is dropped.
func (s *Server) beginChat(user, id string, sent []msg) (string, error) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if _, ok := s.db.Get(user); !ok { // deleted while this request was waiting
		return "", errNoUser
	}
	last := sent[len(sent)-1]
	var c *chatFile
	if id == "" {
		ids := s.chatIDs(user)
		if len(ids) >= maxChats {
			return "", errChatFull
		}
		next := uint64(1)
		for _, n := range ids {
			next = max(next, n+1)
		}
		if err := os.MkdirAll(filepath.Join(s.dir, "chats", user), 0700); err != nil {
			return "", err
		}
		c = &chatFile{ID: strconv.FormatUint(next, 10), Title: title(last.Content)}
	} else {
		var err error
		if c, err = s.loadChat(user, id); err != nil {
			return "", err
		}
		if n := len(c.Messages); n >= 1 {
			q, answered := n-1, false
			if c.Messages[q].Role == "assistant" && n >= 2 {
				q, answered = n-2, true
			}
			follows := answered && len(sent) >= 2 && sent[len(sent)-2].Role == "assistant" && sent[len(sent)-2].Content == c.Messages[n-1].Content
			if c.Messages[q].Role == "user" && c.Messages[q].Content == last.Content && !follows {
				c.Messages = c.Messages[:q]
			}
		}
	}
	if len(c.Messages)+2 > maxChatMessages {
		return "", errors.New("this chat is full: start a new one")
	}
	c.Updated = time.Now().UTC()
	c.Messages = append(c.Messages, storedMsg{last.Role, last.Content, c.Updated})
	return c.ID, s.saveChat(user, c)
}

// endChat stores the answer as far as it got. A chat deleted meanwhile stays deleted.
func (s *Server) endChat(user, id, answer string) error {
	if answer == "" {
		return nil
	}
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	c, err := s.loadChat(user, id)
	if err != nil {
		return err
	}
	c.Updated = time.Now().UTC()
	c.Messages = append(c.Messages, storedMsg{"assistant", answer, c.Updated})
	return s.saveChat(user, c)
}

func (s *Server) chats(w http.ResponseWriter, r *http.Request, ss *session) {
	// Reading needs no lock: a chat file is replaced in one step, never changed in place.
	id, one := strings.CutPrefix(r.URL.Path, "/api/chats/")
	switch {
	case !one && r.Method == "GET":
		type item struct {
			ID       string    `json:"id"`
			Title    string    `json:"title"`
			Updated  time.Time `json:"updated"`
			Messages int       `json:"messages"`
		}
		list := []item{}
		for _, n := range s.chatIDs(ss.user) {
			if c, err := s.loadChat(ss.user, strconv.FormatUint(n, 10)); err == nil {
				list = append(list, item{c.ID, c.Title, c.Updated, len(c.Messages)})
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Updated.After(list[j].Updated) })
		writeJSON(w, 200, list)
	case one && r.Method == "GET":
		c, err := s.loadChat(ss.user, id)
		if err != nil {
			fail(w, 404, errNoChat.Error())
			return
		}
		writeJSON(w, 200, c)
	case one && r.Method == "DELETE":
		s.chatMu.Lock()
		defer s.chatMu.Unlock()
		p, err := s.chatPath(ss.user, id)
		if err != nil || os.Remove(p) != nil {
			fail(w, 404, errNoChat.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"ok": "deleted"})
	default:
		fail(w, 405, "method not allowed")
	}
}
