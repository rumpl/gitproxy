package gate

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Session lets one client in. What it may do is up to its policy.
type Session struct {
	// Name says who it is, in the audit log.
	Name string `yaml:"name" json:"name"`
	// Policy is the name of its rules, and Vars fill in the ${...} in them.
	Policy string          `yaml:"policy" json:"policy"`
	Vars   map[string]List `yaml:"vars" json:"vars,omitempty"`
	// Labels end up in the audit log.
	Labels map[string]string `yaml:"labels" json:"labels,omitempty"`
	// Expires ends it. Without a time, it stays until it is closed.
	Expires time.Time `yaml:"expires" json:"expires,omitzero"`
}

// Client is an open session with its compiled rules.
type Client[P any] struct {
	Session
	ID     string
	Policy P

	mu   sync.Mutex
	used map[string][]time.Time
}

// Take counts a use of a rule. It reports false when there were too many.
func (c *Client[P]) Take(rule string, l *Limit, now time.Time) bool {
	if l == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.used[rule][:0]
	for _, t := range c.used[rule] {
		if now.Sub(t) < time.Duration(l.Per) {
			kept = append(kept, t)
		}
	}
	ok := len(kept) < l.Times
	if ok {
		kept = append(kept, now)
	}
	if c.used == nil {
		c.used = map[string][]time.Time{}
	}
	c.used[rule] = kept
	return ok
}

// Sessions finds clients by their token. It only knows the hashes of tokens.
type Sessions[P any] struct {
	mu  sync.Mutex
	all map[[sha256.Size]byte]*Client[P]
}

// Open adds a session and returns its token. Without one, it makes one up.
func (s *Sessions[P]) Open(in Session, policy P, token string) (string, error) {
	if token == "" {
		token = "gate_" + rand.Text() + rand.Text()
	}
	if len(token) < 16 {
		return "", errors.New("a token needs 16 characters")
	}
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.all == nil {
		s.all = map[[sha256.Size]byte]*Client[P]{}
	}
	if s.all[key] != nil {
		return "", fmt.Errorf("the token of %s is taken", in.Name)
	}
	s.all[key] = &Client[P]{Session: in, Policy: policy, ID: rand.Text()[:8]}
	return token, nil
}

// Find returns the client with a token, or nil.
func (s *Sessions[P]) Find(token string, now time.Time) *Client[P] {
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.all[key]
	if c != nil && !c.Expires.IsZero() && now.After(c.Expires) {
		delete(s.all, key)
		return nil
	}
	return c
}

// Close ends a session. Its token is worth nothing after that.
func (s *Sessions[P]) Close(token string) {
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.all, key)
}
