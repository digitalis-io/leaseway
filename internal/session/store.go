// Package session keeps the browser session to Vault token mapping in memory.
// Nothing is persisted: a restart signs everyone out.
package session

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/digitalis-io/leaseway/internal/logging"
)

const idBytes = 32 // 256 bits

// Session is a copy of the stored state. Changing it does not change the store.
type Session struct {
	ID        string
	Username  string
	Token     logging.Secret
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

type Options struct {
	// IdleTimeout ends a session after this long without use.
	IdleTimeout time.Duration
	// MaxLifetime ends a session this long after creation, however active.
	MaxLifetime time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

type entry struct {
	id        string
	username  string
	token     logging.Secret
	createdAt time.Time
	lastSeen  time.Time
	tokenExp  time.Time // zero: the Vault token has no expiry
}

type Store struct {
	idle, max time.Duration
	now       func() time.Time

	mu sync.Mutex
	m  map[string]*entry
}

func NewStore(o Options) (*Store, error) {
	if o.IdleTimeout <= 0 || o.MaxLifetime <= 0 {
		return nil, errors.New("session: idle timeout and max lifetime must be positive")
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Store{idle: o.IdleTimeout, max: o.MaxLifetime, now: now, m: map[string]*entry{}}, nil
}

// expiry is the earliest of the three limits. Callers hold s.mu.
func (s *Store) expiry(e *entry) time.Time {
	exp := e.createdAt.Add(s.max)
	if t := e.lastSeen.Add(s.idle); t.Before(exp) {
		exp = t
	}
	if !e.tokenExp.IsZero() && e.tokenExp.Before(exp) {
		exp = e.tokenExp
	}
	return exp
}

func (s *Store) live(e *entry, now time.Time) bool { return now.Before(s.expiry(e)) }

func (s *Store) snapshot(e *entry) Session {
	return Session{
		ID: e.id, Username: e.username, Token: e.token,
		CreatedAt: e.createdAt, LastSeen: e.lastSeen, ExpiresAt: s.expiry(e),
	}
}

// Create stores a new session and returns its ID. tokenTTL is the remaining
// lifetime of the Vault token; zero or negative means it does not expire.
func (s *Store) Create(username string, token logging.Secret, tokenTTL time.Duration) (string, error) {
	b := make([]byte, idBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := &entry{id: id, username: username, token: token, createdAt: now, lastSeen: now}
	if tokenTTL > 0 {
		e.tokenExp = now.Add(tokenTTL)
	}
	s.m[id] = e
	return id, nil
}

// Get returns a live session and counts the call as activity. An expired
// session is refused but kept until Reap, so its leases can still be revoked.
func (s *Store) Get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	if !ok {
		return Session{}, false
	}
	now := s.now()
	if !s.live(e, now) {
		return Session{}, false
	}
	e.lastSeen = now
	return s.snapshot(e), true
}

// RenewToken records a new Vault token lifetime after a successful renewal.
// It reports false when the session is unknown or already expired.
func (s *Store) RenewToken(id string, tokenTTL time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	if !ok {
		return false
	}
	now := s.now()
	if !s.live(e, now) {
		return false
	}
	e.tokenExp = time.Time{}
	if tokenTTL > 0 {
		e.tokenExp = now.Add(tokenTTL)
	}
	return true
}

// Delete removes a session, expired or not, and returns it so the caller can
// clean up what belonged to it.
func (s *Store) Delete(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	if !ok {
		return Session{}, false
	}
	delete(s.m, id)
	return s.snapshot(e), true
}

// Reap removes every expired session and returns them for cleanup.
func (s *Store) Reap() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []Session
	for id, e := range s.m {
		if !s.live(e, now) {
			out = append(out, s.snapshot(e))
			delete(s.m, id)
		}
	}
	return out
}

// Has reports whether the store still holds the session, expired or not.
func (s *Store) Has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[id]
	return ok
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
