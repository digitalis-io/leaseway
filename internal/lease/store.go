// Package lease keeps the credentials issued to each session. They live in
// memory only. The password or token stays here and is never sent to the browser.
package lease

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/digitalis-io/leaseway/internal/certs"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/logging"
)

// ErrFull means the session already holds the most credentials it may.
var ErrFull = errors.New("lease: too many credentials for this session")

type Lease struct {
	ID          string // opaque handle shown to the browser
	Mount, Role string
	// Kind is the type of the secrets mount: "database" or "kubernetes".
	Kind string
	// Username is the database user or the Kubernetes service account.
	Username string
	// Password is the database password or the service account token.
	Password logging.Secret
	// Namespace is the Kubernetes namespace of a service account token.
	Namespace    string
	VaultLeaseID string
	Renewable    bool
	Target       console.Target // where the console connects; may be unknown
	// Client is the certificate resolved for the next console; memory only.
	Client    *certs.Material
	CreatedAt time.Time
	ExpiresAt time.Time
}

type Store struct {
	max int
	now func() time.Time

	mu sync.Mutex
	m  map[string]map[string]Lease // session id -> lease id -> lease
}

// NewStore allows each session at most max live credentials. A nil now means time.Now.
func NewStore(max int, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{max: max, now: now, m: map[string]map[string]Lease{}}
}

func (s *Store) live(l Lease) bool { return s.now().Before(l.ExpiresAt) }

// Add stores l under a new ID and returns it. Expired credentials are dropped
// first, so they do not count against the limit.
func (s *Store) Add(sessionID string, l Lease) (Lease, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return Lease{}, err
	}
	l.ID = base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	mine := s.m[sessionID]
	for id, e := range mine {
		if !s.live(e) {
			delete(mine, id)
		}
	}
	if len(mine) >= s.max {
		return Lease{}, ErrFull
	}
	if mine == nil {
		mine = map[string]Lease{}
		s.m[sessionID] = mine
	}
	mine[l.ID] = l
	return l, nil
}

// List returns the session's live credentials, newest first.
func (s *Store) List(sessionID string) []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Lease
	for _, l := range s.m[sessionID] {
		if s.live(l) {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Get finds a credential of this session. Another session's ID is not found.
func (s *Store) Get(sessionID, id string) (Lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[sessionID][id]
	if !ok || !s.live(l) {
		return Lease{}, false
	}
	return l, true
}

func (s *Store) Remove(sessionID, id string) (Lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[sessionID][id]
	if ok {
		delete(s.m[sessionID], id)
		if len(s.m[sessionID]) == 0 {
			delete(s.m, sessionID)
		}
	}
	return l, ok
}

// DropSession forgets every credential of a session and returns them so the
// caller can revoke them.
func (s *Store) DropSession(sessionID string) []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Lease
	for _, l := range s.m[sessionID] {
		out = append(out, l)
	}
	delete(s.m, sessionID)
	return out
}

// SetTarget records where the console for a credential connects. It reports
// false when the session has no such live credential.
func (s *Store) SetTarget(sessionID, id string, t console.Target) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[sessionID][id]
	if !ok || !s.live(l) {
		return false
	}
	l.Target = t
	s.m[sessionID][id] = l
	return true
}

// SetClient records the client certificate resolved for a credential's console.
func (s *Store) SetClient(sessionID, id string, m *certs.Material) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[sessionID][id]
	if !ok || !s.live(l) {
		return false
	}
	l.Client = m
	s.m[sessionID][id] = l
	return true
}

// Purge forgets credentials Vault has already expired, and those of sessions
// keep says are gone. It returns how many of each it dropped. Credentials of a
// vanished session cannot be revoked from here, as their token went with the
// session; they end when their lease does.
func (s *Store) Purge(keep func(sessionID string) bool) (expired, orphaned int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sid, mine := range s.m {
		if !keep(sid) {
			orphaned += len(mine)
			delete(s.m, sid)
			continue
		}
		for id, l := range mine {
			if !s.live(l) {
				delete(mine, id)
				expired++
			}
		}
		if len(mine) == 0 {
			delete(s.m, sid)
		}
	}
	return expired, orphaned
}
