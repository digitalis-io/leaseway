package session_test

import (
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"github.com/digitalis-io/leaseway/internal/session"
)

func newStore(t *testing.T) *session.Store {
	t.Helper()
	s, err := session.NewStore(session.Options{IdleTimeout: time.Hour, MaxLifetime: 8 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewStoreRejectsNonPositiveTimeouts(t *testing.T) {
	for _, o := range []session.Options{
		{},
		{IdleTimeout: time.Hour},
		{MaxLifetime: time.Hour},
		{IdleTimeout: -time.Second, MaxLifetime: time.Hour},
	} {
		if _, err := session.NewStore(o); err == nil {
			t.Errorf("NewStore(%+v) succeeded, want error", o)
		}
	}
}

func TestIDsAre256BitAndUnique(t *testing.T) {
	s := newStore(t)
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		id, err := s.Create("alice", "tok", 0)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil || len(raw) != 32 {
			t.Fatalf("id %q: want 32 random bytes, got %d (err %v)", id, len(raw), err)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

// Run with -race: every method is used from many goroutines at once.
func TestConcurrentUse(t *testing.T) {
	s := newStore(t)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				id, err := s.Create("alice", "tok", time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				s.Get(id)
				s.RenewToken(id, time.Minute)
				s.Len()
				if i%3 == 0 {
					s.Delete(id)
				}
				if i%50 == 0 {
					s.Reap()
				}
			}
		}()
	}
	wg.Wait()
}

func TestHasKeepsExpiredUntilReaped(t *testing.T) {
	now := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	s, err := session.NewStore(session.Options{IdleTimeout: time.Minute, MaxLifetime: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.Create("alice", "tok", 0)
	if !s.Has(id) || s.Has("nope") {
		t.Fatal("Has wrong for a live or unknown session")
	}
	now = now.Add(2 * time.Minute)
	if !s.Has(id) {
		t.Fatal("expired session must be kept until Reap, so its leases can be revoked")
	}
	if got := s.Reap(); len(got) != 1 || s.Has(id) {
		t.Fatalf("reap returned %d, Has %v", len(got), s.Has(id))
	}
}
