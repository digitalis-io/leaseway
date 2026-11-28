package console

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const maxTickets = 1000

type ticket struct {
	sessionID, leaseID string
	until              time.Time
}

// Tickets are short-lived, single-use passes to open one console. The browser
// gets one over the normal API and presents it when it opens the terminal
// connection, so no credential or session value appears in an address.
type Tickets struct {
	ttl time.Duration
	now func() time.Time

	mu sync.Mutex
	m  map[string]ticket
}

func NewTickets(ttl time.Duration, now func() time.Time) *Tickets {
	if now == nil {
		now = time.Now
	}
	return &Tickets{ttl: ttl, now: now, m: map[string]ticket{}}
}

func (t *Tickets) Issue(sessionID, leaseID string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for k, v := range t.m {
		if !now.Before(v.until) {
			delete(t.m, k)
		}
	}
	if len(t.m) >= maxTickets {
		return "", errors.New("too many console tickets in flight")
	}
	t.m[tok] = ticket{sessionID: sessionID, leaseID: leaseID, until: now.Add(t.ttl)}
	return tok, nil
}

// Redeem returns the credential a ticket was issued for. The ticket is used up
// whether or not it was accepted, so a guess or a replay burns it.
func (t *Tickets) Redeem(token, sessionID string) (leaseID string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tk, found := t.m[token]
	delete(t.m, token)
	if !found || !t.now().Before(tk.until) || tk.sessionID != sessionID {
		return "", false
	}
	return tk.leaseID, true
}
