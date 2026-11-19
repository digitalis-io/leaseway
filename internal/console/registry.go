package console

import (
	"errors"
	"sync"
)

var (
	// ErrOpen means the credential already has a console.
	ErrOpen = errors.New("console: this credential already has a console open")
	// ErrCap means the session has the most consoles it may.
	ErrCap = errors.New("console: too many consoles open for this session")
)

type entry struct {
	sessionID string
	stop      func(reason string)
}

// Registry knows which consoles are open: at most one per credential and a
// limited number per session.
type Registry struct {
	mu sync.Mutex
	m  map[string]entry // lease id -> console
}

func NewRegistry() *Registry { return &Registry{m: map[string]entry{}} }

// Add records a console. stop must end it and may be called more than once.
func (r *Registry) Add(sessionID, leaseID string, max int, stop func(reason string)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[leaseID]; ok {
		return ErrOpen
	}
	n := 0
	for _, e := range r.m {
		if e.sessionID == sessionID {
			n++
		}
	}
	if n >= max {
		return ErrCap
	}
	r.m[leaseID] = entry{sessionID: sessionID, stop: stop}
	return nil
}

func (r *Registry) Has(leaseID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.m[leaseID]
	return ok
}

// Count returns how many consoles the session has open.
func (r *Registry) Count(sessionID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.m {
		if e.sessionID == sessionID {
			n++
		}
	}
	return n
}

func (r *Registry) Remove(leaseID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, leaseID)
}

// StopSession ends every console of a session.
func (r *Registry) StopSession(sessionID, reason string) {
	r.mu.Lock()
	var stops []func(string)
	for _, e := range r.m {
		if e.sessionID == sessionID {
			stops = append(stops, e.stop)
		}
	}
	r.mu.Unlock()
	for _, stop := range stops {
		stop(reason)
	}
}

// Stop ends the console on one credential, if it has one.
func (r *Registry) Stop(leaseID, reason string) {
	r.mu.Lock()
	e, ok := r.m[leaseID]
	r.mu.Unlock()
	if ok {
		e.stop(reason)
	}
}
