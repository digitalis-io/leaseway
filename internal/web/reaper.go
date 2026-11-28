package web

import (
	"context"
	"time"
)

const defaultReapEvery = 30 * time.Second

// StartReaper sweeps in the background until ctx ends.
func (a *App) StartReaper(ctx context.Context) {
	every := a.s.ReapEvery
	if every <= 0 {
		every = defaultReapEvery
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.s.reap()
			}
		}
	}()
}

// Reap runs one sweep now.
func (a *App) Reap() { a.s.reap() }

// reap ends sessions that ran out of time the way a sign-out does: consoles
// stop and the token is revoked, which takes its credentials with it. Then it
// forgets credentials that are no longer worth keeping.
func (s *server) reap() {
	for _, sess := range s.Store.Reap() {
		s.Consoles.StopSession(sess.ID, "session expired")
		dropped := s.Leases.DropSession(sess.ID)
		s.revoke(sess)
		s.Log.Info("session expired", "user", sess.Username, "credentials", len(dropped))
	}
	expired, orphaned := s.Leases.Purge(s.Store.Has)
	if orphaned > 0 {
		s.Log.Warn("credentials without a session dropped; they end with their lease", "count", orphaned)
	}
	if expired > 0 {
		s.Log.Debug("expired credentials forgotten", "count", expired)
	}
}
