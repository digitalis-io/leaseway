//go:build bdd

package bdd_test

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/session"
)

const secretToken = "s.vault-token-value"

// sessionWorld holds one scenario's store and its fake clock. godog builds a
// new one per scenario, so parallel scenarios never share a clock.
type sessionWorld struct {
	now    time.Time
	store  *session.Store
	id     string
	user   map[string]string // name -> session id, for scenarios with two users
	reaped []session.Session
}

func (w *sessionWorld) advance(d time.Duration) { w.now = w.now.Add(d) }

func (w *sessionWorld) get() (session.Session, bool) { return w.store.Get(w.id) }

func initSessionSteps(sc *godog.ScenarioContext) {
	w := &sessionWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = sessionWorld{now: time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC), user: map[string]string{}}
		return ctx, nil
	})

	sc.Step(`^a session store with an idle timeout of (\d+) minutes and a maximum lifetime of (\d+) hours$`,
		func(idle, max int) error {
			s, err := session.NewStore(session.Options{
				IdleTimeout: time.Duration(idle) * time.Minute,
				MaxLifetime: time.Duration(max) * time.Hour,
				Now:         func() time.Time { return w.now },
			})
			w.store = s
			return err
		})

	sc.Step(`^"([^"]*)" (?:signs in|has signed in) with a token (?:that never expires|valid for (\d+) minutes)$`,
		func(name, ttlMinutes string) error {
			var ttl time.Duration
			if ttlMinutes != "" {
				m, _ := strconv.Atoi(ttlMinutes)
				ttl = time.Duration(m) * time.Minute
			}
			id, err := w.store.Create(name, logging.Secret(secretToken), ttl)
			w.id = id
			w.user[name] = id
			return err
		})

	sc.Step(`^I look up the session "([^"]*)"$`, func(id string) { w.id = id })
	sc.Step(`^(\d+) minutes pass$`, func(n int) { w.advance(time.Duration(n) * time.Minute) })
	sc.Step(`^I use the session$`, func() { w.get() })

	sc.Step(`^I use the session every (\d+) minutes for (\d+) (minutes|hours)$`, func(every, total int, unit string) {
		span := time.Duration(total) * time.Minute
		if unit == "hours" {
			span = time.Duration(total) * time.Hour
		}
		step := time.Duration(every) * time.Minute
		for elapsed := time.Duration(0); elapsed < span; elapsed += step {
			w.advance(step)
			w.get()
		}
	})

	sc.Step(`^the session is (accepted|refused)$`, func(want string) error {
		_, ok := w.get()
		if want == "accepted" && !ok {
			return fmt.Errorf("session was refused, want accepted")
		}
		if want == "refused" && ok {
			return fmt.Errorf("session was accepted, want refused")
		}
		return nil
	})

	sc.Step(`^the session belongs to "([^"]*)"$`, func(name string) error {
		s, ok := w.get()
		if !ok {
			return fmt.Errorf("session was refused")
		}
		if s.Username != name {
			return fmt.Errorf("session belongs to %q, want %q", s.Username, name)
		}
		return nil
	})

	sc.Step(`^printing the session does not show the token$`, func() error {
		s, ok := w.get()
		if !ok {
			return fmt.Errorf("session was refused")
		}
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if out := fmt.Sprintf(verb, s); strings.Contains(out, secretToken) {
				return fmt.Errorf("%s output leaks the token: %s", verb, out)
			}
		}
		return nil
	})

	sc.Step(`^the token can still be revealed on request$`, func() error {
		s, ok := w.get()
		if !ok {
			return fmt.Errorf("session was refused")
		}
		if got := s.Token.Reveal(); got != secretToken {
			return fmt.Errorf("revealed %q, want the stored token", got)
		}
		return nil
	})

	sc.Step(`^the token is renewed for (\d+) minutes$`, func(n int) error {
		if !w.store.RenewToken(w.id, time.Duration(n)*time.Minute) {
			return fmt.Errorf("renewal was refused")
		}
		return nil
	})

	sc.Step(`^renewing the token is refused$`, func() error {
		if w.store.RenewToken(w.id, time.Hour) {
			return fmt.Errorf("renewal was accepted, want refused")
		}
		return nil
	})

	sc.Step(`^the session is deleted$`, func() error {
		if _, ok := w.store.Delete(w.id); !ok {
			return fmt.Errorf("session was not found")
		}
		return nil
	})

	sc.Step(`^the store is reaped$`, func() { w.reaped = w.store.Reap() })

	sc.Step(`^the reaped sessions are "([^"]*)"$`, func(names string) error {
		var got []string
		for _, s := range w.reaped {
			got = append(got, s.Username)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != names {
			return fmt.Errorf("reaped %v, want %s", got, names)
		}
		return nil
	})

	sc.Step(`^the store holds (\d+) sessions?$`, func(n int) error {
		if got := w.store.Len(); got != n {
			return fmt.Errorf("store holds %d sessions, want %d", got, n)
		}
		return nil
	})
}
