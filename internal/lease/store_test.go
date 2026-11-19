package lease_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/digitalis-io/leaseway/internal/lease"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newClock() *clock { return &clock{t: time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)} }

func mk(c *clock, ttl time.Duration) lease.Lease {
	return lease.Lease{Mount: "database", Role: "readonly", Username: "u", Password: "pw", CreatedAt: c.now(), ExpiresAt: c.now().Add(ttl)}
}

func TestAddListGetRemove(t *testing.T) {
	c := newClock()
	s := lease.NewStore(5, c.now)
	a, err := s.Add("s1", mk(c, time.Minute))
	if err != nil || a.ID == "" {
		t.Fatalf("Add: %v %q", err, a.ID)
	}
	if got, ok := s.Get("s1", a.ID); !ok || got.Password.Reveal() != "pw" {
		t.Fatal("Get did not return the stored credential")
	}
	if _, ok := s.Get("s2", a.ID); ok {
		t.Fatal("another session can read the credential")
	}
	if _, ok := s.Remove("s2", a.ID); ok {
		t.Fatal("another session can remove the credential")
	}
	if _, ok := s.Remove("s1", a.ID); !ok {
		t.Fatal("owner cannot remove the credential")
	}
	if len(s.List("s1")) != 0 {
		t.Fatal("removed credential still listed")
	}
}

func TestExpiredCredentialsAreHiddenAndDoNotCount(t *testing.T) {
	c := newClock()
	s := lease.NewStore(2, c.now)
	short, _ := s.Add("s", mk(c, time.Minute))
	if _, err := s.Add("s", mk(c, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("s", mk(c, time.Hour)); err != lease.ErrFull {
		t.Fatalf("third add: %v, want ErrFull", err)
	}
	c.add(2 * time.Minute)
	if _, ok := s.Get("s", short.ID); ok {
		t.Fatal("expired credential still returned")
	}
	if n := len(s.List("s")); n != 1 {
		t.Fatalf("listed %d, want 1", n)
	}
	if _, err := s.Add("s", mk(c, time.Hour)); err != nil {
		t.Fatalf("add after expiry: %v", err)
	}
}

func TestListIsNewestFirstAndIDsAreUnique(t *testing.T) {
	c := newClock()
	s := lease.NewStore(50, c.now)
	seen := map[string]bool{}
	for i := 0; i < 30; i++ {
		c.add(time.Second)
		l := mk(c, time.Hour)
		l.Username = fmt.Sprint(i)
		got, err := s.Add("s", l)
		if err != nil {
			t.Fatal(err)
		}
		if seen[got.ID] {
			t.Fatalf("duplicate id %q", got.ID)
		}
		seen[got.ID] = true
	}
	list := s.List("s")
	if list[0].Username != "29" || list[29].Username != "0" {
		t.Fatalf("order: first %q last %q", list[0].Username, list[29].Username)
	}
}

func TestDropSessionReturnsEverything(t *testing.T) {
	c := newClock()
	s := lease.NewStore(5, c.now)
	s.Add("s", mk(c, time.Hour))
	s.Add("s", mk(c, time.Hour))
	s.Add("other", mk(c, time.Hour))
	if got := s.DropSession("s"); len(got) != 2 {
		t.Fatalf("dropped %d, want 2", len(got))
	}
	if len(s.List("s")) != 0 || len(s.List("other")) != 1 {
		t.Fatal("DropSession touched the wrong session")
	}
}

// Run with -race.
func TestConcurrentUse(t *testing.T) {
	c := newClock()
	s := lease.NewStore(1000, c.now)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			sid := fmt.Sprint(g % 3)
			for i := 0; i < 200; i++ {
				l, err := s.Add(sid, mk(c, time.Hour))
				if err != nil {
					continue
				}
				s.List(sid)
				s.Get(sid, l.ID)
				if i%2 == 0 {
					s.Remove(sid, l.ID)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPurge(t *testing.T) {
	c := newClock()
	s := lease.NewStore(5, c.now)
	short, _ := s.Add("live", mk(c, time.Second))
	long, _ := s.Add("live", mk(c, time.Hour))
	s.Add("gone", mk(c, time.Hour))
	s.Add("gone", mk(c, time.Hour))
	c.add(time.Minute)

	expired, orphaned := s.Purge(func(id string) bool { return id == "live" })
	if expired != 1 || orphaned != 2 {
		t.Fatalf("expired %d orphaned %d, want 1 and 2", expired, orphaned)
	}
	if _, ok := s.Get("live", short.ID); ok {
		t.Fatal("expired credential kept")
	}
	if _, ok := s.Get("live", long.ID); !ok {
		t.Fatal("live credential dropped")
	}
	if got := s.DropSession("gone"); len(got) != 0 {
		t.Fatalf("orphaned session still holds %d credentials", len(got))
	}
}

func TestPurgeNothing(t *testing.T) {
	s := lease.NewStore(5, nil)
	if e, o := s.Purge(func(string) bool { return true }); e != 0 || o != 0 {
		t.Fatalf("purged %d, %d from an empty store", e, o)
	}
}
