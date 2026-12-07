package console_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/digitalis-io/leaseway/internal/console"
)

func TestNewIsolationRefusesBadRanges(t *testing.T) {
	cases := map[string]struct {
		base, count int
		ok          bool
	}{
		"a normal range":      {20000, 100, true},
		"the lowest base":     {1000, 1, true},
		"a system user":       {999, 10, false},
		"root":                {0, 10, false},
		"negative":            {-5, 10, false},
		"no users":            {20000, 0, false},
		"past the largest id": {1<<31 - 10, 100, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := console.NewIsolation(tc.base, tc.count)
			if (err == nil) != tc.ok {
				t.Errorf("NewIsolation(%d, %d) error = %v, want ok=%v", tc.base, tc.count, err, tc.ok)
			}
		})
	}
}

func TestIsolationHandsOutEachUserOnceAndRunsOut(t *testing.T) {
	iso, err := console.NewIsolation(20000, 3)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	for range 3 {
		uid, err := console.Acquire(iso)
		if err != nil {
			t.Fatal(err)
		}
		if uid < 20000 || uid >= 20003 || seen[uid] {
			t.Fatalf("user %d is outside the range or given twice", uid)
		}
		seen[uid] = true
	}
	if _, err := console.Acquire(iso); !errors.Is(err, console.ErrNoUser) {
		t.Errorf("a full pool gave %v, want ErrNoUser", err)
	}
}

func TestIsolationDoesNotReuseAUserAtOnce(t *testing.T) {
	iso, _ := console.NewIsolation(20000, 3)
	first, _ := console.Acquire(iso)
	console.Release(iso, first)
	second, _ := console.Acquire(iso)
	if first == second {
		t.Errorf("user %d was handed out again straight after it was released", first)
	}
}

func TestAProcessCountsAsAliveUntilAllItsThreadsAreGone(t *testing.T) {
	status := func(state string, threads int, uids string) string {
		return "Name:\tx\nState:\t" + state + "\nUid:\t" + uids + "\nThreads:\t" + fmt.Sprint(threads) + "\n"
	}
	cases := map[string]struct {
		status string
		want   bool
	}{
		"running as the user":                  {status("S (sleeping)", 1, "20000\t20000\t20000\t20000"), true},
		"user only as saved id":                {status("S (sleeping)", 1, "0\t0\t20000\t0"), true},
		"another user":                         {status("S (sleeping)", 1, "20001\t20001\t20001\t20001"), false},
		"a zombie with nothing left":           {status("Z (zombie)", 1, "20000\t20000\t20000\t20000"), false},
		"main thread gone, other threads live": {status("Z (zombie)", 3, "20000\t20000\t20000\t20000"), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := console.LivesAs(tc.status, "20000"); got != tc.want {
				t.Errorf("LivesAs = %v, want %v", got, tc.want)
			}
		})
	}
}
