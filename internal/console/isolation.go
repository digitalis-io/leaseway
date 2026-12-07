package console

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrNoUser means every user Leaseway may run a console as is in use.
var ErrNoUser = errors.New("console: no console user is free")

// maxUID keeps the pool inside the range every kernel accepts.
const maxUID = 1<<31 - 2

// Isolation runs each console as a user of its own, so that a program the
// person can reach, a shell above all, cannot read the files, environment or
// memory of Leaseway or of another console.
//
// It needs the server to run as root with only the SETUID, SETGID, CHOWN and
// KILL capabilities. The console itself keeps none of them.
type Isolation struct {
	base, count uint32

	mu    sync.Mutex
	inUse map[uint32]bool
	next  uint32 // where the next search starts, so a user is not reused at once
}

// NewIsolation makes a pool of count users starting at the user id base.
func NewIsolation(base, count int) (*Isolation, error) {
	switch {
	case base < 1000:
		return nil, errors.New("the first console user id must be 1000 or more, clear of system users")
	case count < 1:
		return nil, errors.New("the number of console users must be at least 1")
	case base+count > maxUID:
		return nil, errors.New("the console user ids run past the largest user id")
	}
	return &Isolation{base: uint32(base), count: uint32(count), inUse: map[uint32]bool{}}, nil
}

func (i *Isolation) acquire() (uint32, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for n := uint32(0); n < i.count; n++ {
		uid := i.base + (i.next+n)%i.count
		if !i.inUse[uid] {
			i.inUse[uid] = true
			i.next = (uid - i.base + 1) % i.count
			return uid, nil
		}
	}
	return 0, ErrNoUser
}

func (i *Isolation) release(uid uint32) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.inUse, uid)
}

// Check proves the server can do what isolation needs, by running a throwaway
// process as a console user and ending it. Call it once at start-up.
func (i *Isolation) Check() error {
	if runtime.GOOS != "linux" {
		return errors.New("console user isolation needs Linux")
	}
	if os.Geteuid() != 0 {
		return errors.New("console user isolation needs the server to run as root with the SETUID, SETGID, CHOWN and KILL capabilities")
	}
	// Without no_new_privs a console could run a setuid program and become
	// root, with the server's capabilities.
	if b, err := os.ReadFile("/proc/self/status"); err != nil || !strings.Contains(string(b), "NoNewPrivs:\t1") {
		return errors.New("console user isolation needs no_new_privs: run with --security-opt no-new-privileges, or allowPrivilegeEscalation: false")
	}
	if err := requireSticky(os.TempDir()); err != nil {
		return err
	}
	uid, err := i.acquire()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "leaseway-check-")
	if err != nil {
		i.release(uid)
		return err
	}
	defer i.finish(uid, dir)
	if err := handOver(dir, uid); err != nil {
		return fmt.Errorf("giving a file to a console user (CHOWN): %w", err)
	}
	// A shell that waits for input it never gets, until it is killed.
	cmd := exec.Command("/bin/sh", "-c", "read line")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential(uid)}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting a process as another user (SETUID, SETGID): %w", err)
	}
	if pids, _ := pidsOf(uid); !contains(pids, cmd.Process.Pid) {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return errors.New("a console process did not run as its own user")
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return fmt.Errorf("ending a process of another user (KILL): %w", err)
	}
	_, _ = cmd.Process.Wait()
	return nil
}

// requireSticky makes sure the directory consoles are made in has the sticky
// bit. Without it a console could rename another's directory and put its own
// kubeconfig in its place, which runs as the other user. A directory the
// server owns is fixed, anything else is refused.
func requireSticky(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSticky != 0 {
		return nil
	}
	if err := os.Chmod(dir, fi.Mode()|os.ModeSticky); err == nil {
		if fi, err = os.Stat(dir); err == nil && fi.Mode()&os.ModeSticky != 0 {
			return nil
		}
	}
	return fmt.Errorf("the temporary directory %s needs the sticky bit, and the server could not set it", dir)
}

func credential(uid uint32) *syscall.Credential {
	// No supplementary groups: an empty list clears the server's own.
	return &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}
}

// finish ends everything the user ran, removes what it left behind and, only
// when nothing is left, makes the user available again. A user whose
// processes will not die, or whose directory could not be removed, stays
// taken rather than be handed to someone else with what the last one left.
func (i *Isolation) finish(uid uint32, dir string) {
	if !killUID(uid, 5*time.Second) {
		return
	}
	_ = reclaim(dir, uid)
	_ = os.RemoveAll(dir)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return
	}
	sweepTemp(uid)
	i.release(uid)
}

// handOver gives dir and what is in it to the console user. The files are
// given before the directory, which the server could not list afterwards.
func handOver(dir string, uid uint32) error {
	var paths []string
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return err
	}
	for n := len(paths) - 1; n >= 0; n-- {
		if err := os.Lchown(paths[n], int(uid), int(uid)); err != nil {
			return err
		}
	}
	return nil
}

// reclaim takes back what the console user owns under root so it can be
// removed. Each entry is taken before it is read, since a console may have made
// a directory the server could not otherwise enter. Only call it once the
// user has no process left, so nothing can change under the walk.
func reclaim(root string, uid uint32) error {
	me, mg := os.Geteuid(), os.Getegid()
	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	note(filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			note(err)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			note(err)
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == uid {
			note(os.Lchown(p, me, mg))
			if d.Type()&fs.ModeSymlink == 0 {
				note(os.Chmod(p, 0o700))
			}
		}
		return nil
	}))
	return first
}

// sweepTemp removes what the user left directly in the temporary directory, so
// the next console to get the same user finds nothing of the last one's.
func sweepTemp(uid uint32) {
	tmp := os.TempDir()
	ents, err := os.ReadDir(tmp)
	if err != nil {
		return
	}
	for _, e := range ents {
		p := filepath.Join(tmp, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == uid {
			_ = reclaim(p, uid)
			_ = os.RemoveAll(p)
		}
	}
}

// killUID kills every process the user has, however it got away from the
// console's own process group, and reports whether none are left within wait.
func killUID(uid uint32, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		pids, err := pidsOf(uid)
		if err != nil {
			return false // cannot tell, so not clean
		}
		if len(pids) == 0 {
			return true
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pidsOf lists the live processes with the user as any of their user ids. A
// zombie with one thread holds nothing and is left out; one whose main thread
// has exited while others run still counts.
func pidsOf(uid uint32) ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	want := strconv.FormatUint(uint64(uid), 10)
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		if livesAs(string(b), want) {
			out = append(out, pid)
		}
	}
	return out, nil
}

// livesAs reports whether a /proc status belongs to a process that still runs
// with uid as any of its user ids.
func livesAs(status, uid string) bool {
	zombie, match, threads := false, false, 1
	for _, line := range strings.Split(status, "\n") {
		switch {
		case strings.HasPrefix(line, "State:"):
			zombie = strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(line, "State:")), "Z")
		case strings.HasPrefix(line, "Threads:"):
			threads, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:")))
		case strings.HasPrefix(line, "Uid:"):
			for _, f := range strings.Fields(strings.TrimPrefix(line, "Uid:")) {
				if f == uid {
					match = true
				}
			}
		}
	}
	return match && (!zombie || threads > 1)
}

func contains(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
