// Package console runs a client program in a pseudo-terminal for one set of
// credentials, and keeps track of the consoles that are open.
package console

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type TLS struct {
	Enabled bool
	CAFile  string
	// CAData is a CA in PEM, for engines that get it from Vault rather than a file.
	CAData     string
	SkipVerify bool
}

// Process is a running console. Use Read and Write for the terminal.
type Process struct {
	cmd  *exec.Cmd
	pty  *os.File
	dir  string
	done chan struct{}
	once sync.Once
	iso  *Isolation // nil when the console runs as the server's own user
	uid  uint32
}

// Start launches the engine's client in a new terminal. It runs with a small
// environment of its own so nothing of Leaseway's leaks into it. Each console
// gets a private directory that holds its files and acts as HOME, and is
// removed when the console ends. The console runs as the server's own user;
// StartWith can give it a user of its own.
func Start(eng Engine, spec Spec) (*Process, error) { return StartWith(nil, eng, spec) }

// StartWith is Start with the console run as a user taken from iso, which may
// be nil. The user has no access to the server's or another console's files.
func StartWith(iso *Isolation, eng Engine, spec Spec) (*Process, error) {
	if spec.Cols == 0 {
		spec.Cols = 80
	}
	if spec.Rows == 0 {
		spec.Rows = 24
	}
	var uid uint32
	if iso != nil {
		var err error
		if uid, err = iso.acquire(); err != nil {
			return nil, err
		}
	}
	dir, err := os.MkdirTemp("", "leaseway-console-")
	if err != nil {
		if iso != nil {
			iso.release(uid)
		}
		return nil, err
	}
	fail := func(err error) (*Process, error) {
		if iso != nil {
			iso.finish(uid, dir)
		} else {
			_ = os.RemoveAll(dir)
		}
		return nil, err
	}
	if iso != nil && spec.TLS.CAFile != "" {
		// The console reads the CA from its own directory, so nothing it needs
		// has to be readable by every user in a mounted volume.
		ca, err := os.ReadFile(spec.TLS.CAFile)
		if err != nil {
			return fail(fmt.Errorf("read the CA file: %w", err))
		}
		spec.TLS.CAFile = filepath.Join(dir, "server-ca.pem")
		if err := os.WriteFile(spec.TLS.CAFile, ca, 0o600); err != nil {
			return fail(err)
		}
	}
	c, err := eng.Prepare(spec, dir)
	if err != nil {
		return fail(err)
	}
	attrs := &syscall.SysProcAttr{Setsid: true, Setctty: true}
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"HOME=" + dir,
	}
	if iso != nil {
		if err := handOver(dir, uid); err != nil {
			return fail(fmt.Errorf("prepare console user: %w", err))
		}
		attrs.Credential = credential(uid)
		// The user has no entry in /etc/passwd, so programs that look the user
		// up (k9s does) fall back to these.
		env = append(env, "TMPDIR="+dir, "USER=console", "LOGNAME=console")
	}
	cmd := exec.Command(c.Path, c.Args...)
	cmd.Dir = dir
	cmd.Env = append(env, c.Env...)
	f, err := pty.StartWithAttrs(cmd, &pty.Winsize{Cols: spec.Cols, Rows: spec.Rows}, attrs)
	if err != nil {
		return fail(fmt.Errorf("start console: %w", err))
	}
	p := &Process{cmd: cmd, pty: f, dir: dir, done: make(chan struct{}), iso: iso, uid: uid}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *Process) Read(b []byte) (int, error)  { return p.pty.Read(b) }
func (p *Process) Write(b []byte) (int, error) { return p.pty.Write(b) }

// Done is closed when the process has exited.
func (p *Process) Done() <-chan struct{} { return p.done }

func (p *Process) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return errors.New("terminal size must be positive")
	}
	return pty.Setsize(p.pty, &pty.Winsize{Cols: cols, Rows: rows})
}

// Pid is the process id of the console's own process.
func (p *Process) Pid() int { return p.cmd.Process.Pid }

// Dir is the private directory of this console, for tests.
func (p *Process) Dir() string { return p.dir }

// Close ends the process and everything it started, then removes its
// directory. It is safe to call more than once.
func (p *Process) Close() {
	p.once.Do(func() {
		exited := false
		select {
		case <-p.done:
			exited = true
		default:
		}
		// Once the process has exited its pid may be reused, and a server that
		// can signal any process must not reach another group. finish kills
		// what is left of the console's user instead.
		if pid := p.cmd.Process.Pid; pid > 0 && (!exited || p.iso == nil) {
			// The process leads its own session, so a negative pid reaches its children too.
			_ = syscall.Kill(-pid, syscall.SIGHUP)
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				// Bounded: a process that cannot be signalled must not hold the caller.
				select {
				case <-p.done:
				case <-time.After(5 * time.Second):
				}
			}
		}
		_ = p.pty.Close()
		if p.iso != nil {
			p.iso.finish(p.uid, p.dir)
		} else {
			_ = os.RemoveAll(p.dir)
		}
	})
}
