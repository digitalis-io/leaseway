//go:build linux

package console_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/digitalis-io/leaseway/internal/console"
)

// shellEngine runs sh -c with a script, and writes one file into the console's
// directory first so another console has something to try to read.
type shellEngine struct {
	script string
	env    []string
}

func (e shellEngine) Prepare(spec console.Spec, dir string) (console.Command, error) {
	if err := os.WriteFile(dir+"/secret", []byte("token-of-this-console\n"), 0o600); err != nil {
		return console.Command{}, err
	}
	env := append([]string{"CAFILE=" + spec.TLS.CAFile}, e.env...)
	return console.Command{Path: "/bin/sh", Args: []string{"-c", e.script}, Env: env}, nil
}

func needRoot(t *testing.T) *console.Isolation {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("console user isolation is tested as root, in a container")
	}
	iso, err := console.NewIsolation(30000, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := iso.Check(); err != nil {
		t.Fatalf("the server cannot isolate consoles here: %v", err)
	}
	return iso
}

func startAs(t *testing.T, iso *console.Isolation, e shellEngine) (*console.Process, *reader) {
	t.Helper()
	return startSpec(t, iso, e, console.Spec{})
}

func startSpec(t *testing.T, iso *console.Isolation, e shellEngine, spec console.Spec) (*console.Process, *reader) {
	t.Helper()
	p, err := console.StartWith(iso, e, spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, collect(p)
}

func TestConsolesRunAsTheirOwnUnprivilegedUsers(t *testing.T) {
	iso := needRoot(t)
	_, a := startAs(t, iso, shellEngine{script: `echo "A uid=$(id -u) gid=$(id -g) groups=$(id -G) user=$USER"; grep -E '^Cap(Eff|Prm)' /proc/self/status | tr '\n\t' '  '; echo; sleep 60`})
	_, b := startAs(t, iso, shellEngine{script: `echo "B uid=$(id -u)"; sleep 60`})
	sa := a.waitFor(t, "CapPrm")
	sb := b.waitFor(t, "B uid=")
	if strings.Contains(sa, "uid=0") || strings.Contains(sb, "uid=0") {
		t.Errorf("a console ran as root:\n%s\n%s", sa, sb)
	}
	if !strings.Contains(sa, "user=console") {
		t.Errorf("USER is not set for a user with no passwd entry:\n%s", sa)
	}
	if !strings.Contains(sa, "CapEff: 0000000000000000") || !strings.Contains(sa, "CapPrm: 0000000000000000") {
		t.Errorf("the console kept capabilities:\n%s", sa)
	}
	var ua, ub int
	if _, err := fmt.Sscanf(sa[strings.Index(sa, "A uid="):], "A uid=%d", &ua); err != nil {
		t.Fatalf("no user in %q", sa)
	}
	if _, err := fmt.Sscanf(sb[strings.Index(sb, "B uid="):], "B uid=%d", &ub); err != nil {
		t.Fatalf("no user in %q", sb)
	}
	if ua == ub || ua < 30000 || ub < 30000 {
		t.Errorf("consoles ran as %d and %d, want two different users from the pool", ua, ub)
	}
	if !strings.Contains(sa, "groups="+fmt.Sprint(ua)+" user=") {
		t.Errorf("the console has groups beyond its own:\n%s", sa)
	}
}

func TestAConsoleCannotReadAnotherConsoleOrTheServer(t *testing.T) {
	iso := needRoot(t)
	t.Setenv("LEASEWAY_SERVER_SECRET", "vault-token-of-the-server")
	victim, _ := startAs(t, iso, shellEngine{script: `sleep 60`})
	// The attacker is told where the victim's directory is, which is the most a
	// user of the same shell could work out for themselves.
	script := fmt.Sprintf(`
	try() { if cat "$1" >/dev/null 2>&1; then echo "READ $2"; else echo "DENIED $2"; fi; }
	try %q victim-secret
	try %q victim-kubeconfig-dir-listing
	try /proc/%d/environ server-environ
	try /proc/%d/mem server-mem
	try /proc/%d/environ victim-environ
	ls %q >/dev/null 2>&1 && echo "LISTED victim-dir" || echo "DENIED victim-dir"
	echo END`, victim.Dir()+"/secret", victim.Dir(), os.Getpid(), os.Getpid(), victimPID(t, victim), victim.Dir())
	_, out := startAs(t, iso, shellEngine{script: script})
	s := out.waitFor(t, "END")
	for _, want := range []string{"DENIED victim-secret", "DENIED server-environ", "DENIED server-mem", "DENIED victim-environ", "DENIED victim-dir"} {
		if !strings.Contains(s, want) {
			t.Errorf("expected %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "READ ") || strings.Contains(s, "LISTED ") {
		t.Errorf("a console read something it must not:\n%s", s)
	}
}

func victimPID(t *testing.T, p *console.Process) int {
	t.Helper()
	pid := p.Pid()
	if pid <= 0 {
		t.Fatal("no pid")
	}
	return pid
}

func TestClosingAConsoleEndsEverythingItStartedAndFreesItsUser(t *testing.T) {
	iso, err := console.NewIsolation(30100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := iso.Check(); err != nil {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		t.Fatal(err)
	}
	// A background job in a new session escapes the console's process group.
	script := `setsid sleep 600 >/dev/null 2>&1 &
	echo "STRAY=$!"
	echo "stray in /tmp" > /tmp/leaseway-test-stray-$$
	echo READY; sleep 600`
	p, out := startAs(t, iso, shellEngine{script: script})
	s := out.waitFor(t, "READY")
	var stray int
	if _, err := fmt.Sscanf(s[strings.Index(s, "STRAY="):], "STRAY=%d", &stray); err != nil || stray == 0 {
		t.Fatalf("the background job never started: %q", s)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", stray)); err != nil {
		t.Fatalf("the background job %d is not running before close: %v", stray, err)
	}
	dir := p.Dir()
	if _, err := console.StartWith(iso, shellEngine{script: "true"}, console.Spec{}); err != console.ErrNoUser {
		t.Fatalf("a one-user pool started a second console: %v", err)
	}

	p.Close()

	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the console directory is still there: %v", err)
	}
	if st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", stray)); err == nil && !strings.Contains(string(st), "State:\tZ") {
		t.Errorf("the background job %d survived the console:\n%s", stray, st)
	}
	if left, _ := exec.Command("sh", "-c", "ls /tmp | grep -c '^leaseway-test-stray' || true").Output(); strings.TrimSpace(string(left)) != "0" {
		t.Errorf("a file the console left in /tmp is still there")
	}
	// The user is free again.
	p2, err := console.StartWith(iso, shellEngine{script: "sleep 60"}, console.Spec{})
	if err != nil {
		t.Fatalf("the user was not freed: %v", err)
	}
	p2.Close()
}

func TestCheckFailsWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("this checks the refusal for a user that is not root")
	}
	iso, _ := console.NewIsolation(30000, 2)
	if err := iso.Check(); err == nil {
		t.Error("Check passed for a server that is not root")
	}
}

func TestOneConsoleCannotMoveAnothersDirectoryEvenInATempDirWithoutTheStickyBit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("console user isolation is tested as root, in a container")
	}
	tmp, err := os.MkdirTemp("", "leaseway-tmp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	if err := os.Chmod(tmp, 0o777); err != nil { // as a mounted volume often is
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	iso := needRoot(t) // Check sets the sticky bit
	if fi, err := os.Stat(tmp); err != nil || fi.Mode()&os.ModeSticky == 0 {
		t.Fatalf("the temporary directory is not sticky after the check: %v %v", fi, err)
	}
	victim, _ := startAs(t, iso, shellEngine{script: `sleep 60`})
	dir := victim.Dir()
	script := fmt.Sprintf(`mv %[1]q %[1]q.moved 2>/dev/null && echo MOVED || echo MOVE-DENIED
	rm -rf %[1]q 2>/dev/null; [ -d %[1]q ] && echo STILL-THERE || echo REMOVED
	echo END`, dir)
	_, out := startAs(t, iso, shellEngine{script: script})
	s := out.waitFor(t, "END")
	if !strings.Contains(s, "MOVE-DENIED") || !strings.Contains(s, "STILL-THERE") || strings.Contains(s, "MOVED\r") {
		t.Errorf("a console could move or remove another's directory:\n%s", s)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("the victim's directory is gone: %v", err)
	}
}

func TestTheCAFileIsCopiedIntoTheConsoleSoNoMountHasToBeReadable(t *testing.T) {
	iso := needRoot(t)
	// Root-only, as a mounted secret is: a console cannot read it by path.
	ca := t.TempDir() + "/ca.crt"
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nTHE-CA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, out := startSpec(t, iso, shellEngine{script: `echo "CAPATH=$CAFILE"; cat "$CAFILE" 2>&1; cat ` + ca + ` >/dev/null 2>&1 && echo ORIGINAL-READABLE || echo ORIGINAL-DENIED; echo END`},
		console.Spec{TLS: console.TLS{Enabled: true, CAFile: ca}})
	s := out.waitFor(t, "END")
	if !strings.Contains(s, "THE-CA") {
		t.Errorf("the console could not read the CA it was given:\n%s", s)
	}
	if !strings.Contains(s, "CAPATH="+p.Dir()+"/") || strings.Contains(s, "CAPATH="+ca) {
		t.Errorf("the CA path was not moved into the console's directory:\n%s", s)
	}
	if !strings.Contains(s, "ORIGINAL-DENIED") {
		t.Errorf("the console could read the original file:\n%s", s)
	}
}
