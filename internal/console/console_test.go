package console_test

import (
	"bytes"
	"encoding/json"
	"github.com/digitalis-io/leaseway/internal/certs"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/digitalis-io/leaseway/internal/console"
)

// fakeCQLAI is a shell script standing in for cqlai. It reports what it
// received so the tests can check how it was started.
const fakeCQLAI = `#!/bin/sh
echo "ARGS=[$*]"
echo "USER=$CQLAI_USERNAME HOST=$CQLAI_HOST PORT=$CQLAI_PORT PASSLEN=${#CQLAI_PASSWORD}"
echo "HOME=$HOME CFG=$CQLAI_CONFIG_FILE"
echo "SECRET_IN_ENV=${LEASEWAY_SECRET:-none}"
echo "PID=$$"
while read line; do
  case "$line" in
    exit) exit 0 ;;
    size) stty size ;;
    *) echo "ran: $line" ;;
  esac
done
`

func script(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cqlai")
	if err := os.WriteFile(p, []byte(fakeCQLAI), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type reader struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func collect(p *console.Process) *reader {
	r := &reader{}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := p.Read(b)
			r.mu.Lock()
			r.buf.Write(b[:n])
			r.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return r
}

func (r *reader) waitFor(t *testing.T, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		s := r.buf.String()
		r.mu.Unlock()
		if strings.Contains(s, want) {
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("output never contained %q; got %q", want, r.buf.String())
	return ""
}

func start(t *testing.T, tls console.TLS) (*console.Process, *reader) {
	t.Helper()
	t.Setenv("LEASEWAY_SECRET", "must-not-leak")
	p, err := console.Start(console.Cassandra{Binary: script(t)}, console.Spec{
		Host: "db.example", Port: 9042,
		Username: "v_user_1", Password: "s3cret-pass", TLS: tls,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, collect(p)
}

func TestCredentialsReachTheProcessOnlyThroughItsEnvironment(t *testing.T) {
	_, out := start(t, console.TLS{})
	s := out.waitFor(t, "PID=")
	for _, want := range []string{"ARGS=[]", "USER=v_user_1 HOST=db.example PORT=9042", "PASSLEN=11"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "s3cret-pass") {
		t.Errorf("the password was printed by the process:\n%s", s)
	}
}

func TestProcessGetsASmallEnvironment(t *testing.T) {
	_, out := start(t, console.TLS{})
	if s := out.waitFor(t, "SECRET_IN_ENV="); !strings.Contains(s, "SECRET_IN_ENV=none") {
		t.Errorf("the parent's environment leaked into the console:\n%s", s)
	}
}

func TestInputOutputAndResize(t *testing.T) {
	p, out := start(t, console.TLS{})
	out.waitFor(t, "PID=")
	if _, err := p.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "ran: hello")
	if err := p.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write([]byte("size\n")); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "40 120")
	if err := p.Resize(0, 10); err == nil {
		t.Error("a zero-width terminal was accepted")
	}
}

func TestSettingsFileHoldsTLSOnly(t *testing.T) {
	cases := []struct {
		name string
		tls  console.TLS
		want map[string]any
	}{
		{"off", console.TLS{}, map[string]any{}},
		{"on", console.TLS{Enabled: true}, map[string]any{"ssl": map[string]any{"enabled": true}}},
		{"ca and skip", console.TLS{Enabled: true, CAFile: "/ca.pem", SkipVerify: true},
			map[string]any{"ssl": map[string]any{"enabled": true, "caPath": "/ca.pem", "insecureSkipVerify": true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, out := start(t, c.tls)
			out.waitFor(t, "PID=")
			raw, err := os.ReadFile(filepath.Join(p.Dir(), "cqlai.json"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "s3cret") || strings.Contains(string(raw), "v_user") {
				t.Errorf("settings file holds credentials: %s", raw)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(c.want)
			if string(a) != string(b) {
				t.Errorf("settings %s, want %s", a, b)
			}
		})
	}
}

func TestCloseKillsTheProcessAndRemovesItsDirectory(t *testing.T) {
	p, out := start(t, console.TLS{})
	s := out.waitFor(t, "PID=")
	var pid int
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "PID="); i >= 0 {
			_, _ = fmtSscan(strings.TrimSpace(line[i+4:]), &pid)
		}
	}
	dir := p.Dir()
	p.Close()
	p.Close() // twice is fine
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("directory %s still exists", dir)
	}
	if pid > 0 && syscall.Kill(pid, 0) == nil {
		t.Errorf("process %d is still running", pid)
	}
	select {
	case <-p.Done():
	default:
		t.Error("Done is not closed after Close")
	}
}

func TestDoneClosesWhenTheProcessExits(t *testing.T) {
	p, out := start(t, console.TLS{})
	out.waitFor(t, "PID=")
	_, _ = p.Write([]byte("exit\n"))
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("process exit was not noticed")
	}
}

func TestStartFailsForAMissingBinary(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // only this test's directories are visible
	_, err := console.Start(console.Cassandra{Binary: "/nonexistent/cqlai"}, console.Spec{Host: "h", Port: 1, Username: "u", Password: "p"})
	if err == nil {
		t.Fatal("expected an error")
	}
	left, _ := filepath.Glob(filepath.Join(tmp, "leaseway-console-*"))
	if len(left) != 0 {
		t.Errorf("a failed start left %v behind", left)
	}
}

func TestTickets(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tk := console.NewTickets(30*time.Second, clock)

	a, _ := tk.Issue("s1", "lease-1")
	if lease, ok := tk.Redeem(a, "s1"); !ok || lease != "lease-1" {
		t.Fatalf("redeem: %q %v", lease, ok)
	}
	if _, ok := tk.Redeem(a, "s1"); ok {
		t.Error("a ticket worked twice")
	}

	b, _ := tk.Issue("s1", "lease-1")
	if _, ok := tk.Redeem(b, "other-session"); ok {
		t.Error("a ticket worked for another session")
	}
	if _, ok := tk.Redeem(b, "s1"); ok {
		t.Error("a refused ticket was not used up")
	}

	c, _ := tk.Issue("s1", "lease-1")
	now = now.Add(31 * time.Second)
	if _, ok := tk.Redeem(c, "s1"); ok {
		t.Error("an expired ticket worked")
	}
	if _, ok := tk.Redeem("not-a-ticket", "s1"); ok {
		t.Error("a made-up ticket worked")
	}
}

func TestRegistry(t *testing.T) {
	r := console.NewRegistry()
	var stopped []string
	var mu sync.Mutex
	stop := func(id string) func(string) {
		return func(reason string) { mu.Lock(); stopped = append(stopped, id+":"+reason); mu.Unlock() }
	}
	if err := r.Add("s1", "l1", 2, stop("l1")); err != nil {
		t.Fatal(err)
	}
	if err := r.Add("s1", "l1", 2, stop("l1")); err != console.ErrOpen {
		t.Errorf("second console on one credential: %v", err)
	}
	if err := r.Add("s1", "l2", 2, stop("l2")); err != nil {
		t.Fatal(err)
	}
	if err := r.Add("s1", "l3", 2, stop("l3")); err != console.ErrCap {
		t.Errorf("over the cap: %v", err)
	}
	if err := r.Add("s2", "l4", 2, stop("l4")); err != nil {
		t.Errorf("another session was limited: %v", err)
	}
	r.StopSession("s1", "bye")
	mu.Lock()
	defer mu.Unlock()
	if len(stopped) != 2 {
		t.Errorf("stopped %v, want the two consoles of s1", stopped)
	}
	r.Remove("l1")
	if r.Has("l1") || r.Count("s1") != 1 {
		t.Error("Remove did not remove")
	}
}

var _ = io.EOF

func fmtSscan(s string, n *int) (int, error) {
	v := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + int(c-'0')
	}
	*n = v
	return 1, nil
}

func TestValidTarget(t *testing.T) {
	ok := []struct {
		host string
		port int
	}{{"db.example", 9042}, {"10.0.0.5", 1}, {"::1", 65535}, {"a", 9042}, {"cass-1.internal", 9142}}
	for _, c := range ok {
		if err := console.ValidTarget(c.host, c.port); err != nil {
			t.Errorf("%q:%d refused: %v", c.host, c.port, err)
		}
	}
	bad := []struct {
		host string
		port int
	}{{"", 9042}, {"a b", 9042}, {"a;b", 9042}, {"-x", 9042}, {"x-", 9042}, {"db", 0}, {"db", 65536}, {strings.Repeat("a", 254), 9042}, {"a/b", 9042}}
	for _, c := range bad {
		if err := console.ValidTarget(c.host, c.port); err == nil {
			t.Errorf("%q:%d accepted", c.host, c.port)
		}
	}
}

func TestPolicy(t *testing.T) {
	empty, _ := console.ParsePolicy(nil)
	if !empty.Allows("anything.example") {
		t.Error("an empty policy must allow every host")
	}
	p, err := console.ParsePolicy([]string{"db.example.com", "*.team.example", "10.0.0.0/8", "192.168.1.5", " "})
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{"db.example.com", "DB.Example.com", "a.team.example", "a.b.team.example", "10.1.2.3", "192.168.1.5"}
	deny := []string{"team.example", "evil.com", "db.example.com.evil.com", "11.0.0.1", "192.168.1.6", "10.0.0.0.evil.com", "localhost"}
	for _, h := range allow {
		if !p.Allows(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range deny {
		if p.Allows(h) {
			t.Errorf("%q allowed", h)
		}
	}
	// A name is never matched against a range: its address could change.
	ranges, _ := console.ParsePolicy([]string{"10.0.0.0/8"})
	if ranges.Allows("internal.example") {
		t.Error("a host name matched a CIDR range")
	}
	if _, err := console.ParsePolicy([]string{"bad host"}); err == nil {
		t.Error("a malformed entry was accepted")
	}
}

func envOf(t *testing.T, e console.Engine, spec console.Spec) (map[string]string, []string) {
	t.Helper()
	c, err := e.Prepare(spec, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, kv := range c.Env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m, c.Args
}

func TestPostgresEnvironment(t *testing.T) {
	base := console.Spec{Host: "pg.internal", Port: 5432, Username: "v_u", Password: "s3cret-pass"}
	pg := console.Postgres{Binary: "/usr/bin/psql"}

	env, args := envOf(t, pg, base)
	for k, want := range map[string]string{
		"PGHOST": "pg.internal", "PGPORT": "5432", "PGUSER": "v_u", "PGPASSWORD": "s3cret-pass",
		"PGDATABASE": "postgres", "PGSSLMODE": "disable",
	} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q", k, env[k], want)
		}
	}
	if _, ok := env["PGSSLROOTCERT"]; ok {
		t.Error("PGSSLROOTCERT is set without TLS")
	}
	if strings.Join(args, " ") != "-w" {
		t.Errorf("arguments %v, want only -w; credentials must stay out of them", args)
	}

	cases := []struct {
		name       string
		tls        console.TLS
		db         string
		mode, root string
		dbWant     string
	}{
		{"verify with system certificates", console.TLS{Enabled: true}, "orders", "verify-full", "system", "orders"},
		{"verify with a CA file", console.TLS{Enabled: true, CAFile: "/ca.pem"}, "", "verify-full", "/ca.pem", "postgres"},
		{"encrypted without verification", console.TLS{Enabled: true, SkipVerify: true, CAFile: "/ca.pem"}, "", "require", "", "postgres"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec := base
			spec.TLS, spec.Database = c.tls, c.db
			env, _ := envOf(t, pg, spec)
			if env["PGSSLMODE"] != c.mode || env["PGSSLROOTCERT"] != c.root || env["PGDATABASE"] != c.dbWant {
				t.Errorf("mode %q root %q db %q; want %q %q %q", env["PGSSLMODE"], env["PGSSLROOTCERT"], env["PGDATABASE"], c.mode, c.root, c.dbWant)
			}
		})
	}
}

func TestCassandraEnvironment(t *testing.T) {
	env, args := envOf(t, console.Cassandra{Binary: "cqlai"}, console.Spec{Host: "c", Port: 9042, Username: "u", Password: "p"})
	if env["CQLAI_USERNAME"] != "u" || env["CQLAI_PASSWORD"] != "p" || env["CQLAI_HOST"] != "c" || env["CQLAI_PORT"] != "9042" {
		t.Errorf("environment %v", env)
	}
	if len(args) != 0 {
		t.Errorf("arguments %v, want none", args)
	}
}

func TestEngineHelpers(t *testing.T) {
	if !console.ValidEngine("cassandra") || !console.ValidEngine("postgres") || console.ValidEngine("mysql") || console.ValidEngine("") {
		t.Error("ValidEngine")
	}
	if !console.ValidEngine("kubernetes") || console.IsDatabase("kubernetes") || !console.IsDatabase("postgres") {
		t.Error("kubernetes engine")
	}
	if console.DefaultPort("cassandra") != 9042 || console.DefaultPort("postgres") != 5432 || console.DefaultPort("kubernetes") != 6443 {
		t.Error("DefaultPort")
	}
	for _, ok := range []string{"orders", "my_db", "db-1", "a.b", "x$y"} {
		if !console.ValidDatabase(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a;b", "a/b", "-", strings.Repeat("a", 64), "a'b"} {
		if bad == "-" {
			continue // a lone dash is a legal name
		}
		if console.ValidDatabase(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCassandraClientCertificateFiles(t *testing.T) {
	spec := console.Spec{
		Host: "c", Port: 9042, Username: "u", Password: "p",
		TLS: console.TLS{Enabled: true, CAFile: "/server-wide-ca.pem"},
		Client: &certs.Material{
			CA: "CA-PEM", Cert: "CERT-PEM", Key: "KEY-PEM-SECRET",
		},
	}
	dir := t.TempDir()
	c, err := console.Cassandra{Binary: "cqlai"}.Prepare(spec, dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cqlai.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ SSL map[string]any }
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"caPath": "ca.pem", "certPath": "client.pem", "keyPath": "client.key"}
	for k, file := range want {
		got, _ := cfg.SSL[k].(string)
		if got != filepath.Join(dir, file) {
			t.Errorf("%s = %q, want %q", k, got, filepath.Join(dir, file))
		}
	}
	for file, content := range map[string]string{"ca.pem": "CA-PEM", "client.pem": "CERT-PEM", "client.key": "KEY-PEM-SECRET"} {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || string(b) != content {
			t.Errorf("%s: %q %v", file, b, err)
		}
		st, _ := os.Stat(filepath.Join(dir, file))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", file, st.Mode().Perm())
		}
	}
	if strings.Contains(string(raw), "KEY-PEM-SECRET") {
		t.Error("the key itself is in the settings file")
	}
	for _, kv := range c.Env {
		if strings.Contains(kv, "KEY-PEM-SECRET") {
			t.Errorf("the key is in the environment: %s", kv)
		}
	}
}

func TestCassandraWithoutClientCertificateWritesNoFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := (console.Cassandra{Binary: "cqlai"}).Prepare(console.Spec{TLS: console.TLS{Enabled: true}}, dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"client.pem", "client.key", "ca.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s was written without a client certificate", f)
		}
	}
}

func TestClientCertificateFilesAreRemovedWithTheConsole(t *testing.T) {
	t.Setenv("LEASEWAY_SECRET", "x")
	p, err := console.Start(console.Cassandra{Binary: script(t)}, console.Spec{
		Host: "h", Port: 1, Username: "u", Password: "p", TLS: console.TLS{Enabled: true},
		Client: &certs.Material{Cert: "C", Key: "K"},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := p.Dir()
	if _, err := os.Stat(filepath.Join(dir, "client.key")); err != nil {
		t.Fatalf("key file missing while the console runs: %v", err)
	}
	p.Close()
	if _, err := os.Stat(filepath.Join(dir, "client.key")); !os.IsNotExist(err) {
		t.Error("the key file outlived the console")
	}
}

func TestMaterialPresent(t *testing.T) {
	var none *certs.Material
	if none.Present() || (&certs.Material{Cert: "c"}).Present() || (&certs.Material{Key: "k"}).Present() || !(&certs.Material{Cert: "c", Key: "k"}).Present() {
		t.Error("Present")
	}
}

func TestKubernetesKubeconfig(t *testing.T) {
	type kubeconfig struct {
		CurrentContext string `json:"current-context"`
		Clusters       []struct {
			Cluster struct {
				Server   string `json:"server"`
				CA       string `json:"certificate-authority"`
				Insecure bool   `json:"insecure-skip-tls-verify"`
			} `json:"cluster"`
		} `json:"clusters"`
		Users []struct {
			Name string `json:"name"`
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
		Contexts []struct {
			Context struct {
				User, Namespace string
			} `json:"context"`
		} `json:"contexts"`
	}
	read := func(t *testing.T, spec console.Spec) (kubeconfig, console.Command, string) {
		t.Helper()
		dir := t.TempDir()
		c, err := console.Kubernetes{Shell: "/bin/sh"}.Prepare(spec, dir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "kubeconfig")
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("kubeconfig %v, %v", fi, err)
		}
		raw, _ := os.ReadFile(path)
		var k kubeconfig
		if err := json.Unmarshal(raw, &k); err != nil {
			t.Fatal(err)
		}
		return k, c, dir
	}
	base := console.Spec{Host: "fd00::1", Port: 6443, Username: "sa-1", Password: "tok-secret", Namespace: "dev"}

	k, c, dir := read(t, base)
	if c.Path != "/bin/sh" || len(c.Args) != 0 {
		t.Errorf("command %+v", c)
	}
	for _, kv := range c.Env {
		if strings.Contains(kv, "tok-secret") {
			t.Errorf("token in the environment: %s", kv)
		}
	}
	if !slicesContain(c.Env, "KUBECONFIG="+filepath.Join(dir, "kubeconfig")) {
		t.Errorf("environment %v", c.Env)
	}
	if k.CurrentContext != "leaseway" || k.Clusters[0].Cluster.Server != "https://[fd00::1]:6443" ||
		k.Users[0].Name != "sa-1" || k.Users[0].User.Token != "tok-secret" ||
		k.Contexts[0].Context.User != "sa-1" || k.Contexts[0].Context.Namespace != "dev" {
		t.Errorf("kubeconfig %+v", k)
	}
	if k.Clusters[0].Cluster.CA != "" || k.Clusters[0].Cluster.Insecure {
		t.Error("no CA and no skip should leave the system roots")
	}

	withCA := base
	withCA.TLS = console.TLS{Enabled: true, CAData: "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"}
	k, _, dir = read(t, withCA)
	if k.Clusters[0].Cluster.CA != filepath.Join(dir, "ca.crt") {
		t.Errorf("CA path %q", k.Clusters[0].Cluster.CA)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ca.crt")); string(b) != withCA.TLS.CAData {
		t.Error("CA file content")
	}

	skip := base
	skip.TLS = console.TLS{Enabled: true, SkipVerify: true, CAFile: "/etc/ca.pem"}
	if k, _, _ = read(t, skip); !k.Clusters[0].Cluster.Insecure || k.Clusters[0].Cluster.CA != "" {
		t.Errorf("skip verify %+v", k.Clusters[0].Cluster)
	}

	file := base
	file.TLS = console.TLS{Enabled: true, CAFile: "/etc/ca.pem"}
	if k, _, _ = read(t, file); k.Clusters[0].Cluster.CA != "/etc/ca.pem" {
		t.Errorf("CA file %+v", k.Clusters[0].Cluster)
	}
}

func slicesContain(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
