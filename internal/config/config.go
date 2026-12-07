// Package config reads settings from flags and environment variables.
// A flag overrides the matching environment variable.
package config

import (
	"errors"
	"flag"
	"fmt"
	"github.com/digitalis-io/leaseway/internal/certs"
	"github.com/digitalis-io/leaseway/internal/cluster"
	"github.com/digitalis-io/leaseway/internal/console"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Listen   string
	TLSCert  string
	TLSKey   string
	LogLevel string

	VaultAddr   string
	SessionIdle time.Duration
	SessionMax  time.Duration

	// AuthMounts, when set, replaces discovery of the sign-in methods.
	AuthMounts []AuthMount
	// PublicURL is where the browser reaches Leaseway. The OIDC redirect
	// address is PublicURL + "/oidc/callback".
	PublicURL string
	OIDCRole  string

	// AllowInsecureListen lets Leaseway bind a non-loopback address without
	// TLS, for use behind a proxy that terminates TLS or on a closed network.
	AllowInsecureListen bool

	// The database the console connects to.
	// CQLHost is optional. Empty means use what Vault says or ask the user.
	CQLHost string
	CQLPort int
	// CQLAllowedHosts limits which hosts a user may type: names, "*.suffix"
	// patterns or CIDR ranges. Empty allows any.
	CQLAllowedHosts []string
	CQLTLS          bool
	CQLCAFile       string
	CQLSkipVerify   bool
	// CQLDisallowSkipVerify stops users choosing to skip the certificate check.
	CQLDisallowSkipVerify bool
	// CQLClientCert and CQLClientKey are the client certificate files of the
	// single-cluster flags, for servers that require mutual TLS.
	CQLClientCert string
	CQLClientKey  string
	// AllowCertUpload lets users supply a client certificate and key in the page.
	AllowCertUpload bool
	CQLAIPath       string
	PSQLPath        string
	KubeShell       string
	// ConsoleUIDBase, when set, runs every console as its own user taken from
	// ConsoleUIDCount ids starting here. It needs root with a few capabilities.
	ConsoleUIDBase  int
	ConsoleUIDCount int
	// KubeAllowSharedUID lets Kubernetes consoles run as the server's own
	// user. A console is a shell, so this lets one user read another's files.
	KubeAllowSharedUID bool
	MaxConsoles        int // per session
	ConsoleIdle        time.Duration

	// Clusters are the named places a console can connect to: the ones in
	// -clusters-file plus, when -cql-host is set, one called "default".
	Clusters []cluster.Profile
}

// SecureCookies reports whether cookies get the Secure attribute: when the
// page is reached over HTTPS, directly or through a proxy.
func (c Config) SecureCookies() bool {
	return c.TLSEnabled() || strings.HasPrefix(c.PublicURL, "https://")
}

// AuthMount names a Vault auth mount and its type.
type AuthMount struct {
	Type string
	Path string
}

// TLSEnabled reports whether the server terminates TLS itself.
func (c Config) TLSEnabled() bool { return c.TLSCert != "" }

// Load parses args and the environment. getenv is injected so tests need no
// process-wide state.
func Load(args []string, getenv func(string) string) (Config, error) {
	env := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	envDur := func(key string, def time.Duration) (time.Duration, error) {
		v := getenv(key)
		if v == "" {
			return def, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
		return d, nil
	}
	idle, err := envDur("LEASEWAY_SESSION_IDLE", 30*time.Minute)
	if err != nil {
		return Config{}, err
	}
	max, err := envDur("LEASEWAY_SESSION_MAX", 8*time.Hour)
	if err != nil {
		return Config{}, err
	}
	vaultDefault := env("LEASEWAY_VAULT_ADDR", env("BAO_ADDR", env("VAULT_ADDR", "http://127.0.0.1:8200")))

	var c Config
	fs := flag.NewFlagSet("leaseway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.Listen, "listen", env("LEASEWAY_LISTEN", "127.0.0.1:8080"), "address to listen on")
	fs.StringVar(&c.TLSCert, "tls-cert", env("LEASEWAY_TLS_CERT", ""), "TLS certificate file")
	fs.StringVar(&c.TLSKey, "tls-key", env("LEASEWAY_TLS_KEY", ""), "TLS private key file")
	fs.StringVar(&c.LogLevel, "log-level", env("LEASEWAY_LOG_LEVEL", "info"), "debug, info, warn or error")
	fs.StringVar(&c.VaultAddr, "vault-addr", vaultDefault, "OpenBao or Vault address")
	envBool := func(key string) bool {
		switch strings.ToLower(getenv(key)) {
		case "1", "true", "yes":
			return true
		}
		return false
	}
	envInt := func(key string, def int) (int, error) {
		v := getenv(key)
		if v == "" {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
		return n, nil
	}
	cqlPort, err := envInt("LEASEWAY_CQL_PORT", 9042)
	if err != nil {
		return Config{}, err
	}
	consoleIdle, err := envDur("LEASEWAY_CONSOLE_IDLE", 15*time.Minute)
	if err != nil {
		return Config{}, err
	}
	maxConsoles, err := envInt("LEASEWAY_MAX_CONSOLES", 5)
	if err != nil {
		return Config{}, err
	}
	fs.BoolVar(&c.AllowInsecureListen, "allow-insecure-listen", envBool("LEASEWAY_ALLOW_INSECURE_LISTEN"),
		"allow a non-loopback address without TLS (behind a TLS proxy or on a closed network)")
	fs.StringVar(&c.CQLHost, "cql-host", env("LEASEWAY_CQL_HOST", ""), "Cassandra host for every console; empty reads it from Vault or asks the user")
	allowed := fs.String("cql-allowed-hosts", env("LEASEWAY_CQL_ALLOWED_HOSTS", ""), "hosts a user may type: names, *.suffix patterns or CIDR ranges, comma separated; empty allows any")
	fs.IntVar(&c.CQLPort, "cql-port", cqlPort, "Cassandra port")
	fs.BoolVar(&c.CQLTLS, "cql-tls", envBool("LEASEWAY_CQL_TLS"), "connect to Cassandra with TLS")
	fs.StringVar(&c.CQLCAFile, "cql-ca-file", env("LEASEWAY_CQL_CA_FILE", ""), "CA certificate for the Cassandra server")
	fs.BoolVar(&c.CQLSkipVerify, "cql-insecure-skip-verify", envBool("LEASEWAY_CQL_INSECURE_SKIP_VERIFY"), "do not verify the Cassandra certificate (not for production)")
	fs.BoolVar(&c.CQLDisallowSkipVerify, "cql-disallow-skip-verify", envBool("LEASEWAY_CQL_DISALLOW_SKIP_VERIFY"), "stop users choosing to skip the Cassandra certificate check")
	fs.StringVar(&c.CQLClientCert, "cql-client-cert", env("LEASEWAY_CQL_CLIENT_CERT", ""), "client certificate file for the -cql-host cluster (mutual TLS)")
	fs.StringVar(&c.CQLClientKey, "cql-client-key", env("LEASEWAY_CQL_CLIENT_KEY", ""), "client key file for the -cql-host cluster")
	fs.BoolVar(&c.AllowCertUpload, "allow-cert-upload", envBool("LEASEWAY_ALLOW_CERT_UPLOAD"), "let users supply a client certificate and key in the page (the key passes through the browser)")
	fs.StringVar(&c.CQLAIPath, "cqlai-path", env("LEASEWAY_CQLAI_PATH", "cqlai"), "cqlai binary")
	fs.StringVar(&c.PSQLPath, "psql-path", env("LEASEWAY_PSQL_PATH", "psql"), "psql binary, for PostgreSQL consoles")
	fs.StringVar(&c.KubeShell, "kube-shell", env("LEASEWAY_KUBE_SHELL", "/bin/sh"), "shell for Kubernetes consoles; kubectl and k9s must be on /usr/local/bin, /usr/bin or /bin")
	uidBase, err := envInt("LEASEWAY_CONSOLE_UID_BASE", 0)
	if err != nil {
		return Config{}, err
	}
	uidCount, err := envInt("LEASEWAY_CONSOLE_UID_COUNT", 1000)
	if err != nil {
		return Config{}, err
	}
	fs.IntVar(&c.ConsoleUIDBase, "console-uid-base", uidBase, "run each console as its own user, with ids from this one up; needs root with the SETUID, SETGID, CHOWN and KILL capabilities; 0 turns it off")
	fs.IntVar(&c.ConsoleUIDCount, "console-uid-count", uidCount, "how many console users there are, and so how many consoles can be open at once")
	fs.BoolVar(&c.KubeAllowSharedUID, "kube-allow-shared-uid", envBool("LEASEWAY_KUBE_ALLOW_SHARED_UID"),
		"UNSAFE: run Kubernetes consoles as the server's own user, so one user can read another's token; for development only")
	fs.IntVar(&c.MaxConsoles, "max-consoles", maxConsoles, "open consoles allowed per session")
	fs.DurationVar(&c.ConsoleIdle, "console-idle", consoleIdle, "close a console after this long without typing; 0 turns it off")
	clustersFile := fs.String("clusters-file", env("LEASEWAY_CLUSTERS_FILE", ""), "YAML file naming the clusters a console can connect to")
	authMounts := fs.String("auth-mounts", env("LEASEWAY_AUTH_MOUNTS", ""),
		"sign-in methods as type or type:path, comma separated (userpass, ldap, oidc); empty discovers them from Vault")
	fs.StringVar(&c.PublicURL, "public-url", env("LEASEWAY_PUBLIC_URL", ""), "address the browser uses to reach Leaseway; needed for OIDC")
	fs.StringVar(&c.OIDCRole, "oidc-role", env("LEASEWAY_OIDC_ROLE", ""), "OIDC role to sign in with; empty uses the mount's default role")
	fs.DurationVar(&c.SessionIdle, "session-idle", idle, "end a session after this long without use")
	fs.DurationVar(&c.SessionMax, "session-max", max, "end a session this long after sign-in")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	mounts, err := parseAuthMounts(*authMounts)
	if err != nil {
		return Config{}, err
	}
	c.AuthMounts = mounts
	c.Clusters, err = c.loadClusters(*clustersFile)
	if err != nil {
		return Config{}, err
	}
	for _, h := range strings.Split(*allowed, ",") {
		if h = strings.TrimSpace(h); h != "" {
			c.CQLAllowedHosts = append(c.CQLAllowedHosts, h)
		}
	}
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if c.PublicURL == "" {
		c.PublicURL = c.defaultPublicURL()
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) validate() error {
	if u, err := url.Parse(c.VaultAddr); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("vault-addr %q must be an http or https URL", c.VaultAddr)
	}
	if u, err := url.Parse(c.PublicURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("public-url %q must be an http or https address without a path", c.PublicURL)
	}
	if c.SessionIdle <= 0 || c.SessionMax <= 0 {
		return errors.New("session-idle and session-max must be positive")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls-cert and tls-key must be set together")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", c.Listen, err)
	}
	if !c.TLSEnabled() && !c.AllowInsecureListen && !isLoopback(host) {
		return fmt.Errorf("listen address %q is not loopback: set tls-cert and tls-key, bind to loopback, or pass allow-insecure-listen behind a TLS proxy", c.Listen)
	}
	if c.CQLPort < 1 || c.CQLPort > 65535 {
		return fmt.Errorf("cql-port must be between 1 and 65535 (got %d)", c.CQLPort)
	}
	if c.CQLHost != "" {
		if err := console.ValidTarget(c.CQLHost, c.CQLPort); err != nil {
			return fmt.Errorf("cql-host %q: %w", c.CQLHost, err)
		}
	}
	if _, err := console.ParsePolicy(c.CQLAllowedHosts); err != nil {
		return fmt.Errorf("cql-allowed-hosts: %w", err)
	}
	if (c.CQLClientCert != "" || c.CQLClientKey != "") && (c.CQLHost == "" || !c.CQLTLS) {
		return errors.New("cql-client-cert and cql-client-key need cql-host and cql-tls")
	}
	if (c.CQLCAFile != "" || c.CQLSkipVerify) && !c.CQLTLS {
		return errors.New("cql-ca-file and cql-insecure-skip-verify need cql-tls")
	}
	if c.PSQLPath == "" {
		return errors.New("psql-path must not be empty")
	}
	if c.CQLAIPath == "" {
		return errors.New("cqlai-path must not be empty")
	}
	if c.KubeShell == "" {
		return errors.New("kube-shell must not be empty")
	}
	if c.ConsoleUIDBase != 0 {
		if _, err := console.NewIsolation(c.ConsoleUIDBase, c.ConsoleUIDCount); err != nil {
			return fmt.Errorf("console-uid-base: %w", err)
		}
	}
	if c.ConsoleIdle < 0 {
		return errors.New("console-idle must not be negative")
	}
	if c.MaxConsoles < 1 {
		return errors.New("max-consoles must be at least 1")
	}
	return nil
}

// isLoopback is conservative: an empty host (all interfaces) and any name
// other than localhost count as non-loopback.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// defaultPublicURL guesses the address from the listen setting: fine for a
// local run, wrong behind a proxy, where public-url must be set.
func (c Config) defaultPublicURL() string {
	scheme := "http"
	if c.TLSEnabled() {
		scheme = "https"
	}
	_, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return ""
	}
	return scheme + "://localhost:" + port
}

func parseAuthMounts(v string) ([]AuthMount, error) {
	var out []AuthMount
	seen := map[string]bool{}
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		typ, path, _ := strings.Cut(item, ":")
		if path == "" {
			path = typ
		}
		path = strings.Trim(path, "/")
		switch typ {
		case "userpass", "ldap", "oidc":
		default:
			return nil, fmt.Errorf("auth-mounts: unsupported type %q (use userpass, ldap or oidc)", typ)
		}
		if !validMountPath(path) {
			return nil, fmt.Errorf("auth-mounts: invalid mount path %q", path)
		}
		if seen[path] {
			return nil, fmt.Errorf("auth-mounts: mount path %q listed twice", path)
		}
		seen[path] = true
		out = append(out, AuthMount{Type: typ, Path: path})
	}
	return out, nil
}

var mountPathRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

func validMountPath(p string) bool { return mountPathRe.MatchString(p) && !strings.Contains(p, "..") }

// loadClusters reads the clusters file and adds the cluster the -cql-* flags describe.
func (c Config) loadClusters(file string) ([]cluster.Profile, error) {
	var out []cluster.Profile
	if file != "" {
		ps, err := cluster.Load(file)
		if err != nil {
			return nil, err
		}
		out = ps
	}
	if c.CQLHost != "" {
		tls := cluster.TLS{Enabled: c.CQLTLS, CAFile: c.CQLCAFile}
		if c.CQLTLS {
			verify := !c.CQLSkipVerify
			tls.Verify = &verify
		}
		if c.CQLClientCert != "" || c.CQLClientKey != "" {
			tls.Client = &certs.Source{Kind: certs.Files, CertFile: c.CQLClientCert, KeyFile: c.CQLClientKey}
		}
		out = append(out, cluster.Profile{
			Name: "default", Engine: console.EngineCassandra,
			Address: net.JoinHostPort(c.CQLHost, strconv.Itoa(c.CQLPort)), TLS: tls,
		})
	}
	return cluster.Check(out)
}
