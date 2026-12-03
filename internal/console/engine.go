package console

import (
	"encoding/json"
	"github.com/digitalis-io/leaseway/internal/certs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/digitalis-io/leaseway/internal/logging"
)

// Names of the databases Leaseway can open a console for.
const (
	EngineCassandra  = "cassandra"
	EnginePostgres   = "postgres"
	EngineKubernetes = "kubernetes"
)

// ValidEngine reports whether name is an engine Leaseway knows.
func ValidEngine(name string) bool {
	return name == EngineCassandra || name == EnginePostgres || name == EngineKubernetes
}

// IsDatabase reports whether the engine is a database, whose credentials come
// from a database secrets mount.
func IsDatabase(engine string) bool { return engine == EngineCassandra || engine == EnginePostgres }

// DefaultPort is the port an engine listens on unless told otherwise.
func DefaultPort(engine string) int {
	switch engine {
	case EnginePostgres:
		return 5432
	case EngineKubernetes:
		return 6443
	}
	return 9042
}

var databaseName = regexp.MustCompile(`^[A-Za-z0-9_.$-]{1,63}$`)

// ValidDatabase reports whether n is a safe database name.
func ValidDatabase(n string) bool { return databaseName.MatchString(n) }

// Spec describes one console to start.
type Spec struct {
	Host     string
	Port     int
	Username string
	Password logging.Secret
	// Database is the database to open, for engines that need one.
	Database string
	// Namespace is the Kubernetes namespace the token belongs to.
	Namespace string
	TLS       TLS
	// Client is the certificate to present when the server asks for one.
	Client *certs.Material
	Cols   uint16
	Rows   uint16
}

// Command says how to run an engine's client program.
type Command struct {
	Path string
	Args []string
	Env  []string // engine specific; the base environment is added around it
}

// Engine knows how to run the client program of one kind of database. Prepare
// writes any files the client needs into dir, which is private to the console
// and removed when it ends, and returns how to run it. Credentials go in the
// environment, never in the arguments.
type Engine interface {
	Prepare(spec Spec, dir string) (Command, error)
}

// Engines maps an engine name to its implementation.
type Engines map[string]Engine

// Cassandra runs cqlai.
type Cassandra struct{ Binary string }

func (c Cassandra) Prepare(spec Spec, dir string) (Command, error) {
	tls := spec.TLS
	var certPath, keyPath string
	if spec.Client.Present() {
		certPath, keyPath = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
		if err := os.WriteFile(certPath, []byte(spec.Client.Cert), 0o600); err != nil {
			return Command{}, err
		}
		if err := os.WriteFile(keyPath, []byte(spec.Client.Key.Reveal()), 0o600); err != nil {
			return Command{}, err
		}
		if spec.Client.CA != "" {
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, []byte(spec.Client.CA), 0o600); err != nil {
				return Command{}, err
			}
			tls.CAFile = ca
		}
	}
	cfg := filepath.Join(dir, "cqlai.json")
	if err := os.WriteFile(cfg, cassandraSettings(tls, certPath, keyPath), 0o600); err != nil {
		return Command{}, err
	}
	return Command{Path: c.Binary, Env: []string{
		"CQLAI_CONFIG_FILE=" + cfg,
		"CQLAI_HOST=" + spec.Host,
		"CQLAI_PORT=" + strconv.Itoa(spec.Port),
		"CQLAI_USERNAME=" + spec.Username,
		// Always set: without it cqlai stops at a password prompt.
		"CQLAI_PASSWORD=" + spec.Password.Reveal(),
	}}, nil
}

// cassandraSettings is the per-console cqlai.json. It holds TLS options and the
// paths of the certificate files, never credentials or the key itself.
func cassandraSettings(t TLS, certPath, keyPath string) []byte {
	if !t.Enabled {
		return []byte("{}\n")
	}
	ssl := map[string]any{"enabled": true}
	if certPath != "" {
		ssl["certPath"], ssl["keyPath"] = certPath, keyPath
	}
	if t.CAFile != "" {
		ssl["caPath"] = t.CAFile
	}
	if t.SkipVerify {
		ssl["insecureSkipVerify"] = true
	}
	b, _ := json.Marshal(map[string]any{"ssl": ssl})
	return append(b, '\n')
}

// Postgres runs psql.
type Postgres struct{ Binary string }

func (p Postgres) Prepare(spec Spec, _ string) (Command, error) {
	db := spec.Database
	if db == "" {
		db = "postgres"
	}
	mode := "disable"
	root := ""
	if spec.TLS.Enabled {
		if spec.TLS.SkipVerify {
			mode = "require" // encrypted, but the server certificate is not checked
		} else {
			mode = "verify-full"
			root = "system" // libpq 16 and later: use the system certificates unless a CA is given
			if spec.TLS.CAFile != "" {
				root = spec.TLS.CAFile
			}
		}
	}
	env := []string{
		"PGHOST=" + spec.Host,
		"PGPORT=" + strconv.Itoa(spec.Port),
		"PGUSER=" + spec.Username,
		"PGPASSWORD=" + spec.Password.Reveal(),
		"PGDATABASE=" + db,
		"PGSSLMODE=" + mode,
		"PGCONNECT_TIMEOUT=10",
		"PGAPPNAME=leaseway",
	}
	if root != "" {
		env = append(env, "PGSSLROOTCERT="+root)
	}
	// -w: never stop at a password prompt.
	return Command{Path: p.Binary, Args: []string{"-w"}, Env: env}, nil
}

// Kubernetes runs a shell with kubectl and k9s pointed at the cluster. Username
// is the service account and Password its token.
type Kubernetes struct{ Shell string }

func (k Kubernetes) Prepare(spec Spec, dir string) (Command, error) {
	cluster := map[string]any{"server": "https://" + net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))}
	switch {
	case spec.TLS.SkipVerify:
		cluster["insecure-skip-tls-verify"] = true
	case spec.TLS.CAData != "":
		ca := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(ca, []byte(spec.TLS.CAData), 0o600); err != nil {
			return Command{}, err
		}
		cluster["certificate-authority"] = ca
	case spec.TLS.CAFile != "":
		cluster["certificate-authority"] = spec.TLS.CAFile
	}
	user := spec.Username
	if user == "" {
		user = "leaseway"
	}
	cfg := map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"current-context": "leaseway",
		"clusters":        []any{map[string]any{"name": "leaseway", "cluster": cluster}},
		"users":           []any{map[string]any{"name": user, "user": map[string]any{"token": spec.Password.Reveal()}}},
		"contexts": []any{map[string]any{"name": "leaseway", "context": map[string]any{
			"cluster": "leaseway", "user": user, "namespace": spec.Namespace,
		}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return Command{}, err
	}
	path := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return Command{}, err
	}
	return Command{Path: k.Shell, Env: []string{
		"KUBECONFIG=" + path,
		"PS1=" + spec.Namespace + " $ ",
	}}, nil
}
