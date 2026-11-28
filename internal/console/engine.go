package console

import (
	"encoding/json"
	"github.com/digitalis-io/leaseway/internal/certs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/digitalis-io/leaseway/internal/logging"
)

// Names of the databases Leaseway can open a console for.
const (
	EngineCassandra = "cassandra"
	EnginePostgres  = "postgres"
)

// ValidEngine reports whether name is an engine Leaseway knows.
func ValidEngine(name string) bool { return name == EngineCassandra || name == EnginePostgres }

// DefaultPort is the port an engine listens on unless told otherwise.
func DefaultPort(engine string) int {
	if engine == EnginePostgres {
		return 5432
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
	TLS      TLS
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
