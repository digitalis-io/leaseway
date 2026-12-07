// Package cluster holds the named places a console can connect to. An
// administrator defines them in a YAML file; each says what kind of database or
// Kubernetes cluster it is, where it listens, how to reach it over TLS and which
// Vault credentials it serves.
package cluster

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/digitalis-io/leaseway/internal/certs"
	"github.com/digitalis-io/leaseway/internal/console"
)

// Profile is one cluster.
type Profile struct {
	Name     string `yaml:"name"`
	Engine   string `yaml:"engine"`
	Address  string `yaml:"address"` // host or host:port
	Database string `yaml:"database"`
	Match    Match  `yaml:"match"`
	TLS      TLS    `yaml:"tls"`

	// Host and Port are Address, split.
	Host string `yaml:"-"`
	Port int    `yaml:"-"`
}

// Match says which Vault credentials a cluster serves. Empty means none, so
// the cluster is chosen by hand (or is the only one).
type Match struct {
	Mount      string `yaml:"mount"`
	Connection string `yaml:"connection"` // the Vault database connection name
}

func (m Match) empty() bool { return m.Mount == "" && m.Connection == "" }

// TLS says how to reach the cluster securely.
type TLS struct {
	Enabled bool `yaml:"enabled"`
	// Verify defaults to true. False connects with TLS but does not check the
	// server certificate.
	Verify *bool  `yaml:"verify"`
	CAFile string `yaml:"ca_file"`
	// Client is the certificate to present when the cluster demands mutual TLS.
	Client *certs.Source `yaml:"client"`
}

// Checks reports whether the server certificate is verified.
func (t TLS) Checks() bool { return t.Verify == nil || *t.Verify }

var name = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// ValidName reports whether n can name a cluster.
func ValidName(n string) bool { return name.MatchString(n) }

type file struct {
	Clusters []Profile `yaml:"clusters"`
}

// Load reads and checks a clusters file. Unknown keys are an error, so a typo
// does not silently turn a setting off.
func Load(path string) ([]Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("clusters file: %w", err)
	}
	return Parse(raw)
}

func Parse(raw []byte) ([]Profile, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("clusters file: %w", err)
	}
	return Check(f.Clusters)
}

// Check validates profiles and fills in the split address.
func Check(in []Profile) ([]Profile, error) {
	seen := map[string]bool{}
	out := make([]Profile, 0, len(in))
	for i, p := range in {
		where := fmt.Sprintf("cluster %d", i+1)
		if p.Name != "" {
			where = fmt.Sprintf("cluster %q", p.Name)
		}
		if !ValidName(p.Name) {
			return nil, fmt.Errorf("%s: name must be letters, digits and . _ - (up to 63)", where)
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("%s: the name is used twice", where)
		}
		seen[p.Name] = true
		if !console.ValidEngine(p.Engine) {
			return nil, fmt.Errorf("%s: engine %q is not supported (use cassandra, postgres or kubernetes)", where, p.Engine)
		}
		if p.Engine == console.EngineKubernetes {
			if p.Match.Connection != "" {
				return nil, fmt.Errorf("%s: match.connection does not apply to kubernetes", where)
			}
			if p.Database != "" {
				return nil, fmt.Errorf("%s: database does not apply to kubernetes", where)
			}
			if p.TLS.Client != nil {
				return nil, fmt.Errorf("%s: tls.client does not apply to kubernetes; the console signs in with its token", where)
			}
			// The API server always speaks TLS.
			p.TLS.Enabled = true
		}
		host, port, err := splitAddress(p.Address, p.Engine)
		if err != nil {
			return nil, fmt.Errorf("%s: address: %w", where, err)
		}
		p.Host, p.Port = host, port
		if p.Database != "" && !console.ValidDatabase(p.Database) {
			return nil, fmt.Errorf("%s: database %q is not a valid name", where, p.Database)
		}
		if p.TLS.CAFile != "" && !p.TLS.Enabled {
			return nil, fmt.Errorf("%s: tls.ca_file needs tls.enabled", where)
		}
		if p.TLS.Verify != nil && !p.TLS.Enabled {
			return nil, fmt.Errorf("%s: tls.verify needs tls.enabled", where)
		}
		if c := p.TLS.Client; c != nil {
			if !p.TLS.Enabled {
				return nil, fmt.Errorf("%s: tls.client needs tls.enabled", where)
			}
			if err := c.Check(); err != nil {
				return nil, fmt.Errorf("%s: tls.client: %w", where, err)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func splitAddress(addr, engine string) (string, int, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		host, portText = addr, "" // no port given
	}
	port := console.DefaultPort(engine)
	if portText != "" {
		n, err := strconv.Atoi(portText)
		if err != nil {
			return "", 0, fmt.Errorf("port %q is not a number", portText)
		}
		port = n
	}
	if err := console.ValidTarget(host, port); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// Target turns a profile into the address a console connects to.
func (p Profile) Target() console.Target {
	return console.Target{
		Engine: p.Engine, Database: p.Database, Host: p.Host, Port: p.Port,
		TLS: p.TLS.Enabled, SkipVerify: p.TLS.Enabled && !p.TLS.Checks(),
		CAFile: p.TLS.CAFile, Cluster: p.Name, Source: "cluster", Client: p.TLS.Client,
	}
}

// Find returns the cluster with this name.
func Find(profiles []Profile, n string) (Profile, bool) {
	for _, p := range profiles {
		if p.Name == n {
			return p, true
		}
	}
	return Profile{}, false
}

// Pick chooses the cluster for a credential: the cluster whose match names the
// credential's mount and Vault connection, or one that names only the mount;
// failing that the only cluster, if it has no match of its own. engine is the
// kind of database when it is known, "" otherwise. A tie is no match.
func Pick(profiles []Profile, mount, connection, engine string) (Profile, bool) {
	best, bestScore, tied := Profile{}, 0, false
	for _, p := range profiles {
		if engine != "" && p.Engine != engine {
			continue
		}
		// An unknown engine is a database one; a Kubernetes cluster never fits it.
		if engine == "" && p.Engine == console.EngineKubernetes {
			continue
		}
		score := 0
		switch {
		case p.Match.empty():
		case p.Match.Mount != mount:
		case p.Match.Connection == "":
			score = 1
		case p.Match.Connection == connection && connection != "":
			score = 2
		}
		switch {
		case score == 0:
		case score > bestScore:
			best, bestScore, tied = p, score, false
		case score == bestScore:
			tied = true
		}
	}
	if bestScore > 0 && !tied {
		return best, true
	}
	if bestScore == 0 && len(profiles) == 1 && profiles[0].Match.empty() && ((engine == "" && console.IsDatabase(profiles[0].Engine)) || profiles[0].Engine == engine) {
		return profiles[0], true
	}
	return Profile{}, false
}
