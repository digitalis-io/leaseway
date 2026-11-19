// Package certs finds and checks the client certificate a console presents
// when a database demands mutual TLS. The certificate can come from files on
// the server, from a Vault secret, from Vault's PKI engine, or from the user.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/vault"
)

// Material is a certificate set for mutual TLS. It is held in memory and
// written into a console's private directory; it never goes to the browser.
type Material struct {
	CA   string // PEM, optional: overrides the CA file when set
	Cert string // PEM, the client certificate and any chain
	Key  logging.Secret
}

// Present reports whether there is a client certificate to offer.
func (m *Material) Present() bool { return m != nil && m.Cert != "" && m.Key != "" }

// Kind says where a certificate comes from.
type Kind string

const (
	Files    Kind = "files"
	VaultKV  Kind = "vault_kv"
	VaultPKI Kind = "vault_pki"
	Upload   Kind = "upload"
)

// Source describes where to get a certificate. The YAML names are those of a
// cluster's tls.client section.
type Source struct {
	Kind Kind `yaml:"source"`

	// files
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`

	// vault_kv and vault_pki
	Mount string `yaml:"mount"`

	// vault_kv: the secret holds the PEMs in these fields.
	Path      string `yaml:"path"`
	Version   int    `yaml:"version"` // 1 or 2; 2 when unset
	CertField string `yaml:"cert_field"`
	KeyField  string `yaml:"key_field"`
	CAField   string `yaml:"ca_field"`

	// vault_pki: issue a short-lived certificate.
	Role       string `yaml:"role"`
	CommonName string `yaml:"common_name"` // may contain {{vault_user}}
	TTL        string `yaml:"ttl"`

	// Uploaded holds what a user supplied, for the Upload kind. Never in YAML.
	Uploaded *Material `yaml:"-"`
}

const (
	maxPEM       = 32 << 10
	defaultCert  = "certificate"
	defaultKey   = "private_key"
	defaultCA    = "ca"
	defaultKVVer = 2
)

var (
	kvPath = regexp.MustCompile(`^[A-Za-z0-9_.@:+-]+(/[A-Za-z0-9_.@:+-]+)*$`)
	cnText = regexp.MustCompile(`^[A-Za-z0-9@._ -]{1,64}$`)
)

// ValidSecretPath reports whether p is safe to use as a path inside a mount.
func ValidSecretPath(p string) bool { return kvPath.MatchString(p) && !strings.Contains(p, "..") }

// Check validates a source's settings, without fetching anything.
func (s Source) Check() error {
	switch s.Kind {
	case Files:
		if s.CertFile == "" || s.KeyFile == "" {
			return errors.New("files needs cert_file and key_file")
		}
	case VaultKV:
		if !vault.ValidMountPath(s.Mount) || !ValidSecretPath(s.Path) {
			return errors.New("vault_kv needs a valid mount and path")
		}
		if s.Version != 0 && s.Version != 1 && s.Version != 2 {
			return errors.New("vault_kv version must be 1 or 2")
		}
	case VaultPKI:
		if !vault.ValidMountPath(s.Mount) || !vault.ValidRoleName(s.Role) {
			return errors.New("vault_pki needs a valid mount and role")
		}
		if s.CommonName != "" && !cnText.MatchString(strings.ReplaceAll(s.CommonName, "{{vault_user}}", "x")) {
			return errors.New("vault_pki common_name has characters that are not allowed")
		}
		if s.TTL != "" {
			if d, err := time.ParseDuration(s.TTL); err != nil || d <= 0 {
				return errors.New("vault_pki ttl must be a positive duration such as 30m")
			}
		}
	case Upload:
	default:
		return fmt.Errorf("source %q is not one of files, vault_kv, vault_pki, upload", s.Kind)
	}
	return nil
}

// Vault is the part of the Vault client used to fetch certificates.
type Vault interface {
	ReadKV(ctx context.Context, token logging.Secret, mount, path string, version int) (map[string]string, error)
	IssueCert(ctx context.Context, token logging.Secret, mount, role, commonName, ttl string) (vault.Issued, error)
}

// Env is who is asking and for how long the certificate is needed.
type Env struct {
	Vault     Vault
	Token     logging.Secret // the user's Vault token
	User      string         // the user's name in Leaseway
	Remaining time.Duration  // how long the database credential still lives
	Now       func() time.Time
}

// UserError is a problem the person can fix, with a message fit to show them.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func bad(format string, a ...any) error { return &UserError{fmt.Sprintf(format, a...)} }

// Resolve fetches the certificate and checks it.
func Resolve(ctx context.Context, src Source, env Env) (*Material, error) {
	var m Material
	switch src.Kind {
	case Files:
		cert, err := os.ReadFile(src.CertFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate file: %w", err)
		}
		key, err := os.ReadFile(src.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("client key file: %w", err)
		}
		m = Material{Cert: string(cert), Key: logging.Secret(key)}
	case VaultKV:
		ver := src.Version
		if ver == 0 {
			ver = defaultKVVer
		}
		data, err := env.Vault.ReadKV(ctx, env.Token, src.Mount, src.Path, ver)
		switch {
		case errors.Is(err, vault.ErrForbidden):
			return nil, bad("Your policy does not allow reading %s/%s.", src.Mount, src.Path)
		case errors.Is(err, vault.ErrNotFound):
			return nil, bad("There is no secret at %s/%s.", src.Mount, src.Path)
		case err != nil:
			return nil, err
		}
		field := func(name, def string) string {
			if name == "" {
				name = def
			}
			return data[name]
		}
		m = Material{Cert: field(src.CertField, defaultCert), Key: logging.Secret(field(src.KeyField, defaultKey)), CA: field(src.CAField, defaultCA)}
		if !m.Present() {
			return nil, bad("The secret at %s/%s needs the fields %s and %s.", src.Mount, src.Path, nonEmpty(src.CertField, defaultCert), nonEmpty(src.KeyField, defaultKey))
		}
	case VaultPKI:
		cn := env.User
		if src.CommonName != "" {
			cn = strings.ReplaceAll(src.CommonName, "{{vault_user}}", env.User)
		}
		if !cnText.MatchString(cn) {
			return nil, bad("Cannot issue a certificate for the name %q.", cn)
		}
		iss, err := env.Vault.IssueCert(ctx, env.Token, src.Mount, src.Role, cn, ttlFor(src.TTL, env.Remaining))
		switch {
		case errors.Is(err, vault.ErrForbidden):
			return nil, bad("Your policy does not allow issuing certificates from %s/issue/%s.", src.Mount, src.Role)
		case errors.Is(err, vault.ErrNotFound):
			return nil, bad("There is no certificate role %s on %s.", src.Role, src.Mount)
		case err != nil:
			return nil, err
		}
		m = Material{Cert: iss.Certificate, Key: logging.Secret(iss.PrivateKey), CA: iss.CA}
	case Upload:
		if src.Uploaded == nil {
			return nil, bad("Provide the client certificate and key.")
		}
		m = *src.Uploaded
	default:
		return nil, fmt.Errorf("unknown certificate source %q", src.Kind)
	}
	now := time.Now
	if env.Now != nil {
		now = env.Now
	}
	if err := Validate(m, now()); err != nil {
		return nil, err
	}
	return &m, nil
}

func nonEmpty(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// ttlFor picks the lifetime to ask for: the configured one, never beyond the
// credential's own remaining time, never under a minute.
func ttlFor(configured string, remaining time.Duration) string {
	d := remaining
	if configured != "" {
		if c, err := time.ParseDuration(configured); err == nil && (d <= 0 || c < d) {
			d = c
		}
	}
	if d < time.Minute {
		d = time.Minute
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}

// Validate checks that the certificate and key belong together and the
// certificate is in date, and that the CA, if given, can be read. A problem is
// reported in words the person can act on, without echoing the material.
func Validate(m Material, now time.Time) error {
	if len(m.Cert) > maxPEM || len(m.Key) > maxPEM || len(m.CA) > maxPEM {
		return bad("A certificate or key is larger than %d KB.", maxPEM>>10)
	}
	if !m.Present() {
		return bad("A client certificate and its key are both needed.")
	}
	pair, err := tls.X509KeyPair([]byte(m.Cert), []byte(m.Key.Reveal()))
	if err != nil {
		return bad("The client certificate and key could not be read, or do not belong together.")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return bad("The client certificate could not be read.")
	}
	switch {
	case now.After(leaf.NotAfter):
		return bad("The client certificate expired on %s.", leaf.NotAfter.UTC().Format("2 Jan 2006"))
	case now.Before(leaf.NotBefore):
		return bad("The client certificate is not valid until %s.", leaf.NotBefore.UTC().Format("2 Jan 2006"))
	}
	if m.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(m.CA)) {
		return bad("The CA certificate could not be read.")
	}
	return nil
}
