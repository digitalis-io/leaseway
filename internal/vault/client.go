// Package vault is a small client for the OpenBao and Vault HTTP API. It
// covers only what Leaseway needs.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/digitalis-io/leaseway/internal/logging"
)

// ErrInvalidCredentials means the server refused the username or password.
var ErrInvalidCredentials = errors.New("vault: invalid credentials")

// ErrForbidden means the token may not do that. Vault gives the same answer for a
// policy that lacks the permission and for a token that has expired.
var ErrForbidden = errors.New("vault: permission denied")

// ErrOIDCRefused means Vault answered the sign-in start with no address. It
// does that, without saying why, when the role does not exist or the redirect
// address is not one the role allows.
var ErrOIDCRefused = errors.New("vault oidc start: Vault returned no auth_url")

// ErrNotFound means the path is not served by any mount.
var ErrNotFound = errors.New("vault: not found")

// ErrNamespaceRequired means a Kubernetes role allows several namespaces and
// the request named none. OpenBao answers this with a 500.
var ErrNamespaceRequired = errors.New("vault: a kubernetes namespace is required")

const maxResponse = 1 << 20

// Auth method types Leaseway can sign in with.
const (
	TypeUserpass = "userpass"
	TypeLDAP     = "ldap"
	TypeOIDC     = "oidc"
)

// AuthMethod is one enabled auth mount.
type AuthMethod struct {
	Type string
	Path string // mount path without slashes at the ends
}

var roleName = regexp.MustCompile(`^[A-Za-z0-9_.@:+-]{1,128}$`)

// ValidRoleName reports whether n is safe to put in a Vault URL as one segment.
func ValidRoleName(n string) bool { return roleName.MatchString(n) }

var mountPath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// ValidMountPath reports whether p is safe to put in a Vault URL.
func ValidMountPath(p string) bool { return mountPath.MatchString(p) && !strings.Contains(p, "..") }

// Supported reports whether Leaseway can sign in with this auth type.
func Supported(t string) bool { return t == TypeUserpass || t == TypeLDAP || t == TypeOIDC }

type Client struct {
	base *url.URL
	http *http.Client
}

// Token is what a successful login returns.
type Token struct {
	Value       logging.Secret
	TTL         time.Duration // zero: the token does not expire
	Renewable   bool
	DisplayName string // set by the auth method, for example "oidc-jane"
}

func New(addr string) (*Client, error) {
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("vault address %q must be an http or https URL", addr)
	}
	return &Client{
		base: u,
		http: &http.Client{
			Timeout: 15 * time.Second,
			// A redirect would resend the token or password to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, token logging.Secret, body any) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + "/v1/" + path
	u.RawPath = ""
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token.Reveal())
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	return res, data, err
}

// firstError returns the first message of a Vault error body, or "".
func firstError(data []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(data, &e) == nil && len(e.Errors) > 0 {
		return e.Errors[0]
	}
	return ""
}

type authResponse struct {
	Auth struct {
		ClientToken   string `json:"client_token"`
		LeaseDuration int64  `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
		DisplayName   string `json:"display_name"`
	} `json:"auth"`
}

func parseToken(data []byte) (Token, error) {
	var out authResponse
	if err := json.Unmarshal(data, &out); err != nil || out.Auth.ClientToken == "" {
		return Token{}, errors.New("response has no client token")
	}
	return Token{
		Value:       logging.Secret(out.Auth.ClientToken),
		TTL:         time.Duration(out.Auth.LeaseDuration) * time.Second,
		Renewable:   out.Auth.Renewable,
		DisplayName: out.Auth.DisplayName,
	}, nil
}

// AuthMethods lists the auth mounts the server shows without a token. Only
// mounts with listing_visibility = "unauth" appear, so the result can be
// empty on a server that hides them.
func (c *Client) AuthMethods(ctx context.Context) ([]AuthMethod, error) {
	res, data, err := c.do(ctx, http.MethodGet, "sys/internal/ui/mounts", nil, "", nil)
	if err != nil {
		return nil, fmt.Errorf("vault auth methods: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault auth methods: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			Auth map[string]struct {
				Type string `json:"type"`
			} `json:"auth"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("vault auth methods: unreadable response")
	}
	var methods []AuthMethod
	for path, m := range out.Data.Auth {
		p := strings.Trim(path, "/")
		if ValidMountPath(p) {
			methods = append(methods, AuthMethod{Type: m.Type, Path: p})
		}
	}
	return methods, nil
}

// LoginPassword signs in with a username and password method: userpass or
// ldap. Both use the same endpoint shape.
func (c *Client) LoginPassword(ctx context.Context, mount, username, password string) (Token, error) {
	if !ValidMountPath(mount) {
		return Token{}, fmt.Errorf("invalid auth mount %q", mount)
	}
	path := "auth/" + mount + "/login/" + url.PathEscape(username)
	res, data, err := c.do(ctx, http.MethodPost, path, nil, "", map[string]string{"password": password})
	if err != nil {
		return Token{}, fmt.Errorf("vault login: %w", err)
	}
	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		return Token{}, ErrInvalidCredentials
	case res.StatusCode == http.StatusBadRequest && isBadPassword(firstError(data)):
		return Token{}, ErrInvalidCredentials
	default:
		return Token{}, fmt.Errorf("vault login: status %d: %s", res.StatusCode, firstError(data))
	}
	t, err := parseToken(data)
	if err != nil {
		return Token{}, fmt.Errorf("vault login: %w", err)
	}
	return t, nil
}

// isBadPassword recognises the wording the userpass and ldap methods use.
func isBadPassword(msg string) bool {
	msg = strings.ToLower(msg)
	return strings.Contains(msg, "invalid username or password") || strings.Contains(msg, "ldap operation failed")
}

// OIDCStart asks the server for the identity provider URL. clientNonce binds
// the later callback to this browser flow. It returns the URL and the state
// value the provider will send back.
func (c *Client) OIDCStart(ctx context.Context, mount, role, redirectURI, clientNonce string) (authURL, state string, err error) {
	if !ValidMountPath(mount) {
		return "", "", fmt.Errorf("invalid auth mount %q", mount)
	}
	body := map[string]string{"redirect_uri": redirectURI, "client_nonce": clientNonce}
	if role != "" {
		body["role"] = role
	}
	res, data, err := c.do(ctx, http.MethodPost, "auth/"+mount+"/oidc/auth_url", nil, "", body)
	if err != nil {
		return "", "", fmt.Errorf("vault oidc start: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("vault oidc start: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			AuthURL string `json:"auth_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", "", errors.New("vault oidc start: unreadable response")
	}
	if out.Data.AuthURL == "" {
		return "", "", ErrOIDCRefused
	}
	u, err := url.Parse(out.Data.AuthURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", errors.New("vault oidc start: auth_url is not an http or https URL")
	}
	state = u.Query().Get("state")
	if state == "" {
		return "", "", errors.New("vault oidc start: auth_url has no state")
	}
	return out.Data.AuthURL, state, nil
}

// OIDCCallback exchanges the provider's state and code for a Vault token.
func (c *Client) OIDCCallback(ctx context.Context, mount, state, code, clientNonce string) (Token, error) {
	if !ValidMountPath(mount) {
		return Token{}, fmt.Errorf("invalid auth mount %q", mount)
	}
	q := url.Values{"state": {state}, "code": {code}, "client_nonce": {clientNonce}}
	res, data, err := c.do(ctx, http.MethodGet, "auth/"+mount+"/oidc/callback", q, "", nil)
	if err != nil {
		return Token{}, fmt.Errorf("vault oidc callback: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return Token{}, fmt.Errorf("vault oidc callback: status %d: %s", res.StatusCode, firstError(data))
	}
	t, err := parseToken(data)
	if err != nil {
		return Token{}, fmt.Errorf("vault oidc callback: %w", err)
	}
	return t, nil
}

// Secret engine types Leaseway can issue credentials from.
const (
	MountDatabase   = "database"
	MountKubernetes = "kubernetes"
)

// Mount is a secrets mount Leaseway can issue credentials from.
type Mount struct {
	Path string
	Type string // MountDatabase or MountKubernetes
}

// SecretMounts lists the database and Kubernetes secrets mounts the token can see.
func (c *Client) SecretMounts(ctx context.Context, token logging.Secret) ([]Mount, error) {
	res, data, err := c.do(ctx, http.MethodGet, "sys/internal/ui/mounts", nil, token, nil)
	if err != nil {
		return nil, fmt.Errorf("vault mounts: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, ErrForbidden
	default:
		return nil, fmt.Errorf("vault mounts: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			Secret map[string]struct {
				Type string `json:"type"`
			} `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("vault mounts: unreadable response")
	}
	var mounts []Mount
	for path, m := range out.Data.Secret {
		if p := strings.Trim(path, "/"); (m.Type == MountDatabase || m.Type == MountKubernetes) && ValidMountPath(p) {
			mounts = append(mounts, Mount{Path: p, Type: m.Type})
		}
	}
	return mounts, nil
}

// ListRoles lists the dynamic roles of a database mount. A mount with no
// roles gives an empty list, not an error.
func (c *Client) ListRoles(ctx context.Context, token logging.Secret, mount string) ([]string, error) {
	if !ValidMountPath(mount) {
		return nil, fmt.Errorf("invalid mount %q", mount)
	}
	res, data, err := c.do(ctx, http.MethodGet, mount+"/roles", url.Values{"list": {"true"}}, token, nil)
	if err != nil {
		return nil, fmt.Errorf("vault roles: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, ErrForbidden
	case http.StatusNotFound:
		// Vault answers an empty list with 404 and no message; a path that no
		// mount serves comes with a message.
		if firstError(data) == "" {
			return []string{}, nil
		}
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("vault roles: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("vault roles: unreadable response")
	}
	if out.Data.Keys == nil {
		return []string{}, nil
	}
	return out.Data.Keys, nil
}

// Target is where a database listens.
type Target struct {
	Engine   string // "cassandra" or "postgres"
	Host     string
	Port     int
	TLS      bool
	Database string // the database a PostgreSQL connection names, if any
}

// ErrUnsupportedEngine means the database connection uses a plugin Leaseway has no console for.
var ErrUnsupportedEngine = errors.New("vault: unsupported database plugin")

func (c *Client) readJSON(ctx context.Context, token logging.Secret, path string) ([]byte, error) {
	res, data, err := c.do(ctx, http.MethodGet, path, nil, token, nil)
	if err != nil {
		return nil, fmt.Errorf("vault read: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
		return data, nil
	case http.StatusForbidden:
		return nil, ErrForbidden
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("vault read: status %d: %s", res.StatusCode, firstError(data))
	}
}

// RoleConnection returns the name of the database connection a role belongs
// to. Reading a role needs permission that ordinary users often lack.
func (c *Client) RoleConnection(ctx context.Context, token logging.Secret, mount, role string) (string, error) {
	if !ValidMountPath(mount) || !ValidRoleName(role) {
		return "", errors.New("invalid mount or role name")
	}
	data, err := c.readJSON(ctx, token, mount+"/roles/"+role)
	if err != nil {
		return "", err
	}
	var r struct {
		Data struct {
			DBName string `json:"db_name"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &r) != nil || !ValidRoleName(r.Data.DBName) {
		return "", errors.New("vault: the role names no usable connection")
	}
	return r.Data.DBName, nil
}

// DatabaseTarget reads the address of the database a role belongs to: the role
// names its connection, and the connection holds the hosts. Both reads need
// permission ordinary users often lack, in which case it returns ErrForbidden
// and the caller has to ask the user.
func (c *Client) DatabaseTarget(ctx context.Context, token logging.Secret, mount, role string) (Target, error) {
	conn, err := c.RoleConnection(ctx, token, mount, role)
	if err != nil {
		return Target{}, err
	}
	return c.ConnectionTarget(ctx, token, mount, conn)
}

// ConnectionTarget reads where a named database connection points.
func (c *Client) ConnectionTarget(ctx context.Context, token logging.Secret, mount, connection string) (Target, error) {
	if !ValidMountPath(mount) || !ValidRoleName(connection) {
		return Target{}, errors.New("invalid mount or connection name")
	}
	data, err := c.readJSON(ctx, token, mount+"/config/"+connection)
	if err != nil {
		return Target{}, err
	}
	var cfg struct {
		Data struct {
			Plugin  string `json:"plugin_name"`
			Details struct {
				Hosts any    `json:"hosts"`
				Port  any    `json:"port"`
				TLS   bool   `json:"tls"`
				URL   string `json:"connection_url"`
			} `json:"connection_details"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return Target{}, errors.New("vault target: unreadable connection details")
	}
	d := cfg.Data.Details
	switch cfg.Data.Plugin {
	case "cassandra-database-plugin":
		return cassandraTarget(d.Hosts, d.Port, d.TLS)
	case "postgresql-database-plugin":
		return postgresTarget(d.URL)
	default:
		return Target{}, ErrUnsupportedEngine
	}
}

func cassandraTarget(hosts, portAny any, tls bool) (Target, error) {
	host := ""
	if h, ok := hosts.(string); ok {
		host, _, _ = strings.Cut(h, ",") // the first of a comma separated list
	}
	port := 9042
	switch p := portAny.(type) {
	case float64:
		port = int(p)
	case string:
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if host = strings.TrimSpace(host); host == "" || port < 1 || port > 65535 {
		return Target{}, errors.New("vault target: the connection lists no host")
	}
	return Target{Engine: "cassandra", Host: host, Port: port, TLS: tls}, nil
}

// postgresTarget reads a connection_url such as
// postgresql://{{username}}:{{password}}@host:5432/orders?sslmode=require.
func postgresTarget(raw string) (Target, error) {
	raw = strings.NewReplacer("{{username}}", "u", "{{password}}", "p").Replace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgresql" && u.Scheme != "postgres") || u.Hostname() == "" {
		return Target{}, errors.New("vault target: the connection url names no host")
	}
	port := 5432
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, errors.New("vault target: bad port in the connection url")
		}
		port = n
	}
	mode := u.Query().Get("sslmode")
	return Target{
		Engine: "postgres", Host: u.Hostname(), Port: port,
		TLS:      mode == "require" || mode == "verify-ca" || mode == "verify-full",
		Database: strings.TrimPrefix(u.Path, "/"),
	}, nil
}

// Issued is a certificate Vault's PKI engine has signed.
type Issued struct {
	Certificate string
	PrivateKey  string
	CA          string
}

// ReadKV reads the string fields of a key/value secret with the user's token.
// Version 2 secrets live under <mount>/data/<path>, version 1 under <mount>/<path>.
func (c *Client) ReadKV(ctx context.Context, token logging.Secret, mount, path string, version int) (map[string]string, error) {
	if !ValidMountPath(mount) || path == "" || strings.Contains(path, "..") || strings.HasPrefix(path, "/") {
		return nil, errors.New("invalid mount or path")
	}
	api := mount + "/" + path
	if version != 1 {
		api = mount + "/data/" + path
	}
	data, err := c.readJSON(ctx, token, api)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(data, &out) != nil {
		return nil, errors.New("vault kv: unreadable response")
	}
	fields := out.Data
	if version != 1 { // the secret is one level down in a version 2 response
		var v2 struct {
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(fields, &v2) != nil || len(v2.Data) == 0 || string(v2.Data) == "null" {
			return nil, ErrNotFound
		}
		fields = v2.Data
	}
	var all map[string]any
	if json.Unmarshal(fields, &all) != nil {
		return nil, errors.New("vault kv: the secret is not a set of fields")
	}
	res := map[string]string{}
	for k, v := range all {
		if str, ok := v.(string); ok {
			res[k] = str
		}
	}
	return res, nil
}

// IssueCert asks a PKI mount to issue a client certificate.
func (c *Client) IssueCert(ctx context.Context, token logging.Secret, mount, role, commonName, ttl string) (Issued, error) {
	if !ValidMountPath(mount) || !ValidRoleName(role) {
		return Issued{}, errors.New("invalid mount or role")
	}
	res, data, err := c.do(ctx, http.MethodPost, mount+"/issue/"+role, nil, token, map[string]string{"common_name": commonName, "ttl": ttl})
	if err != nil {
		return Issued{}, fmt.Errorf("vault issue: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return Issued{}, ErrForbidden
	case http.StatusNotFound:
		return Issued{}, ErrNotFound
	default:
		return Issued{}, fmt.Errorf("vault issue: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			Certificate string   `json:"certificate"`
			PrivateKey  string   `json:"private_key"`
			IssuingCA   string   `json:"issuing_ca"`
			CAChain     []string `json:"ca_chain"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &out) != nil || out.Data.Certificate == "" || out.Data.PrivateKey == "" {
		return Issued{}, errors.New("vault issue: the response has no certificate or key")
	}
	ca := out.Data.IssuingCA
	if len(out.Data.CAChain) > 0 {
		ca = strings.Join(out.Data.CAChain, "\n")
	}
	return Issued{Certificate: out.Data.Certificate, PrivateKey: out.Data.PrivateKey, CA: ca}, nil
}

// Creds is a set of dynamic database credentials.
type Creds struct {
	Username  string
	Password  logging.Secret
	LeaseID   string
	TTL       time.Duration
	Renewable bool
}

// ReadCreds asks a database mount for new credentials for a role.
func (c *Client) ReadCreds(ctx context.Context, token logging.Secret, mount, role string) (Creds, error) {
	if !ValidMountPath(mount) || !ValidRoleName(role) {
		return Creds{}, errors.New("invalid mount or role name")
	}
	res, data, err := c.do(ctx, http.MethodGet, mount+"/creds/"+role, nil, token, nil)
	if err != nil {
		return Creds{}, fmt.Errorf("vault creds: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return Creds{}, ErrForbidden
	case http.StatusNotFound:
		return Creds{}, ErrNotFound
	default:
		// The database plugin reports an unknown role as a 400.
		if msg := firstError(data); res.StatusCode == http.StatusBadRequest && (strings.Contains(msg, "not found") || strings.Contains(msg, "unknown role")) {
			return Creds{}, ErrNotFound
		}
		return Creds{}, fmt.Errorf("vault creds: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int64  `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
		Data          struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Data.Username == "" || out.Data.Password == "" || out.LeaseID == "" {
		return Creds{}, errors.New("vault creds: response lacks a username, password or lease")
	}
	return Creds{
		Username:  out.Data.Username,
		Password:  logging.Secret(out.Data.Password),
		LeaseID:   out.LeaseID,
		TTL:       time.Duration(out.LeaseDuration) * time.Second,
		Renewable: out.Renewable,
	}, nil
}

var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// ValidNamespace reports whether n is a Kubernetes namespace name.
func ValidNamespace(n string) bool { return namespaceName.MatchString(n) }

// KubeCreds is a service account token from the Kubernetes secrets engine.
type KubeCreds struct {
	ServiceAccount string
	Namespace      string
	Token          logging.Secret
	LeaseID        string
	TTL            time.Duration
	Renewable      bool
}

// KubernetesCreds asks a Kubernetes secrets mount for a service account token.
// An empty namespace lets Vault use the role's only allowed namespace.
func (c *Client) KubernetesCreds(ctx context.Context, token logging.Secret, mount, role, namespace string) (KubeCreds, error) {
	if !ValidMountPath(mount) || !ValidRoleName(role) || (namespace != "" && !ValidNamespace(namespace)) {
		return KubeCreds{}, errors.New("invalid mount, role or namespace")
	}
	body := map[string]string{}
	if namespace != "" {
		body["kubernetes_namespace"] = namespace
	}
	res, data, err := c.do(ctx, http.MethodPost, mount+"/creds/"+role, nil, token, body)
	if err != nil {
		return KubeCreds{}, fmt.Errorf("vault kubernetes creds: %w", err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return KubeCreds{}, ErrForbidden
	case http.StatusNotFound:
		return KubeCreds{}, ErrNotFound
	default:
		msg := firstError(data)
		if res.StatusCode == http.StatusBadRequest && (strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist")) {
			return KubeCreds{}, ErrNotFound
		}
		if namespace == "" && strings.Contains(msg, "'kubernetes_namespace' is required") {
			return KubeCreds{}, ErrNamespaceRequired
		}
		return KubeCreds{}, &APIError{Status: res.StatusCode, Message: msg}
	}
	var out struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int64  `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
		Data          struct {
			Name      string `json:"service_account_name"`
			Namespace string `json:"service_account_namespace"`
			Token     string `json:"service_account_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Data.Token == "" || !ValidNamespace(out.Data.Namespace) || out.LeaseID == "" {
		// The namespace goes into the console's prompt and kubeconfig, so it is
		// held to the same rule as one the user typed.
		return KubeCreds{}, errors.New("vault kubernetes creds: response lacks a token, a valid namespace or a lease")
	}
	return KubeCreds{
		ServiceAccount: out.Data.Name,
		Namespace:      out.Data.Namespace,
		Token:          logging.Secret(out.Data.Token),
		LeaseID:        out.LeaseID,
		TTL:            time.Duration(out.LeaseDuration) * time.Second,
		Renewable:      out.Renewable,
	}, nil
}

// KubeTarget is the API server a Kubernetes mount issues tokens for.
type KubeTarget struct {
	Host string
	Port int
	CA   string // PEM; empty means the system roots
}

// KubernetesTarget reads the API server address from a mount's config, which
// ordinary users often may not read.
func (c *Client) KubernetesTarget(ctx context.Context, token logging.Secret, mount string) (KubeTarget, error) {
	if !ValidMountPath(mount) {
		return KubeTarget{}, errors.New("invalid mount")
	}
	data, err := c.readJSON(ctx, token, mount+"/config")
	if err != nil {
		return KubeTarget{}, err
	}
	var cfg struct {
		Data struct {
			Host string `json:"kubernetes_host"`
			CA   string `json:"kubernetes_ca_cert"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return KubeTarget{}, errors.New("vault kubernetes config: unreadable response")
	}
	// An empty host means Vault uses the cluster it runs in, which is no use
	// to a console running elsewhere.
	u, err := url.Parse(cfg.Data.Host)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
		return KubeTarget{}, errors.New("vault kubernetes config: kubernetes_host is not an https address")
	}
	port := 443
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return KubeTarget{}, errors.New("vault kubernetes config: bad port in kubernetes_host")
		}
		port = n
	}
	return KubeTarget{Host: u.Hostname(), Port: port, CA: cfg.Data.CA}, nil
}

// APIError is an error Vault answered with: a status and its first message.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("vault: status %d: %s", e.Status, e.Message) }

// RevokeLease revokes one lease with the user's token. A lease that is already
// gone counts as revoked. Policies differ on how revoking is allowed, so when
// the usual call is refused the older form with the lease in the path is tried.
func (c *Client) RevokeLease(ctx context.Context, token logging.Secret, leaseID string) error {
	err := c.revokeOnce(ctx, token, "sys/leases/revoke", map[string]string{"lease_id": leaseID})
	if errors.Is(err, ErrForbidden) && !strings.HasPrefix(leaseID, "/") && !strings.Contains(leaseID, "..") {
		if err2 := c.revokeOnce(ctx, token, "sys/leases/revoke/"+leaseID, nil); !errors.Is(err2, ErrForbidden) {
			return err2
		}
	}
	return err
}

func (c *Client) revokeOnce(ctx context.Context, token logging.Secret, path string, body any) error {
	res, data, err := c.do(ctx, http.MethodPut, path, nil, token, body)
	if err != nil {
		return fmt.Errorf("vault revoke lease: %w", err)
	}
	switch {
	case res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusOK:
		return nil
	case res.StatusCode == http.StatusForbidden:
		return ErrForbidden
	case res.StatusCode == http.StatusBadRequest && strings.Contains(firstError(data), "lease not found"):
		return nil
	default:
		return &APIError{Status: res.StatusCode, Message: firstError(data)}
	}
}

// LookupSelf returns the display name Vault holds for the token, for methods
// whose login response does not carry one.
func (c *Client) LookupSelf(ctx context.Context, token logging.Secret) (string, error) {
	res, data, err := c.do(ctx, http.MethodGet, "auth/token/lookup-self", nil, token, nil)
	if err != nil {
		return "", fmt.Errorf("vault lookup-self: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault lookup-self: status %d: %s", res.StatusCode, firstError(data))
	}
	var out struct {
		Data struct {
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", errors.New("vault lookup-self: unreadable response")
	}
	return out.Data.DisplayName, nil
}

// RevokeSelf revokes the token with its own authority.
func (c *Client) RevokeSelf(ctx context.Context, token logging.Secret) error {
	res, data, err := c.do(ctx, http.MethodPost, "auth/token/revoke-self", nil, token, nil)
	if err != nil {
		return fmt.Errorf("vault revoke-self: %w", err)
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("vault revoke-self: status %d: %s", res.StatusCode, firstError(data))
	}
	return nil
}
