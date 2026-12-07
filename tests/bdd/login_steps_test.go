//go:build bdd

package bdd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/cucumber/godog"
	"github.com/digitalis-io/leaseway/internal/config"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/session"
	"github.com/digitalis-io/leaseway/internal/vault"
	"github.com/digitalis-io/leaseway/internal/web"
)

const sessionCookie = "leaseway_session"

// fakeVault answers the Vault endpoints the sign-in flows use and records
// every token it issues and revokes.
type fakeVault struct {
	mu      sync.Mutex
	users   map[string]map[string]string // mount -> user -> password
	listing map[string]string            // auth mount path -> type, shown without a token
	issued  []string
	revoked []string

	oidcStarts  []map[string]string // body of every auth_url call
	oidcStates  map[string]string   // state -> client nonce it is bound to
	oidcNonces  []string            // client_nonce seen on callbacks
	oidcGoodKey string              // code the identity provider "issues"
	hideName    bool                // login responses carry no display_name
	oidcRefuse  bool                // auth_url comes back empty, as for an unknown role or redirect

	secretMounts map[string]string   // mount path -> type, shown to a signed-in token
	roles        map[string][]string // database mount -> roles
	denyMounts   bool
	denyRoles    map[string]bool
	listTokens   []string // token sent on each mount or role listing

	credsSeq            int
	leaseTTL            int             // seconds
	credTokens          []string        // token sent on each credentials request
	denyCreds           map[string]bool // role -> refused by policy
	brokenCreds         map[string]bool // role -> the database fails
	goneLeases          bool            // every revoke says the lease is already gone
	revokeBodyForbidden bool            // the policy allows only the path form of revoke
	revokeForbidden     bool            // the policy allows no revoke
	revokeError         string          // Vault fails to revoke with this message
	revokedLease        []string        // Vault lease ids revoked
	issuedLease         []string        // Vault lease ids issued

	targetHosts string                       // connection_details.hosts; empty means the role has none
	kvSecrets   map[string]map[string]string // api path -> fields
	denyKV      map[string]bool
	kvTokens    []string
	pki         *pemPair
	denyPKI     bool
	pkiCalls    []map[string]string // role, common_name, ttl, token
	connName    string              // db_name returned for a role; default cass1
	pgURL       string              // connection_url of a PostgreSQL connection; empty means a Cassandra one
	plugin      string              // plugin_name override
	targetPort  int
	targetTLS   bool
	denyTarget  bool

	kube kubeVault // the Kubernetes secrets engine
}

func newFakeVault() *fakeVault {
	return &fakeVault{
		users:        map[string]map[string]string{},
		listing:      map[string]string{"userpass/": "userpass"},
		oidcStates:   map[string]string{},
		oidcGoodKey:  "good-code",
		secretMounts: map[string]string{},
		roles:        map[string][]string{},
		denyRoles:    map[string]bool{},
		leaseTTL:     120,
		denyCreds:    map[string]bool{},
		kvSecrets:    map[string]map[string]string{},
		denyKV:       map[string]bool{},
		brokenCreds:  map[string]bool{},
	}
}

func (f *fakeVault) addUser(mount, user, pass string) {
	if f.users[mount] == nil {
		f.users[mount] = map[string]string{}
	}
	f.users[mount][user] = pass
}

func (f *fakeVault) token(display string) string {
	if f.hideName {
		display = ""
	}
	tok := fmt.Sprintf("s.fake-token-%d", len(f.issued)+1)
	f.issued = append(f.issued, tok)
	return fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":3600,"renewable":true,"display_name":%q}}`, tok, display)
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if f.serveKube(w, r) {
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // v1 auth <mount> ...
	switch {
	case r.URL.Path == "/v1/sys/internal/ui/mounts":
		auth := map[string]map[string]string{}
		for p, t := range f.listing {
			auth[p] = map[string]string{"type": t}
		}
		data := map[string]any{"auth": auth}
		if tok := r.Header.Get("X-Vault-Token"); tok != "" {
			f.listTokens = append(f.listTokens, tok)
			if f.denyMounts {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
				return
			}
			secret := map[string]map[string]string{}
			for p, t := range f.secretMounts {
				secret[p+"/"] = map[string]string{"type": t}
			}
			data["secret"] = secret
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	case strings.HasSuffix(r.URL.Path, "/roles") && r.Method == http.MethodGet:
		mount := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), "/roles")
		f.listTokens = append(f.listTokens, r.Header.Get("X-Vault-Token"))
		list, known := f.roles[mount]
		switch {
		case f.denyRoles[mount]:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case !known:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":["no handler for route"]}`))
		case len(list) == 0:
			w.WriteHeader(http.StatusNotFound) // Vault's way of saying an empty list
			_, _ = w.Write([]byte(`{"errors":[]}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": list}})
		}
	case len(parts) == 5 && parts[1] == "auth" && parts[3] == "login":
		var in struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if want, ok := f.users[parts[2]][parts[4]]; !ok || want != in.Password {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid username or password"]}`))
			return
		}
		_, _ = w.Write([]byte(f.token(parts[4])))
	case len(parts) == 5 && parts[1] == "auth" && parts[3] == "oidc" && parts[4] == "auth_url":
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.oidcStarts = append(f.oidcStarts, in)
		if f.oidcRefuse {
			_, _ = w.Write([]byte(`{"data":{"auth_url":""}}`))
			return
		}
		state := fmt.Sprintf("state-%d", len(f.oidcStarts))
		f.oidcStates[state] = in["client_nonce"]
		_, _ = fmt.Fprintf(w, `{"data":{"auth_url":"https://idp.example.com/authorize?client_id=x&state=%s"}}`, state)
	case len(parts) == 5 && parts[1] == "auth" && parts[3] == "oidc" && parts[4] == "callback":
		q := r.URL.Query()
		nonce, known := f.oidcStates[q.Get("state")]
		delete(f.oidcStates, q.Get("state")) // single use, like the real thing
		f.oidcNonces = append(f.oidcNonces, q.Get("client_nonce"))
		if !known || nonce != q.Get("client_nonce") || q.Get("code") != f.oidcGoodKey {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["error exchanging oidc code"]}`))
			return
		}
		_, _ = w.Write([]byte(f.token("oidc-jane")))
	case f.isKV(r):
		api := strings.TrimPrefix(r.URL.Path, "/v1/")
		f.kvTokens = append(f.kvTokens, r.Header.Get("X-Vault-Token"))
		if f.denyKV[api] {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": f.kvSecrets[api], "metadata": map[string]any{"version": 1}}})
	case strings.HasPrefix(r.URL.Path, "/v1/pki/issue/") && r.Method == http.MethodPost:
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.pkiCalls = append(f.pkiCalls, map[string]string{
			"role": strings.TrimPrefix(r.URL.Path, "/v1/pki/issue/"), "common_name": in["common_name"], "ttl": in["ttl"], "token": r.Header.Get("X-Vault-Token"),
		})
		if f.denyPKI {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		if f.pki == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":["role not found"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": f.pki.cert, "private_key": f.pki.key, "ca_chain": []string{f.pki.ca}}})
	case strings.Contains(r.URL.Path, "/roles/") && r.Method == http.MethodGet:
		if f.denyTarget {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		name := f.connName
		if name == "" {
			name = "cass1"
		}
		_, _ = fmt.Fprintf(w, `{"data":{"db_name":%q,"default_ttl":120}}`, name)
	case strings.Contains(r.URL.Path, "/config/") && r.Method == http.MethodGet:
		if f.denyTarget || (f.targetHosts == "" && f.pgURL == "") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		details := map[string]any{"hosts": f.targetHosts, "port": f.targetPort, "tls": f.targetTLS, "username": "bao_admin"}
		plugin := "cassandra-database-plugin"
		if f.pgURL != "" {
			plugin = "postgresql-database-plugin"
			details = map[string]any{"connection_url": f.pgURL}
		}
		if f.plugin != "" {
			plugin = f.plugin
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"plugin_name": plugin, "connection_details": details}})
	case strings.Contains(r.URL.Path, "/creds/") && r.Method == http.MethodGet:
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		mount, role, _ := strings.Cut(path, "/creds/")
		f.credTokens = append(f.credTokens, r.Header.Get("X-Vault-Token"))
		known := false
		for _, name := range f.roles[mount] {
			known = known || name == role
		}
		known = known || f.denyCreds[role] || f.brokenCreds[role] || role == "reports"
		switch {
		case f.denyCreds[role]:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case f.brokenCreds[role]:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"errors":["failed to create user: connection refused"]}`))
		case !known:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"errors":["role %s not found"]}`, role)
		default:
			f.credsSeq++
			lease := fmt.Sprintf("%s/creds/%s/lease%d", mount, role, f.credsSeq)
			f.issuedLease = append(f.issuedLease, lease)
			_, _ = fmt.Fprintf(w, `{"lease_id":%q,"lease_duration":%d,"renewable":false,"data":{"username":"v_userpass_alice_%s_%d","password":"pw-%d-secret"}}`, lease, f.leaseTTL, role, f.credsSeq, f.credsSeq)
		}
	case strings.HasPrefix(r.URL.Path, "/v1/sys/leases/revoke") && r.Method == http.MethodPut:
		pathForm := r.URL.Path != "/v1/sys/leases/revoke"
		if f.revokeForbidden || (f.revokeBodyForbidden && !pathForm) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		if f.revokeError != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"errors":[%q]}`, f.revokeError)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/sys/leases/revoke/")
		if !pathForm {
			var in struct {
				LeaseID string `json:"lease_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			id = in.LeaseID
		}
		if f.goneLeases {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["lease not found"]}`))
			return
		}
		f.revokedLease = append(f.revokedLease, id)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/v1/auth/token/lookup-self":
		_, _ = w.Write([]byte(`{"data":{"display_name":"oidc-jane"}}`))
	case r.URL.Path == "/v1/auth/token/revoke-self":
		f.revoked = append(f.revoked, r.Header.Get("X-Vault-Token"))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// isKV recognises a read of a key/value secret the scenario defined or denied.
func (f *fakeVault) isKV(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	api := strings.TrimPrefix(r.URL.Path, "/v1/")
	_, defined := f.kvSecrets[api]
	return defined || f.denyKV[api]
}

func (f *fakeVault) snapshot() (issued, revoked []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.issued...), append([]string(nil), f.revoked...)
}

type loginWorld struct {
	fv        *fakeVault
	vaultSrv  *httptest.Server
	app       *httptest.Server
	secure    bool
	cookie    string
	flow      string // OIDC flow cookie
	savedFlow string
	oldCookie string
	status    int
	body      string
	header    http.Header
	authURL   string
	mounts    string // -auth-mounts setting
	oidcRole  string
	client    *http.Client

	maxLeases  int
	logs       *syncBuffer
	leaseID    string // id from the last credentials response
	allBodies  strings.Builder
	mainCookie string // the first browser, while another one is in use

	consoleBin   string
	pgBin        string
	kubeBin      string
	strictKube   bool // Kubernetes consoles may not share the server's user
	kubeRole     string
	cqlHost      string // address configured for every console
	cqlHostSet   bool
	clustersFile string
	pairs        map[string]pemPair
	serverCA     string
	cqlPort      int
	allowedHosts []string
	noSkip       bool
	allowUpload  bool
	consoleDir   string
	maxConsoles  int
	ticketTTL    time.Duration
	sessionIdle  time.Duration
	consoleIdle  time.Duration
	reapEvery    time.Duration
	stopReaper   context.CancelFunc
	ticket       string
	ws           *websocket.Conn
	wsCancel     context.CancelFunc
	wsOut        *syncBuffer
	wsDone       chan struct{}
	dialStatus   int
}

// syncBuffer lets the handler goroutines and the steps share one log.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const publicURL = "https://leaseway.example.com"

func (w *loginWorld) startApp() error {
	if w.stopReaper != nil {
		w.stopReaper()
	}
	if w.app != nil {
		w.app.Close()
	}
	vc, err := vault.New(w.vaultSrv.URL)
	if err != nil {
		return err
	}
	idle := 30 * time.Minute
	if w.sessionIdle > 0 {
		idle = w.sessionIdle
	}
	store, err := session.NewStore(session.Options{IdleTimeout: idle, MaxLifetime: 8 * time.Hour})
	if err != nil {
		return err
	}
	args := []string{"-auth-mounts", w.mounts, "-public-url", publicURL}
	if h := w.configuredHost(); h != "" {
		args = append(args, "-cql-host", h, "-cql-port", strconv.Itoa(w.configuredPort()))
	}
	if w.clustersFile != "" {
		args = append(args, "-clusters-file", w.clustersFile)
	}
	cfg, err := config.Load(args, func(string) string { return "" })
	if err != nil {
		return err
	}
	w.cookie, w.flow = "", "" // a new server has a new session store
	if w.consoleBin == "" {
		dir := w.consoleDir
		if dir == "" {
			var err error
			if dir, err = os.MkdirTemp("", "leaseway-bdd-"); err != nil {
				return err
			}
		}
		w.consoleDir = dir
		w.consoleBin = filepath.Join(dir, "cqlai")
		if err := os.WriteFile(w.consoleBin, []byte(fakeConsoleProgram), 0o755); err != nil {
			return err
		}
		w.pgBin = filepath.Join(dir, "psql")
		if err := os.WriteFile(w.pgBin, []byte(fakePostgresProgram), 0o755); err != nil {
			return err
		}
		w.kubeBin = filepath.Join(dir, "shell")
		if err := os.WriteFile(w.kubeBin, []byte(fakeKubeShell), 0o755); err != nil {
			return err
		}
	}
	w.logs = &syncBuffer{}
	application := web.New(web.Deps{
		Auth: vc, Store: store, SecureCookie: w.secure, MaxLeases: w.maxLeases, ReapEvery: w.reapEvery,
		Log:        slog.New(slog.NewJSONHandler(w.logs, nil)),
		AuthMounts: cfg.AuthMounts, PublicURL: cfg.PublicURL, OIDCRole: w.oidcRole,
		Console: web.ConsoleDeps{
			Engines: console.Engines{
				console.EngineCassandra:  console.Cassandra{Binary: w.consoleBin},
				console.EnginePostgres:   console.Postgres{Binary: w.pgBin},
				console.EngineKubernetes: console.Kubernetes{Shell: w.kubeBin},
			},
			Clusters: cfg.Clusters, TLS: console.TLS{CAFile: w.serverCA},
			AllowSharedKubeUID: !w.strictKube,
			MaxPerSession:      w.maxConsoles, TicketTTL: w.ticketTTL, AllowedHosts: w.allowedHosts, DisallowSkipVerify: w.noSkip, AllowUpload: w.allowUpload,
			IdleTimeout: w.consoleIdle,
		},
	})
	w.app = httptest.NewServer(application.Handler())
	// Only scenarios that set a sweep interval run the reaper, so the others
	// stay deterministic.
	if w.reapEvery > 0 {
		var ctx context.Context
		ctx, w.stopReaper = context.WithCancel(context.Background())
		application.StartReaper(ctx)
	}
	return nil
}

// send performs one request and remembers the response. The session cookie is
// tracked by hand so scenarios can swap or drop it.
func (w *loginWorld) send(method, path, body string, csrf bool) error {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, w.app.URL+path, rd)
	if err != nil {
		return err
	}
	if csrf {
		req.Header.Set("X-Leaseway-CSRF", "1")
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if w.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: w.cookie})
	}
	if w.flow != "" {
		req.AddCookie(&http.Cookie{Name: "leaseway_oidc", Value: w.flow})
	}
	res, err := w.noRedirect().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	w.status, w.body, w.header = res.StatusCode, string(b), res.Header
	w.allBodies.WriteString(w.body)
	for _, c := range res.Cookies() {
		target := &w.cookie
		if c.Name == "leaseway_oidc" {
			target = &w.flow
		} else if c.Name != sessionCookie {
			continue
		}
		if c.MaxAge < 0 || c.Value == "" {
			*target = ""
		} else {
			*target = c.Value
		}
	}
	return nil
}

func (w *loginWorld) configuredHost() string {
	if w.cqlHostSet {
		return w.cqlHost
	}
	return "db.example"
}

func (w *loginWorld) configuredPort() int {
	if w.cqlPort != 0 {
		return w.cqlPort
	}
	return 9042
}

// noRedirect returns a client that reports redirects instead of following
// them, because the OIDC callback answers with one.
func (w *loginWorld) noRedirect() *http.Client {
	if w.client == nil {
		w.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return w.client
}

func (w *loginWorld) signIn(user, pass string, csrf bool) error {
	b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	return w.send("POST", "/api/login", string(b), csrf)
}

func (w *loginWorld) signInWith(method, user, pass string) error {
	b, _ := json.Marshal(map[string]string{"method": method, "username": user, "password": pass})
	return w.send("POST", "/api/login", string(b), true)
}

func (w *loginWorld) setCookie() *http.Cookie {
	for _, line := range w.header.Values("Set-Cookie") {
		if strings.HasPrefix(line, sessionCookie+"=") {
			res := http.Response{Header: http.Header{"Set-Cookie": {line}}}
			if cs := res.Cookies(); len(cs) > 0 {
				return cs[0]
			}
		}
	}
	return nil
}

func initLoginSteps(sc *godog.ScenarioContext) {
	w := &loginWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = loginWorld{}
		return ctx, nil
	})
	// Closing twice is harmless, so teardown is safe after an early failure.
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		if w.stopReaper != nil {
			w.stopReaper()
		}
		if w.wsCancel != nil {
			w.wsCancel()
		}
		if w.ws != nil {
			_ = w.ws.CloseNow()
		}
		if w.app != nil {
			w.app.Close()
		}
		if w.consoleDir != "" {
			_ = os.RemoveAll(w.consoleDir)
		}
		if w.vaultSrv != nil {
			w.vaultSrv.Close()
		}
		return ctx, nil
	})

	sc.Step(`^a Vault with the user "([^"]*)" and the password "([^"]*)"$`, func(user, pass string) {
		w.fv = newFakeVault()
		w.fv.addUser("userpass", user, pass)
		w.vaultSrv = httptest.NewServer(w.fv)
	})
	sc.Step(`^Leaseway is running$`, func() error { return w.startApp() })
	sc.Step(`^Leaseway serves over HTTPS$`, func() error {
		w.secure = true
		return w.startApp()
	})
	sc.Step(`^the Vault is down$`, func() { w.vaultSrv.Close() })

	sc.Step(`^I sign in as "([^"]*)" with the password "([^"]*)"$`, func(u, p string) error { return w.signIn(u, p, true) })
	sc.Step(`^I sign in as "([^"]*)" with the password "([^"]*)" without the CSRF header$`, func(u, p string) error {
		return w.signIn(u, p, false)
	})
	sc.Step(`^I am signed in as "([^"]*)"$`, func(user string) error {
		// Used as a Given it signs in; used as a Then it checks. Both need the
		// same end state, so: sign in only when there is no cookie yet.
		return w.ensureSignedIn(user)
	})
	sc.Step(`^I sign in again as "([^"]*)" with the password "([^"]*)"$`, func(u, p string) error {
		w.oldCookie = w.cookie
		return w.signIn(u, p, true)
	})
	sc.Step(`^I send a sign-in request with the body "([^"]*)"$`, func(body string) error {
		return w.send("POST", "/api/login", body, true)
	})
	sc.Step(`^I send a sign-in request with a (\d+) KB password$`, func(kb int) error {
		return w.signIn("alice", strings.Repeat("x", kb*1024), true)
	})
	sc.Step(`^I present the session cookie "([^"]*)"$`, func(v string) { w.cookie = v })
	registerMethodSteps(sc, w)
	sc.Step(`^I sign out$`, func() error { return w.send("POST", "/api/logout", "", true) })
	sc.Step(`^I sign out without the CSRF header$`, func() error { return w.send("POST", "/api/logout", "", false) })

	sc.Step(`^Leaseway answers with status (\d+)$`, func(want int) error {
		if w.status != want {
			return fmt.Errorf("status %d, want %d (body %q)", w.status, want, w.body)
		}
		return nil
	})
	sc.Step(`^the response names the user "([^"]*)"$`, func(user string) error {
		var out struct{ Username string }
		if err := json.Unmarshal([]byte(w.body), &out); err != nil || out.Username != user {
			return fmt.Errorf("body %q does not name %q", w.body, user)
		}
		return nil
	})
	sc.Step(`^the error says "([^"]*)"$`, func(msg string) error {
		var out struct{ Error string }
		if err := json.Unmarshal([]byte(w.body), &out); err != nil || out.Error != msg {
			return fmt.Errorf("body %q, want error %q", w.body, msg)
		}
		return nil
	})
	sc.Step(`^nothing in the response contains the Vault token$`, func() error {
		issued, _ := w.fv.snapshot()
		if len(issued) == 0 {
			return fmt.Errorf("the Vault issued no token, so this check would prove nothing")
		}
		all := w.body + fmt.Sprint(w.header)
		for _, t := range issued {
			if strings.Contains(all, t) {
				return fmt.Errorf("response leaks token %q", t)
			}
		}
		return nil
	})
	sc.Step(`^the session cookie is HttpOnly and SameSite Strict$`, func() error {
		c := w.setCookie()
		if c == nil {
			return fmt.Errorf("no session cookie set")
		}
		if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
			return fmt.Errorf("cookie is HttpOnly=%v SameSite=%v", c.HttpOnly, c.SameSite)
		}
		return nil
	})
	sc.Step(`^the session cookie is (not )?marked Secure$`, func(not string) error {
		c := w.setCookie()
		if c == nil {
			return fmt.Errorf("no session cookie set")
		}
		if c.Secure != (not == "") {
			return fmt.Errorf("cookie Secure=%v", c.Secure)
		}
		return nil
	})
	sc.Step(`^no session cookie is set$`, func() error {
		if c := w.setCookie(); c != nil && c.Value != "" {
			return fmt.Errorf("unexpected session cookie")
		}
		return nil
	})
	sc.Step(`^I am not signed in$`, func() error {
		status, err := w.whoami(w.cookie)
		if err != nil {
			return err
		}
		if status != http.StatusUnauthorized {
			return fmt.Errorf("session check returned %d, want 401", status)
		}
		return nil
	})
	sc.Step(`^the previous session is no longer valid$`, func() error {
		status, err := w.whoami(w.oldCookie)
		if err != nil {
			return err
		}
		if status != http.StatusUnauthorized {
			return fmt.Errorf("old session returned %d, want 401", status)
		}
		return nil
	})
	sc.Step(`^sessions idle out after (\d+) milliseconds and are swept every (\d+) milliseconds$`, func(idle, every int) {
		w.sessionIdle = time.Duration(idle) * time.Millisecond
		w.reapEvery = time.Duration(every) * time.Millisecond
	})
	sc.Step(`^consoles close after (\d+) milliseconds without typing$`, func(ms int) { w.consoleIdle = time.Duration(ms) * time.Millisecond })
	sc.Step(`^I keep using the session for (\d+) milliseconds$`, func(ms int) error {
		end := time.Now().Add(time.Duration(ms) * time.Millisecond)
		for time.Now().Before(end) {
			if status, err := w.whoami(w.cookie); err != nil || status != http.StatusOK {
				return fmt.Errorf("session check returned %d, err %v", status, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	})
	sc.Step(`^I am still signed in$`, func() error {
		status, err := w.whoami(w.cookie)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("session check returned %d, want 200", status)
		}
		return nil
	})
	sc.Step(`^the Vault soon revokes the latest token$`, func() error {
		deadline := time.Now().Add(5 * time.Second)
		err := w.expectRevoked(-1)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
			err = w.expectRevoked(-1)
		}
		return err
	})
	sc.Step(`^the Vault has revoked the latest token$`, func() error { return w.expectRevoked(-1) })
	sc.Step(`^the Vault has revoked the first token$`, func() error { return w.expectRevoked(0) })
	sc.Step(`^the Vault has not revoked any token$`, func() error {
		if _, revoked := w.fv.snapshot(); len(revoked) != 0 {
			return fmt.Errorf("revoked %v, want none", revoked)
		}
		return nil
	})
}

// whoami asks for the current session with a given cookie and returns the
// status, restoring the scenario's own response and cookie afterwards.
func (w *loginWorld) whoami(cookie string) (int, error) {
	req, _ := http.NewRequest("GET", w.app.URL+"/api/session", bytes.NewReader(nil))
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, nil
}

func (w *loginWorld) ensureSignedIn(user string) error {
	if w.cookie == "" {
		if err := w.signIn(user, w.fv.users["userpass"][user], true); err != nil {
			return err
		}
	}
	status, err := w.whoami(w.cookie)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("session check returned %d, want 200", status)
	}
	return nil
}

func (w *loginWorld) expectRevoked(index int) error {
	issued, revoked := w.fv.snapshot()
	if len(issued) == 0 {
		return fmt.Errorf("the Vault issued no token")
	}
	want := issued[0]
	if index < 0 {
		want = issued[len(issued)-1]
	}
	for _, r := range revoked {
		if r == want {
			return nil
		}
	}
	return fmt.Errorf("token %q was not revoked (revoked: %v)", want, revoked)
}

func registerMethodSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^the Vault shows the auth methods "([^"]*)"$`, func(list string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.listing = map[string]string{}
		for _, item := range strings.Split(list, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			typ, path, _ := strings.Cut(item, ":")
			if path == "" {
				path = typ
			}
			w.fv.listing[path+"/"] = typ
		}
	})
	sc.Step(`^the Vault has the user "([^"]*)" with the password "([^"]*)" on "([^"]*)"$`, func(user, pass, mount string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.addUser(mount, user, pass)
	})
	sc.Step(`^Leaseway is configured with the sign-in methods "([^"]*)"$`, func(v string) error {
		w.mounts = v
		return w.startApp()
	})
	sc.Step(`^Leaseway uses the OIDC role "([^"]*)"$`, func(role string) error {
		w.oidcRole = role
		return w.startApp()
	})
	sc.Step(`^the Vault leaves the user name out of login responses$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.hideName = true
	})
	registerDiscoverySteps(sc, w)
	registerLeaseSteps(sc, w)
	registerConsoleSteps(sc, w)
	registerTargetSteps(sc, w)
	registerClusterSteps(sc, w)
	registerKubernetesSteps(sc, w)
	registerCertSteps(sc, w)
	sc.Step(`^the Vault gives no sign-in address because it does not accept the role or the redirect address$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.oidcRefuse = true
	})
	sc.Step(`^I ask for the sign-in methods$`, func() error { return w.send("GET", "/api/auth/methods", "", false) })
	sc.Step(`^the methods offered are "([^"]*)"$`, func(want string) error {
		var got []struct{ Type, Path string }
		if err := json.Unmarshal([]byte(w.body), &got); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		var parts []string
		for _, m := range got {
			parts = append(parts, m.Type+":"+m.Path)
		}
		if have := strings.Join(parts, ", "); have != want {
			return fmt.Errorf("offered %q, want %q", have, want)
		}
		return nil
	})
	sc.Step(`^I sign in with the method "([^"]*)" as "([^"]*)" with the password "([^"]*)"$`, func(method, u, p string) error {
		return w.signInWith(method, u, p)
	})

	// OIDC
	sc.Step(`^I start an OIDC sign-in with the method "([^"]*)"$`, func(method string) error {
		b, _ := json.Marshal(map[string]string{"method": method})
		if err := w.send("POST", "/api/login/oidc", string(b), true); err != nil {
			return err
		}
		var out struct {
			AuthURL string `json:"auth_url"`
		}
		_ = json.Unmarshal([]byte(w.body), &out)
		w.authURL = out.AuthURL
		return nil
	})
	sc.Step(`^the response sends the browser to the identity provider$`, func() error {
		if !strings.HasPrefix(w.authURL, "https://idp.example.com/authorize?") {
			return fmt.Errorf("auth_url is %q", w.authURL)
		}
		return nil
	})
	sc.Step(`^the Vault was asked for the role "([^"]*)" and the redirect address "([^"]*)"$`, func(role, redirect string) error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.oidcStarts) == 0 {
			return fmt.Errorf("the Vault was not asked to start a sign-in")
		}
		got := w.fv.oidcStarts[len(w.fv.oidcStarts)-1]
		if got["role"] != role || got["redirect_uri"] != redirect {
			return fmt.Errorf("Vault was asked for %v", got)
		}
		return nil
	})
	sc.Step(`^the sign-in flow cookie is HttpOnly and SameSite Lax$`, func() error {
		for _, c := range (&http.Response{Header: w.header}).Cookies() {
			if c.Name == "leaseway_oidc" {
				if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
					return fmt.Errorf("flow cookie is HttpOnly=%v SameSite=%v", c.HttpOnly, c.SameSite)
				}
				return nil
			}
		}
		return fmt.Errorf("no sign-in flow cookie set")
	})
	sc.Step(`^the identity provider sends the browser back with the code "([^"]*)"$`, func(code string) error {
		return w.callback(w.stateFromAuthURL(), code, "")
	})
	sc.Step(`^the identity provider sends the browser back with the state "([^"]*)" and the code "([^"]*)"$`, func(state, code string) error {
		return w.callback(state, code, "")
	})
	sc.Step(`^the identity provider sends the browser back with the error "([^"]*)"$`, func(e string) error {
		return w.callback("", "", e)
	})
	sc.Step(`^I keep a copy of the sign-in flow cookie$`, func() { w.savedFlow = w.flow })
	sc.Step(`^the browser presents the copied sign-in flow cookie again$`, func() { w.flow = w.savedFlow })
	sc.Step(`^the browser has lost its sign-in flow cookie$`, func() { w.flow = "" })
	sc.Step(`^Leaseway sends the browser to "([^"]*)"$`, func(loc string) error {
		if w.status != http.StatusSeeOther {
			return fmt.Errorf("status %d, want 303", w.status)
		}
		if got := w.header.Get("Location"); got != loc {
			return fmt.Errorf("redirected to %q, want %q", got, loc)
		}
		return nil
	})
	sc.Step(`^the Vault received the same nonce when starting and finishing$`, func() error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.oidcStarts) == 0 || len(w.fv.oidcNonces) == 0 {
			return fmt.Errorf("no start or callback reached the Vault")
		}
		start, end := w.fv.oidcStarts[0]["client_nonce"], w.fv.oidcNonces[0]
		if start == "" || start != end {
			return fmt.Errorf("start nonce %q, callback nonce %q", start, end)
		}
		return nil
	})
}

func (w *loginWorld) stateFromAuthURL() string {
	u, err := url.Parse(w.authURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("state")
}

func (w *loginWorld) callback(state, code, errParam string) error {
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	if code != "" {
		q.Set("code", code)
	}
	if errParam != "" {
		q.Set("error", errParam)
	}
	return w.send("GET", "/oidc/callback?"+q.Encode(), "", false)
}

func registerDiscoverySteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^the Vault has the secret mounts "([^"]*)"$`, func(list string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		for _, item := range strings.Split(list, ",") {
			path, typ, _ := strings.Cut(strings.TrimSpace(item), ":")
			w.fv.secretMounts[path] = typ
		}
	})
	sc.Step(`^the database mount "([^"]*)" has the roles "([^"]*)"$`, func(mount, list string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		roles := []string{}
		for _, r := range strings.Split(list, ",") {
			if r = strings.TrimSpace(r); r != "" {
				roles = append(roles, r)
			}
		}
		w.fv.roles[mount] = roles
	})
	sc.Step(`^the Vault does not allow my token to list mounts$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyMounts = true
	})
	sc.Step(`^the Vault does not allow my token to list the roles of "([^"]*)"$`, func(mount string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyRoles[mount] = true
	})
	sc.Step(`^I list the mounts$`, func() error { return w.send("GET", "/api/mounts", "", false) })
	sc.Step(`^I list the roles of the mount "([^"]*)"$`, func(mount string) error {
		return w.send("GET", "/api/mounts/"+url.PathEscape(mount)+"/roles", "", false)
	})
	sc.Step(`^the mounts listed are "([^"]*)"$`, func(want string) error {
		var got []struct{ Path string }
		if err := json.Unmarshal([]byte(w.body), &got); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		var paths []string
		for _, m := range got {
			paths = append(paths, m.Path)
		}
		if have := strings.Join(paths, ", "); have != want {
			return fmt.Errorf("listed %q, want %q", have, want)
		}
		return nil
	})
	sc.Step(`^the roles listed are "([^"]*)"$`, func(want string) error {
		var got []string
		if err := json.Unmarshal([]byte(w.body), &got); err != nil || got == nil {
			return fmt.Errorf("body %q is not a list (%v)", w.body, err)
		}
		if have := strings.Join(got, ", "); have != want {
			return fmt.Errorf("listed %q, want %q", have, want)
		}
		return nil
	})
	sc.Step(`^the Vault was asked with the token from my sign-in$`, func() error {
		issued, _ := w.fv.snapshot()
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.listTokens) == 0 || len(issued) == 0 {
			return fmt.Errorf("the Vault was not asked, or issued no token")
		}
		for _, t := range w.fv.listTokens {
			if t != issued[len(issued)-1] {
				return fmt.Errorf("listing used token %q, want the sign-in token", t)
			}
		}
		return nil
	})
	sc.Step(`^the error says "([^"]*)" for the listing$`, func(msg string) error {
		var out struct{ Error string }
		if err := json.Unmarshal([]byte(w.body), &out); err != nil || out.Error != msg {
			return fmt.Errorf("body %q, want error %q", w.body, msg)
		}
		return nil
	})
}

func registerLeaseSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^Leaseway allows (\d+) credentials? per session$`, func(n int) error {
		w.maxLeases = n
		return w.startApp()
	})
	sc.Step(`^the Vault refuses credentials for the role "([^"]*)"$`, func(role string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyCreds[role] = true
	})
	sc.Step(`^the database fails to create credentials for the role "([^"]*)"$`, func(role string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.brokenCreds[role] = true
	})
	sc.Step(`^the policy allows revoking only with the lease in the path$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.revokeBodyForbidden = true
	})
	sc.Step(`^the policy does not allow revoking$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.revokeForbidden = true
	})
	sc.Step(`^the database refuses to remove the user with the message "([^"]*)"$`, func(msg string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.revokeError = msg
	})
	sc.Step(`^the Vault has already expired every lease$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.goneLeases = true
	})

	request := func(role, mount string, csrf bool) error {
		path := "/api/mounts/" + url.PathEscape(mount) + "/roles/" + url.PathEscape(role) + "/leases"
		if err := w.send("POST", path, "", csrf); err != nil {
			return err
		}
		var out struct{ ID string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.ID != "" {
			w.leaseID = out.ID
		}
		return nil
	}
	sc.Step(`^I request credentials for the role "([^"]*)" on the mount "([^"]*)"$`, func(role, mount string) error {
		return request(role, mount, true)
	})
	sc.Step(`^I request credentials for the role "([^"]*)" on the mount "([^"]*)" without the CSRF header$`, func(role, mount string) error {
		return request(role, mount, false)
	})
	sc.Step(`^I list my credentials$`, func() error { return w.send("GET", "/api/leases", "", false) })
	sc.Step(`^I revoke the credential I was just given$`, func() error {
		return w.send("DELETE", "/api/leases/"+url.PathEscape(w.leaseID), "", true)
	})
	sc.Step(`^I revoke the credential "([^"]*)"$`, func(id string) error {
		return w.send("DELETE", "/api/leases/"+url.PathEscape(id), "", true)
	})
	sc.Step(`^another browser signs in as "([^"]*)" with the password "([^"]*)"$`, func(u, p string) error {
		w.mainCookie, w.cookie = w.cookie, ""
		return w.signIn(u, p, true)
	})
	sc.Step(`^I go back to the first browser$`, func() { w.cookie = w.mainCookie })

	sc.Step(`^the response describes a credential for the role "([^"]*)" on the mount "([^"]*)"$`, func(role, mount string) error {
		var out struct {
			ID, Mount, Role, Username string
			TTLSeconds                int64  `json:"ttl_seconds"`
			ExpiresAt                 string `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(w.body), &out); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		if out.Role != role || out.Mount != mount || !strings.HasPrefix(out.Username, "v_userpass_alice_"+role) {
			return fmt.Errorf("unexpected credential %+v", out)
		}
		if out.TTLSeconds <= 0 || out.TTLSeconds > 120 || out.ExpiresAt == "" {
			return fmt.Errorf("unexpected lifetime in %+v", out)
		}
		return nil
	})
	sc.Step(`^the credential id is an opaque handle, not the Vault lease$`, func() error {
		if w.leaseID == "" || strings.ContainsAny(w.leaseID, "/ ") || strings.Contains(w.leaseID, "lease") {
			return fmt.Errorf("credential id %q looks like a Vault lease", w.leaseID)
		}
		return nil
	})
	sc.Step(`^no password has been sent to the browser$`, func() error {
		if strings.Contains(w.allBodies.String(), "-secret") || strings.Contains(strings.ToLower(w.allBodies.String()), "password") {
			return fmt.Errorf("a response contains a password: %s", w.allBodies.String())
		}
		return nil
	})
	sc.Step(`^nothing Leaseway logged contains the password$`, func() error {
		if out := w.logs.String(); strings.Contains(out, "-secret") {
			return fmt.Errorf("log leaks a password: %s", out)
		} else if !strings.Contains(out, "credentials issued") {
			return fmt.Errorf("log has no sign that credentials were issued, so this check proves nothing: %s", out)
		}
		return nil
	})
	sc.Step(`^my list holds (\d+) credentials?$`, func(n int) error {
		var out []json.RawMessage
		if err := json.Unmarshal([]byte(w.body), &out); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		if len(out) != n {
			return fmt.Errorf("list holds %d, want %d", len(out), n)
		}
		return nil
	})
	sc.Step(`^the Vault was asked for credentials with the token from my sign-in$`, func() error {
		issued, _ := w.fv.snapshot()
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.credTokens) == 0 || len(issued) == 0 {
			return fmt.Errorf("no credentials request reached the Vault")
		}
		for _, t := range w.fv.credTokens {
			if t != issued[len(issued)-1] {
				return fmt.Errorf("credentials were requested with token %q", t)
			}
		}
		return nil
	})
	sc.Step(`^the Vault has revoked (\d+) leases?$`, func(n int) error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.revokedLease) != n {
			return fmt.Errorf("revoked %v, want %d", w.fv.revokedLease, n)
		}
		return nil
	})
	sc.Step(`^the revoked lease is the one that was issued$`, func() error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.revokedLease) == 0 || len(w.fv.issuedLease) == 0 || w.fv.revokedLease[0] != w.fv.issuedLease[0] {
			return fmt.Errorf("issued %v, revoked %v", w.fv.issuedLease, w.fv.revokedLease)
		}
		return nil
	})
}

// fakeConsoleProgram stands in for cqlai: it reports how it was started and
// answers a few commands, so the tests need no database.
const fakeConsoleProgram = `#!/bin/sh
echo "ARGS=[$*]"
echo "USER=$CQLAI_USERNAME HOST=$CQLAI_HOST PORT=$CQLAI_PORT PASSLEN=${#CQLAI_PASSWORD}"
case "$(cat "$CQLAI_CONFIG_FILE")" in *enabled*) echo "TLS=on" ;; *) echo "TLS=off" ;; esac
case "$(cat "$CQLAI_CONFIG_FILE")" in *insecureSkipVerify*) echo "SKIP=on" ;; *) echo "SKIP=off" ;; esac
echo "CA=$(sed -n 's/.*"caPath":"\([^"]*\)".*/\1/p' "$CQLAI_CONFIG_FILE")"
cert=$(sed -n 's/.*"certPath":"\([^"]*\)".*/\1/p' "$CQLAI_CONFIG_FILE")
key=$(sed -n 's/.*"keyPath":"\([^"]*\)".*/\1/p' "$CQLAI_CONFIG_FILE")
if [ -n "$cert" ] && grep -q "BEGIN CERTIFICATE" "$cert"; then echo "CLIENTCERT=ok SIG=$(sed -n 2p "$cert" | cut -c1-16)"; fi
if [ -n "$key" ] && grep -q "PRIVATE KEY" "$key"; then echo "CLIENTKEY=ok"; fi
case "$(env)" in *"PRIVATE KEY"*) echo "KEY_IN_ENV=yes" ;; esac
echo "PID=$$"
while read line; do
  case "$line" in
    exit) exit 0 ;;
    size) stty size ;;
    *) echo "ran: $line" ;;
  esac
done
`

// fakePostgresProgram stands in for psql the same way.
const fakePostgresProgram = `#!/bin/sh
echo "ARGS=[$*]"
echo "PGHOST=$PGHOST PGPORT=$PGPORT PGUSER=$PGUSER PGDATABASE=$PGDATABASE PGSSLMODE=$PGSSLMODE PASSLEN=${#PGPASSWORD}"
echo "ROOT=${PGSSLROOTCERT:-none}"
echo "PID=$$"
while read line; do
  case "$line" in
    exit) exit 0 ;;
    *) echo "ran: $line" ;;
  esac
done
`

func registerConsoleSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^the console program is missing$`, func() error {
		w.consoleBin = "/nonexistent/cqlai"
		w.pgBin = "/nonexistent/psql"
		return w.startApp()
	})
	sc.Step(`^Leaseway allows (\d+) consoles? per session$`, func(n int) error {
		w.maxConsoles = n
		return w.startApp()
	})
	sc.Step(`^console tickets last (\d+) milliseconds$`, func(ms int) error {
		w.ticketTTL = time.Duration(ms) * time.Millisecond
		return w.startApp()
	})
	sc.Step(`^the Vault issues credentials that last (\d+) seconds?$`, func(n int) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.leaseTTL = n
	})
	sc.Step(`^I wait (\d+) milliseconds$`, func(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) })

	ask := func(id string, csrf bool) error {
		if err := w.send("POST", "/api/leases/"+url.PathEscape(id)+"/console", "", csrf); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	}
	sc.Step(`^I ask for a console on my credential$`, func() error { return ask(w.leaseID, true) })
	sc.Step(`^I ask for a console on my credential without the CSRF header$`, func() error { return ask(w.leaseID, false) })
	sc.Step(`^I ask for a console on the credential "([^"]*)"$`, func(id string) error { return ask(id, true) })
	sc.Step(`^I have a console ticket$`, func() error {
		if err := ask(w.leaseID, true); err != nil {
			return err
		}
		if w.ticket == "" {
			return fmt.Errorf("no ticket in %q", w.body)
		}
		return nil
	})
	sc.Step(`^the response holds a console ticket$`, func() error {
		if w.status != http.StatusCreated || w.ticket == "" {
			return fmt.Errorf("status %d, ticket %q, body %q", w.status, w.ticket, w.body)
		}
		return nil
	})

	sc.Step(`^I open the console$`, func() error { return w.dial(w.ticket, w.app.URL, true) })
	sc.Step(`^I open the console from the origin "([^"]*)"$`, func(origin string) error { return w.dial(w.ticket, origin, true) })
	sc.Step(`^I open the console without an origin$`, func() error { return w.dial(w.ticket, "", true) })
	sc.Step(`^I open the console without signing in$`, func() error { return w.dial(w.ticket, w.app.URL, false) })
	sc.Step(`^I open the console with the ticket "([^"]*)"$`, func(t string) error { return w.dial(t, w.app.URL, true) })
	sc.Step(`^the console is refused with status (\d+)$`, func(want int) error {
		if w.dialStatus != want {
			return fmt.Errorf("console answered %d, want %d", w.dialStatus, want)
		}
		return nil
	})
	sc.Step(`^the console is open$`, func() error {
		if w.dialStatus != http.StatusSwitchingProtocols {
			return fmt.Errorf("console answered %d, want 101", w.dialStatus)
		}
		return nil
	})
	sc.Step(`^the console prints "([^"]*)"$`, func(want string) error { return w.waitOutput(want, true) })
	sc.Step(`^the console never prints "([^"]*)"$`, func(not string) error {
		if strings.Contains(w.wsOut.String(), not) {
			return fmt.Errorf("console printed %q: %s", not, w.wsOut.String())
		}
		return nil
	})
	sc.Step(`^I type the line "([^"]*)"$`, func(line string) error {
		return w.ws.Write(context.Background(), websocket.MessageBinary, []byte(line+"\n"))
	})
	sc.Step(`^I resize the terminal to (\d+) columns and (\d+) rows$`, func(c, r int) error {
		msg, _ := json.Marshal(map[string]any{"type": "resize", "cols": c, "rows": r})
		return w.ws.Write(context.Background(), websocket.MessageText, msg)
	})
	sc.Step(`^I close the console$`, func() error { return w.ws.Close(websocket.StatusNormalClosure, "bye") })
	sc.Step(`^the console connection ends$`, func() error {
		select {
		case <-w.wsDone:
			return nil
		case <-time.After(6 * time.Second):
			return fmt.Errorf("the console connection stayed open; output so far: %s", w.wsOut.String())
		}
	})
	sc.Step(`^the console program has stopped$`, func() error {
		m := regexp.MustCompile(`PID=(\d+)`).FindStringSubmatch(w.wsOut.String())
		if m == nil {
			return fmt.Errorf("the program never reported its process id: %s", w.wsOut.String())
		}
		pid, _ := strconv.Atoi(m[1])
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if syscall.Kill(pid, 0) != nil {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("process %d is still running", pid)
	})
	sc.Step(`^my credential is gone and revoked$`, func() error {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if err := w.send("GET", "/api/leases", "", false); err != nil {
				return err
			}
			var list []json.RawMessage
			_ = json.Unmarshal([]byte(w.body), &list)
			w.fv.mu.Lock()
			revoked := len(w.fv.revokedLease)
			w.fv.mu.Unlock()
			if len(list) == 0 && revoked > 0 {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("the credential was not removed and revoked (list %s)", w.body)
	})
	sc.Step(`^my credential is still listed$`, func() error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []json.RawMessage
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 {
			return fmt.Errorf("list is %s", w.body)
		}
		return nil
	})
}

func (w *loginWorld) dial(ticket, origin string, cookie bool) error {
	u := "ws" + strings.TrimPrefix(w.app.URL, "http") + "/console/" + url.PathEscape(ticket)
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	if cookie && w.cookie != "" {
		hdr.Set("Cookie", sessionCookie+"="+w.cookie)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		w.dialStatus = 0
		if resp != nil {
			w.dialStatus = resp.StatusCode
		}
		return nil
	}
	w.dialStatus = http.StatusSwitchingProtocols
	w.ws = c
	w.wsOut = &syncBuffer{}
	w.wsDone = make(chan struct{})
	var rctx context.Context
	rctx, w.wsCancel = context.WithCancel(context.Background())
	out, done := w.wsOut, w.wsDone
	go func() {
		defer close(done)
		for {
			_, data, err := c.Read(rctx)
			if err != nil {
				return
			}
			_, _ = out.Write(data)
		}
	}()
	return nil
}

func (w *loginWorld) waitOutput(want string, present bool) error {
	if w.wsOut == nil {
		return fmt.Errorf("the console was never opened (status %d)", w.dialStatus)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(w.wsOut.String(), want) == present {
			return nil
		}
		time.Sleep(30 * time.Millisecond)
	}
	return fmt.Errorf("console output never contained %q: %s", want, w.wsOut.String())
}

func registerClusterSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^Leaseway has this clusters file:$`, func(doc *godog.DocString) error {
		if w.consoleDir == "" {
			dir, err := os.MkdirTemp("", "leaseway-bdd-")
			if err != nil {
				return err
			}
			w.consoleDir = dir
			w.consoleBin = "" // let startApp write the programs into this directory
		}
		w.clustersFile = filepath.Join(w.consoleDir, "clusters.yaml")
		content := strings.NewReplacer("$CERT_FILE", filepath.Join(w.consoleDir, "client.pem"), "$KEY_FILE", filepath.Join(w.consoleDir, "client.key")).Replace(doc.Content)
		if err := os.WriteFile(w.clustersFile, []byte(content), 0o600); err != nil {
			return err
		}
		w.cqlHost, w.cqlHostSet = "", true // only the file defines clusters
		return w.startApp()
	})
	sc.Step(`^Leaseway uses the server-wide CA "([^"]*)"$`, func(path string) error {
		w.serverCA = path
		return w.startApp()
	})
	sc.Step(`^I list the clusters$`, func() error { return w.send("GET", "/api/clusters", "", false) })
	sc.Step(`^the clusters listed are "([^"]*)"$`, func(want string) error {
		var got []struct {
			Name, Engine, Address string
			TLS, Verify           bool
		}
		if err := json.Unmarshal([]byte(w.body), &got); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		var parts []string
		for _, c := range got {
			mode := "plain"
			if c.TLS && c.Verify {
				mode = "verified"
			} else if c.TLS {
				mode = "unverified"
			}
			parts = append(parts, fmt.Sprintf("%s %s %s %s", c.Name, c.Engine, c.Address, mode))
		}
		if have := strings.Join(parts, ", "); have != want {
			return fmt.Errorf("listed %q, want %q", have, want)
		}
		return nil
	})
	sc.Step(`^I ask for a console on my credential in the cluster "([^"]*)"$`, func(name string) error {
		b, _ := json.Marshal(map[string]any{"cluster": name})
		if err := w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	})
	sc.Step(`^I ask for a console on my credential in the cluster "([^"]*)" and also type the host "([^"]*)"$`, func(name, host string) error {
		b, _ := json.Marshal(map[string]any{"cluster": name, "host": host})
		return w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true)
	})
	sc.Step(`^my credential is served by the cluster "([^"]*)"$`, func(name string) error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []struct {
			Target *struct{ Cluster, Source string }
		}
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 || list[0].Target == nil {
			return fmt.Errorf("list is %s", w.body)
		}
		if t := list[0].Target; t.Cluster != name || t.Source != "cluster" {
			return fmt.Errorf("served by cluster %q (source %q), want %q", t.Cluster, t.Source, name)
		}
		return nil
	})
	sc.Step(`^the Vault names the connection of the role "([^"]*)" "([^"]*)"$`, func(role, conn string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.connName = conn
	})
}

func registerTargetSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^Leaseway has no database address configured$`, func() error {
		w.cqlHost, w.cqlHostSet = "", true
		return w.startApp()
	})
	sc.Step(`^Leaseway is configured with the database "([^"]*)" on port (\d+)$`, func(host string, port int) error {
		w.cqlHost, w.cqlHostSet, w.cqlPort = host, true, port
		return w.startApp()
	})
	sc.Step(`^Leaseway only lets users type the hosts "([^"]*)"$`, func(list string) error {
		w.allowedHosts = nil
		for _, h := range strings.Split(list, ",") {
			w.allowedHosts = append(w.allowedHosts, strings.TrimSpace(h))
		}
		return w.startApp()
	})
	sc.Step(`^the Vault knows the database at "([^"]*)" on port (\d+) with TLS (on|off)$`, func(hosts string, port int, tls string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.targetHosts, w.fv.targetPort, w.fv.targetTLS = hosts, port, tls == "on"
	})
	sc.Step(`^the Vault does not let users read database connections$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyTarget = true
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" port (\d+) with TLS and no certificate check$`, func(host string, port int) error {
		b, _ := json.Marshal(map[string]any{"host": host, "port": port, "tls": true, "skip_verify": true})
		if err := w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" port (\d+) without TLS but no certificate check$`, func(host string, port int) error {
		b, _ := json.Marshal(map[string]any{"host": host, "port": port, "tls": false, "skip_verify": true})
		return w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true)
	})
	sc.Step(`^Leaseway does not let users skip the certificate check$`, func() error {
		w.noSkip = true
		return w.startApp()
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" port (\d+) (with|without) TLS$`, func(host string, port int, tls string) error {
		b, _ := json.Marshal(map[string]any{"host": host, "port": port, "tls": tls == "with"})
		if err := w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	})
	sc.Step(`^my credential connects to "([^"]*)" as set by "([^"]*)"$`, func(addr, source string) error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []struct {
			Target *struct {
				Host   string
				Port   int
				Source string
			}
		}
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 || list[0].Target == nil {
			return fmt.Errorf("list %s has no address", w.body)
		}
		t := list[0].Target
		if got := fmt.Sprintf("%s:%d", t.Host, t.Port); got != addr || t.Source != source {
			return fmt.Errorf("credential connects to %s (%s), want %s (%s)", got, t.Source, addr, source)
		}
		return nil
	})
	sc.Step(`^my credential connects without checking the certificate$`, func() error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []struct {
			Target *struct {
				TLS        bool
				SkipVerify bool `json:"skip_verify"`
			}
		}
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 || list[0].Target == nil || !list[0].Target.TLS || !list[0].Target.SkipVerify {
			return fmt.Errorf("list is %s", w.body)
		}
		return nil
	})
	sc.Step(`^the Vault knows the PostgreSQL database at "([^"]*)" on port (\d+) named "([^"]*)" with sslmode "([^"]*)"$`, func(host string, port int, db, mode string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.pgURL = fmt.Sprintf("postgresql://{{username}}:{{password}}@%s:%d/%s?sslmode=%s", host, port, db, mode)
	})
	sc.Step(`^the Vault connection uses the unsupported plugin "([^"]*)"$`, func(plugin string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.plugin = plugin
		if w.fv.targetHosts == "" {
			w.fv.targetHosts = "x.internal"
			w.fv.targetPort = 1
		}
	})
	askBody := func(body map[string]any) error {
		b, _ := json.Marshal(body)
		if err := w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	}
	sc.Step(`^I ask for a PostgreSQL console at "([^"]*)" port (\d+) on the database "([^"]*)" (with|without) TLS(?: and (no) certificate check)?$`, func(host string, port int, db, tls, skip string) error {
		return askBody(map[string]any{"engine": "postgres", "host": host, "port": port, "database": db, "tls": tls == "with", "skip_verify": skip == "no"})
	})
	sc.Step(`^I ask for a PostgreSQL console at "([^"]*)" on the database "([^"]*)" without giving a port$`, func(host, db string) error {
		return askBody(map[string]any{"engine": "postgres", "host": host, "database": db})
	})
	sc.Step(`^I ask for a console for the engine "([^"]*)" at "([^"]*)"$`, func(engine, host string) error {
		return askBody(map[string]any{"engine": engine, "host": host, "port": 1234})
	})
	sc.Step(`^I ask for a Cassandra console at "([^"]*)" with the database "([^"]*)"$`, func(host, db string) error {
		return askBody(map[string]any{"engine": "cassandra", "host": host, "port": 9042, "database": db})
	})
	sc.Step(`^my credential is for the engine "([^"]*)" and the database "([^"]*)"$`, func(engine, db string) error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []struct {
			Target *struct{ Engine, Database string }
		}
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 || list[0].Target == nil {
			return fmt.Errorf("list is %s", w.body)
		}
		if t := list[0].Target; t.Engine != engine || t.Database != db {
			return fmt.Errorf("engine %q database %q, want %q %q", t.Engine, t.Database, engine, db)
		}
		return nil
	})
	sc.Step(`^my credential has no known database address$`, func() error {
		if err := w.send("GET", "/api/leases", "", false); err != nil {
			return err
		}
		var list []struct{ Target *struct{} }
		if err := json.Unmarshal([]byte(w.body), &list); err != nil || len(list) != 1 || list[0].Target != nil {
			return fmt.Errorf("list is %s", w.body)
		}
		return nil
	})
	sc.Step(`^the response asks for the database address$`, func() error {
		var out struct {
			NeedsTarget bool `json:"needs_target"`
		}
		if w.status != http.StatusUnprocessableEntity || json.Unmarshal([]byte(w.body), &out) != nil || !out.NeedsTarget {
			return fmt.Errorf("status %d body %s", w.status, w.body)
		}
		return nil
	})
}

func registerCertSteps(sc *godog.ScenarioContext, w *loginWorld) {
	pair := func(name string) (pemPair, error) {
		p, ok := w.pairs[name]
		if !ok {
			return pemPair{}, fmt.Errorf("no certificate called %q was set up", name)
		}
		return p, nil
	}
	remember := func(name string, p pemPair) {
		if w.pairs == nil {
			w.pairs = map[string]pemPair{}
		}
		w.pairs[name] = p
	}
	sc.Step(`^the client certificate files hold the certificate "([^"]*)"$`, func(name string) error {
		if w.consoleDir == "" {
			dir, err := os.MkdirTemp("", "leaseway-bdd-")
			if err != nil {
				return err
			}
			w.consoleDir = dir
		}
		p := validPemPair(name)
		remember(name, p)
		if err := os.WriteFile(filepath.Join(w.consoleDir, "client.pem"), []byte(p.cert), 0o600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(w.consoleDir, "client.key"), []byte(p.key), 0o600)
	})
	sc.Step(`^the Vault holds the secret "([^"]*)" with the client certificate "([^"]*)"$`, func(api, name string) {
		p := validPemPair(name)
		remember(name, p)
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.kvSecrets[api] = map[string]string{"certificate": p.cert, "private_key": p.key, "ca": p.ca}
	})
	sc.Step(`^the Vault holds the secret "([^"]*)" with an expired client certificate$`, func(api string) {
		p := expiredPemPair("old")
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.kvSecrets[api] = map[string]string{"certificate": p.cert, "private_key": p.key}
	})
	sc.Step(`^the Vault holds the secret "([^"]*)" with only a certificate$`, func(api string) {
		p := validPemPair("half")
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.kvSecrets[api] = map[string]string{"certificate": p.cert}
	})
	sc.Step(`^the Vault does not let users read the secret "([^"]*)"$`, func(api string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyKV[api] = true
	})
	sc.Step(`^the Vault issues client certificates as "([^"]*)"$`, func(name string) {
		p := validPemPair(name)
		remember(name, p)
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.pki = &p
	})
	sc.Step(`^the Vault does not let users issue client certificates$`, func() {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.denyPKI = true
	})

	askWith := func(body map[string]any) error {
		b, _ := json.Marshal(body)
		if err := w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true); err != nil {
			return err
		}
		var out struct{ Ticket string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.Ticket != "" {
			w.ticket = out.Ticket
		}
		return nil
	}
	typed := func(host string, client map[string]any) map[string]any {
		return map[string]any{"host": host, "port": 9142, "tls": true, "client": client}
	}
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with the client certificate from the secret "([^"]*)" at "([^"]*)"$`, func(host, mount, path string) error {
		return askWith(typed(host, map[string]any{"source": "vault_kv", "mount": mount, "path": path}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with a client certificate issued by "([^"]*)" role "([^"]*)"$`, func(host, mount, role string) error {
		return askWith(typed(host, map[string]any{"source": "vault_pki", "mount": mount, "role": role}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with the uploaded certificate "([^"]*)"$`, func(host, name string) error {
		p, err := pair(name)
		if err != nil {
			return err
		}
		return askWith(typed(host, map[string]any{"source": "upload", "certificate": p.cert, "private_key": p.key, "ca": p.ca}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with the server's own certificate files as the source$`, func(host string) error {
		// A real, valid pair on disk: if the server read it the request would succeed.
		cert, key := filepath.Join(w.consoleDir, "client.pem"), filepath.Join(w.consoleDir, "client.key")
		return askWith(typed(host, map[string]any{"source": "files", "cert_file": cert, "key_file": key, "path": cert}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" without TLS and a client certificate$`, func(host string) error {
		return askWith(map[string]any{"host": host, "port": 9042, "tls": false, "client": map[string]any{"source": "vault_kv", "mount": "secret", "path": "x"}})
	})
	sc.Step(`^I ask for a console on my credential in the cluster "([^"]*)" with the uploaded certificate "([^"]*)"$`, func(cluster, name string) error {
		p, err := pair(name)
		if err != nil {
			return err
		}
		return askWith(map[string]any{"cluster": cluster, "client": map[string]any{"source": "upload", "certificate": p.cert, "private_key": p.key}})
	})
	sc.Step(`^I ask for a console on my credential in the cluster "([^"]*)" with the Vault secret "([^"]*)" at "([^"]*)"$`, func(cluster, mount, path string) error {
		return askWith(map[string]any{"cluster": cluster, "client": map[string]any{"source": "vault_kv", "mount": mount, "path": path}})
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with a mismatched uploaded certificate$`, func(host string) error {
		a, b := validPemPair("a"), validPemPair("b")
		return askWith(typed(host, map[string]any{"source": "upload", "certificate": a.cert, "private_key": b.key}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with an expired uploaded certificate$`, func(host string) error {
		p := expiredPemPair("old")
		return askWith(typed(host, map[string]any{"source": "upload", "certificate": p.cert, "private_key": p.key}))
	})
	sc.Step(`^I ask for a console on my credential at "([^"]*)" with an uploaded certificate that is not a certificate$`, func(host string) error {
		return askWith(typed(host, map[string]any{"source": "upload", "certificate": "not a certificate", "private_key": "not a key"}))
	})
	sc.Step(`^I ask for a console on my credential in the cluster "([^"]*)" without a certificate$`, func(cluster string) error {
		return askWith(map[string]any{"cluster": cluster})
	})

	sc.Step(`^the console presented the client certificate "([^"]*)"$`, func(name string) error {
		p, err := pair(name)
		if err != nil {
			return err
		}
		if err := w.waitOutput("CLIENTCERT=ok SIG="+sig(p.cert), true); err != nil {
			return err
		}
		return w.waitOutput("CLIENTKEY=ok", true)
	})
	sc.Step(`^the console has no client certificate$`, func() error {
		if err := w.waitOutput("PID=", true); err != nil {
			return err
		}
		if strings.Contains(w.wsOut.String(), "CLIENTCERT=") || strings.Contains(w.wsOut.String(), "CLIENTKEY=") {
			return fmt.Errorf("the console got a client certificate: %s", w.wsOut.String())
		}
		return nil
	})
	sc.Step(`^the error mentions "([^"]*)"$`, func(part string) error {
		var out struct{ Error string }
		if err := json.Unmarshal([]byte(w.body), &out); err != nil || !strings.Contains(out.Error, part) {
			return fmt.Errorf("body %q does not mention %q", w.body, part)
		}
		return nil
	})
	sc.Step(`^the private key of "([^"]*)" appears nowhere in what Leaseway sent or logged$`, func(name string) error {
		p, err := pair(name)
		if err != nil {
			return err
		}
		body := keyBody(p)
		if strings.Contains(w.allBodies.String(), body) || strings.Contains(w.logs.String(), body) || strings.Contains(w.logs.String(), "PRIVATE KEY") {
			return fmt.Errorf("the private key of %q leaked", name)
		}
		return nil
	})
	sc.Step(`^the console environment never holds a private key$`, func() error {
		if strings.Contains(w.wsOut.String(), "KEY_IN_ENV=yes") {
			return fmt.Errorf("a private key is in the console environment")
		}
		return nil
	})
	sc.Step(`^the Vault read the secret "([^"]*)" with the token from my sign-in$`, func(api string) error {
		issued, _ := w.fv.snapshot()
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.kvTokens) == 0 || len(issued) == 0 {
			return fmt.Errorf("the secret %s was never read", api)
		}
		for _, t := range w.fv.kvTokens {
			if t != issued[len(issued)-1] {
				return fmt.Errorf("the secret was read with token %q", t)
			}
		}
		return nil
	})
	sc.Step(`^the Vault was asked to issue a certificate for "([^"]*)" with the token from my sign-in$`, func(cn string) error {
		issued, _ := w.fv.snapshot()
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.pkiCalls) == 0 || len(issued) == 0 {
			return fmt.Errorf("no certificate was requested")
		}
		c := w.fv.pkiCalls[len(w.fv.pkiCalls)-1]
		if c["common_name"] != cn || c["token"] != issued[len(issued)-1] {
			return fmt.Errorf("asked with %v, want name %q and the sign-in token", c, cn)
		}
		return nil
	})
	sc.Step(`^the issued certificate lasts no longer than the credential$`, func() error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		c := w.fv.pkiCalls[len(w.fv.pkiCalls)-1]
		secs, err := strconv.Atoi(strings.TrimSuffix(c["ttl"], "s"))
		if err != nil || secs < 60 || secs > 120 {
			return fmt.Errorf("asked for a lifetime of %q; the credential lasts 120s and the minimum is 60s", c["ttl"])
		}
		return nil
	})
	sc.Step(`^Leaseway lets users upload certificates$`, func() error {
		w.allowUpload = true
		return w.startApp()
	})
	sc.Step(`^I ask which optional features the server has$`, func() error { return w.send("GET", "/api/features", "", false) })
	sc.Step(`^certificate upload is (on|off)$`, func(state string) error {
		var out struct {
			CertUpload bool `json:"cert_upload"`
		}
		if err := json.Unmarshal([]byte(w.body), &out); err != nil || out.CertUpload != (state == "on") {
			return fmt.Errorf("features %s", w.body)
		}
		return nil
	})
}
