// Package web holds the HTTP server and handlers.
package web

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/digitalis-io/leaseway/internal/config"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/lease"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/session"
	"github.com/digitalis-io/leaseway/internal/vault"
)

// Authenticator is the part of the Vault client the handlers use.
type Authenticator interface {
	AuthMethods(ctx context.Context) ([]vault.AuthMethod, error)
	LoginPassword(ctx context.Context, mount, username, password string) (vault.Token, error)
	OIDCStart(ctx context.Context, mount, role, redirectURI, clientNonce string) (authURL, state string, err error)
	OIDCCallback(ctx context.Context, mount, state, code, clientNonce string) (vault.Token, error)
	LookupSelf(ctx context.Context, token logging.Secret) (string, error)
	SecretMounts(ctx context.Context, token logging.Secret) ([]vault.Mount, error)
	ListRoles(ctx context.Context, token logging.Secret, mount string) ([]string, error)
	RoleConnection(ctx context.Context, token logging.Secret, mount, role string) (string, error)
	ConnectionTarget(ctx context.Context, token logging.Secret, mount, connection string) (vault.Target, error)
	ReadCreds(ctx context.Context, token logging.Secret, mount, role string) (vault.Creds, error)
	KubernetesCreds(ctx context.Context, token logging.Secret, mount, role, namespace string) (vault.KubeCreds, error)
	KubernetesTarget(ctx context.Context, token logging.Secret, mount string) (vault.KubeTarget, error)
	RevokeLease(ctx context.Context, token logging.Secret, leaseID string) error
	RevokeSelf(ctx context.Context, token logging.Secret) error
	ReadKV(ctx context.Context, token logging.Secret, mount, path string, version int) (map[string]string, error)
	IssueCert(ctx context.Context, token logging.Secret, mount, role, commonName, ttl string) (vault.Issued, error)
}

type Deps struct {
	Auth  Authenticator
	Store *session.Store
	Log   *slog.Logger
	// SecureCookie sets the Secure attribute on the session cookie. Turn it on
	// whenever the page is served over HTTPS.
	SecureCookie bool
	// AuthMounts, when not empty, is used instead of asking Vault.
	AuthMounts []config.AuthMount
	// PublicURL is where the browser reaches Leaseway, for the OIDC redirect.
	PublicURL string
	OIDCRole  string
	// UI is the built web app; nil serves a short hint instead.
	UI fs.FS
	// Leases holds issued credentials; nil makes a fresh store.
	Leases *lease.Store
	// Console says how to start a console.
	Console ConsoleDeps
	// ReapEvery is how often expired sessions are swept; 0 means 30 seconds.
	ReapEvery time.Duration
	// MaxLeases limits credentials per session when Leases is nil; 0 means 20.
	MaxLeases int
}

type server struct {
	Deps
	flows    *flowStore
	Tickets  *console.Tickets
	Consoles *console.Registry
	policy   console.Policy
}

// App is the server: its routes and the housekeeping that runs beside them.
type App struct {
	s *server
	h http.Handler
}

// Handler returns the routes of the application.
func (a *App) Handler() http.Handler { return a.h }

// Handler returns the application routes, without the background reaper.
func Handler(d Deps) http.Handler { return New(d).Handler() }

// New builds the application from its dependencies.
func New(d Deps) *App {
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if d.Leases == nil {
		n := d.MaxLeases
		if n <= 0 {
			n = 20
		}
		d.Leases = lease.NewStore(n, nil)
	}
	ttl := d.Console.TicketTTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	pol, err := console.ParsePolicy(d.Console.AllowedHosts)
	if err != nil {
		pol = console.Policy{} // config validation has already refused a bad list
	}
	s := &server{Deps: d, policy: pol, flows: newFlowStore(5 * time.Minute), Tickets: console.NewTickets(ttl, nil), Consoles: console.NewRegistry()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	// Every route that changes state goes through mutating, which enforces the
	// CSRF header. Applying it per route keeps 404 and 405 answers honest.
	mutating := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, csrf(h)) }
	mux.HandleFunc("GET /api/auth/methods", s.methods)
	mutating("POST /api/login", s.login)
	mutating("POST /api/login/oidc", s.oidcStart)
	mux.HandleFunc("GET /oidc/callback", s.oidcCallback)
	mutating("POST /api/logout", s.logout)
	mux.Handle("GET /api/session", s.requireSession(http.HandlerFunc(s.whoami)))
	mux.Handle("GET /api/mounts", s.requireSession(http.HandlerFunc(s.mounts)))
	mux.Handle("GET /api/features", s.requireSession(http.HandlerFunc(s.features)))
	mux.Handle("GET /api/clusters", s.requireSession(http.HandlerFunc(s.clusters)))
	mux.Handle("GET /api/leases", s.requireSession(http.HandlerFunc(s.listLeases)))
	mutating("POST /api/mounts/{mount}/roles/{role}/leases", s.requireSessionFunc(s.createLease))
	mutating("DELETE /api/leases/{id}", s.requireSessionFunc(s.revokeLease))
	mutating("POST /api/leases/{id}/console", s.requireSessionFunc(s.issueTicket))
	mux.HandleFunc("GET /console/{ticket}", s.console)
	mux.Handle("GET /api/mounts/{mount}/roles", s.requireSession(http.HandlerFunc(s.roles)))
	// Everything else is a file of the app. Registered last so any API path
	// above wins.
	mux.HandleFunc("GET /", s.ui)
	return &App{s: s, h: mux}
}

// Run serves until ctx is cancelled, then shuts down gracefully.
func Run(ctx context.Context, cfg config.Config, d Deps) error {
	app := New(d)
	app.StartReaper(ctx)
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		d.Log.Info("listening", "addr", cfg.Listen, "tls", cfg.TLSEnabled())
		if cfg.TLSEnabled() {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
