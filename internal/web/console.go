package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/digitalis-io/leaseway/internal/certs"
	"github.com/digitalis-io/leaseway/internal/cluster"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/vault"
)

// ConsoleDeps tells the server how to start a console.
type ConsoleDeps struct {
	// IdleTimeout ends a console that has had no typing for this long; 0 turns it off.
	IdleTimeout time.Duration
	// Engines runs the client program of each kind of database.
	Engines console.Engines
	// Clusters are the named places a console can connect to.
	Clusters []cluster.Profile
	// TLS holds the CA file and verification setting for addresses that no
	// cluster describes (typed by a user, or read from Vault).
	TLS console.TLS
	// AllowedHosts limits the hosts a user may type; empty allows any.
	// AllowUpload lets users supply a client certificate and key in the page.
	AllowUpload bool
	// DisallowSkipVerify refuses a user's request to skip the certificate check.
	DisallowSkipVerify bool
	AllowedHosts       []string
	MaxPerSession      int           // 0 means 5
	TicketTTL          time.Duration // 0 means 30 seconds
	// Isolation runs each console as a user of its own. Without it a console
	// runs as the server's own user and can read what other consoles hold.
	Isolation *console.Isolation
	// AllowSharedKubeUID lets a Kubernetes console run without Isolation. A
	// Kubernetes console is a shell, so this is for development only.
	AllowSharedKubeUID bool
}

const (
	maxFrame          = 64 << 10
	pingEvery         = 30 * time.Second
	sessionTouchEvery = 10 * time.Second
	maxTermSize       = 1000
	closeGrace        = 5 * time.Second
	revokeTimeout     = 15 * time.Second
)

// issueTicket gives the browser a one-time pass to open a console on one of
// its credentials.
func (s *server) issueTicket(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	l, ok := s.Leases.Get(sess.ID, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "No such credential.")
		return
	}
	if s.Consoles.Has(l.ID) {
		writeError(w, http.StatusTooManyRequests, "This credential already has a console open.")
		return
	}
	if s.Consoles.Count(sess.ID) >= s.consoleMax() {
		writeError(w, http.StatusTooManyRequests, "You have too many consoles open. Close one first.")
		return
	}
	// The browser may say where the database is. That wins over everything else.
	var in struct {
		Cluster  string `json:"cluster"`
		Engine   string `json:"engine"`
		Database string `json:"database"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		TLS      bool   `json:"tls"`
		// SkipVerify keeps the encryption but does not check who the server is.
		SkipVerify bool       `json:"skip_verify"`
		Client     *clientReq `json:"client"`
	}
	kube := l.Kind == vault.MountKubernetes
	if r.ContentLength != 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxTicketBody)
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, "Send a JSON body with host, port and tls, or no body.")
			return
		}
	}
	switch {
	case in.Cluster != "":
		if in.Host != "" {
			writeError(w, http.StatusBadRequest, "Choose a cluster or type an address, not both.")
			return
		}
		p, ok := cluster.Find(s.Console.Clusters, in.Cluster)
		if !ok {
			writeError(w, http.StatusBadRequest, "There is no cluster called "+in.Cluster+".")
			return
		}
		if (p.Engine == console.EngineKubernetes) != kube {
			writeError(w, http.StatusBadRequest, "The cluster "+in.Cluster+" does not take this kind of credential.")
			return
		}
		l.Target = p.Target()
	case in.Host != "":
		if kube {
			// A token only fits an API server; the browser cannot pick otherwise.
			if in.Engine != "" && in.Engine != console.EngineKubernetes {
				writeError(w, http.StatusBadRequest, "A Kubernetes credential only opens a Kubernetes console.")
				return
			}
			in.Engine, in.TLS, in.Database = console.EngineKubernetes, true, ""
		}
		if in.Engine == "" {
			in.Engine = l.Target.Engine
		}
		if in.Engine == "" {
			in.Engine = console.EngineCassandra
		}
		if !kube && !console.IsDatabase(in.Engine) {
			writeError(w, http.StatusBadRequest, "Database credentials only open a database console.")
			return
		}
		if in.Engine == console.EngineKubernetes && s.Console.Isolation == nil && !s.Console.AllowSharedKubeUID {
			writeError(w, http.StatusServiceUnavailable, "Kubernetes consoles are off: this server does not keep consoles apart from each other. Ask an administrator to set console-uid-base.")
			return
		}
		if !console.ValidEngine(in.Engine) || s.Console.Engines[in.Engine] == nil {
			writeError(w, http.StatusBadRequest, "No console is available for that kind of database.")
			return
		}
		if in.Port == 0 {
			in.Port = console.DefaultPort(in.Engine)
		}
		if in.Engine != console.EnginePostgres {
			in.Database = ""
		} else if in.Database != "" && !console.ValidDatabase(in.Database) {
			writeError(w, http.StatusBadRequest, "Database name: use letters, digits and . _ $ - only.")
			return
		}
		in.Host = strings.TrimSpace(in.Host)
		if err := console.ValidTarget(in.Host, in.Port); err != nil {
			writeError(w, http.StatusBadRequest, "Database address: "+err.Error()+".")
			return
		}
		if in.SkipVerify && !in.TLS {
			writeError(w, http.StatusBadRequest, "Skipping the certificate check only applies with TLS.")
			return
		}
		if in.SkipVerify && s.Console.DisallowSkipVerify {
			writeError(w, http.StatusForbidden, "This server does not allow skipping the certificate check.")
			return
		}
		if !s.policy.Allows(in.Host) {
			writeError(w, http.StatusForbidden, "That host is not on the list this server may connect to.")
			return
		}
		l.Target = console.Target{Engine: in.Engine, Database: in.Database, Host: in.Host, Port: in.Port, TLS: in.TLS, SkipVerify: in.SkipVerify, Source: "user"}
	}
	if !l.Target.Known() {
		msg := "Where is the database? Enter its host and port."
		if kube {
			msg = "Where is the Kubernetes API server? Enter its host and port."
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": msg, "needs_target": true})
		return
	}

	// The certificate the database wants, if any.
	if in.Client != nil && kube {
		writeError(w, http.StatusBadRequest, "A Kubernetes console signs in with its token, not a client certificate.")
		return
	}
	if in.Client != nil {
		src, status, msg := s.userCertSource(in.Cluster != "", in.Host != "", l.Target, in.Client)
		if msg != "" {
			writeError(w, status, msg)
			return
		}
		l.Target.Client = src
	}
	var material *certs.Material
	if l.Target.Client != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		m, err := certs.Resolve(ctx, *l.Target.Client, certs.Env{
			Vault: s.Auth, Token: sess.Token, User: sess.Username, Remaining: time.Until(l.ExpiresAt),
		})
		var ue *certs.UserError
		switch {
		case errors.As(err, &ue):
			writeError(w, http.StatusBadRequest, ue.Msg)
			return
		case err != nil:
			// Never log the material, only why it could not be had.
			s.Log.Error("client certificate unavailable", "user", sess.Username, "source", l.Target.Client.Kind, "err", err)
			writeError(w, http.StatusBadGateway, "Could not get the client certificate. Try again or ask an administrator.")
			return
		}
		material = m
	}
	s.Leases.SetTarget(sess.ID, l.ID, l.Target)
	s.Leases.SetClient(sess.ID, l.ID, material)

	ticket, err := s.Tickets.Issue(sess.ID, l.ID)
	if err != nil {
		s.Log.Error("issuing a console ticket failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "Could not prepare the console. Try again shortly.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"ticket": ticket})
}

// clientReq is a client certificate a user asks for. Files are never an
// option here: that would let a user point the server at its own files.
type clientReq struct {
	Source      string `json:"source"`
	Mount       string `json:"mount"`
	Path        string `json:"path"`
	Version     int    `json:"version"`
	CertField   string `json:"cert_field"`
	KeyField    string `json:"key_field"`
	CAField     string `json:"ca_field"`
	Role        string `json:"role"`
	CommonName  string `json:"common_name"`
	TTL         string `json:"ttl"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	CA          string `json:"ca"`
}

const maxTicketBody = 128 << 10

// userCertSource turns what a user asked for into a source, or says why not.
// byCluster and typed say how the target was chosen in the same request.
func (s *server) userCertSource(byCluster, typed bool, t console.Target, c *clientReq) (*certs.Source, int, string) {
	if !t.TLS {
		return nil, http.StatusBadRequest, "A client certificate needs TLS."
	}
	kind := certs.Kind(c.Source)
	if byCluster || t.Source == "cluster" {
		// The administrator decided where this cluster's certificate comes
		// from. Only an "upload" cluster takes one from the user.
		if t.Client == nil || t.Client.Kind != certs.Upload || kind != certs.Upload {
			return nil, http.StatusBadRequest, "This cluster does not take a certificate from you."
		}
	}
	src := certs.Source{Kind: kind}
	switch kind {
	case certs.VaultKV:
		src.Mount, src.Path, src.Version = c.Mount, c.Path, c.Version
		src.CertField, src.KeyField, src.CAField = c.CertField, c.KeyField, c.CAField
	case certs.VaultPKI:
		src.Mount, src.Role, src.CommonName, src.TTL = c.Mount, c.Role, c.CommonName, c.TTL
	case certs.Upload:
		if !s.Console.AllowUpload && !(byCluster || t.Source == "cluster") {
			return nil, http.StatusForbidden, "This server does not allow uploading certificates."
		}
		src.Uploaded = &certs.Material{Cert: c.Certificate, Key: logging.Secret(c.PrivateKey), CA: c.CA}
	default:
		return nil, http.StatusBadRequest, "Choose Vault or upload as the source of the client certificate."
	}
	if err := src.Check(); err != nil {
		return nil, http.StatusBadRequest, "Client certificate: " + err.Error() + "."
	}
	return &src, 0, ""
}

func (s *server) consoleMax() int {
	if s.Console.MaxPerSession > 0 {
		return s.Console.MaxPerSession
	}
	return 5
}

// originAllowed requires an Origin header that names this server. A browser
// always sends one on a WebSocket handshake, so a missing one is not a browser
// and a different one is another site trying to use the visitor's cookies.
func (s *server) originAllowed(r *http.Request) (host string, ok bool) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return "", false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return "", false
	}
	if u.Host == r.Host {
		return u.Host, true
	}
	if pu, err := url.Parse(s.PublicURL); err == nil && pu.Host != "" && u.Host == pu.Host {
		return u.Host, true
	}
	return "", false
}

// console redeems a ticket and bridges a terminal to the browser.
func (s *server) console(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.current(r)
	if !ok {
		http.Error(w, "Not signed in.", http.StatusUnauthorized)
		return
	}
	originHost, ok := s.originAllowed(r)
	if !ok {
		http.Error(w, "Origin not allowed.", http.StatusForbidden)
		return
	}
	// Redeem first: a replayed, expired or foreign ticket is used up and refused.
	leaseID, ok := s.Tickets.Redeem(r.PathValue("ticket"), sess.ID)
	if !ok {
		http.Error(w, "Unknown or used ticket.", http.StatusNotFound)
		return
	}
	l, ok := s.Leases.Get(sess.ID, leaseID)
	if !ok {
		http.Error(w, "The credential is gone.", http.StatusNotFound)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var (
		reasonMu sync.Mutex
		reason   = "console ended"
	)
	stop := func(why string) {
		reasonMu.Lock()
		if reason == "console ended" {
			reason = why
		}
		reasonMu.Unlock()
		cancel()
	}
	switch err := s.Consoles.Add(sess.ID, l.ID, s.consoleMax(), stop); err {
	case nil:
	case console.ErrOpen:
		http.Error(w, "This credential already has a console open.", http.StatusTooManyRequests)
		return
	default:
		http.Error(w, "Too many consoles open.", http.StatusTooManyRequests)
		return
	}
	defer s.Consoles.Remove(l.ID)

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{originHost}})
	if err != nil {
		return // Accept has already answered
	}
	conn.SetReadLimit(maxFrame)
	var proc *console.Process
	var lastInput atomic.Int64
	lastInput.Store(time.Now().UnixNano())
	defer func() {
		why := func() string { reasonMu.Lock(); defer reasonMu.Unlock(); return reason }()
		if proc != nil {
			proc.Close()
		}
		_ = conn.Close(websocket.StatusNormalClosure, why)
		// A console that never started leaves the credential alone, so the
		// user can try again.
		if proc != nil {
			s.endConsole(sess.ID, l.ID, why)
		}
	}()

	eng := s.Console.Engines[l.Target.Engine]
	if eng == nil {
		s.Log.Error("no console program for this kind of database", "engine", l.Target.Engine)
		stop("no console is available for this database")
		return
	}
	proc, err = console.StartWith(s.Console.Isolation, eng, console.Spec{
		Host: l.Target.Host, Port: l.Target.Port, Database: l.Target.Database, Namespace: l.Namespace,
		Username: l.Username, Password: l.Password,
		TLS: s.tlsFor(l.Target), Client: l.Client,
	})
	if err != nil {
		s.Log.Error("starting the console failed", "user", sess.Username, "err", err)
		if errors.Is(err, console.ErrNoUser) {
			stop("too many consoles are open on this server")
			return
		}
		stop("could not start the console")
		return
	}
	s.Log.Info("console opened", "user", sess.Username, "mount", l.Mount, "role", l.Role, "engine", l.Target.Engine, "db_user", l.Username)

	// Every way a console can end reaches stop, which cancels ctx.
	expiry := time.AfterFunc(time.Until(l.ExpiresAt), func() { stop("credentials expired") })
	defer expiry.Stop()
	go func() {
		select {
		case <-proc.Done():
			stop("console exited")
		case <-ctx.Done():
		}
	}()
	go func() { // terminal output to the browser
		buf := make([]byte, 32<<10)
		for {
			n, err := proc.Read(buf)
			if n > 0 {
				if werr := conn.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					stop("browser went away")
					return
				}
			}
			if err != nil {
				stop("console exited")
				return
			}
		}
	}()
	go func() { // notice a browser that vanished without closing
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, 10*time.Second)
				err := conn.Ping(pctx)
				pc()
				if err != nil {
					stop("browser went away")
					return
				}
			}
		}
	}()

	if idle := s.Console.IdleTimeout; idle > 0 {
		go s.watchIdle(ctx, idle, &lastInput, stop)
	}
	touched := time.Now()
	for { // browser input to the terminal
		typ, data, err := conn.Read(ctx)
		if err != nil {
			stop("browser closed the console")
			return
		}
		switch typ {
		case websocket.MessageBinary:
			now := time.Now()
			lastInput.Store(now.UnixNano())
			// Typing is activity: it keeps the session from idling out under a busy console.
			if now.Sub(touched) > sessionTouchEvery {
				touched = now
				if _, live := s.Store.Get(sess.ID); !live {
					stop("session expired")
					return
				}
			}
			if _, err := proc.Write(data); err != nil {
				stop("console exited")
				return
			}
		case websocket.MessageText:
			var m struct {
				Type       string `json:"type"`
				Cols, Rows int
			}
			if json.Unmarshal(data, &m) == nil && m.Type == "resize" &&
				m.Cols > 0 && m.Rows > 0 && m.Cols <= maxTermSize && m.Rows <= maxTermSize {
				_ = proc.Resize(uint16(m.Cols), uint16(m.Rows))
			}
		}
	}
}

// endConsole revokes the credential a console was using, unless the session
// already dropped it (sign-out revokes the token, which takes the lease with it).
func (s *server) endConsole(sessionID, leaseID, why string) {
	l, ok := s.Leases.Remove(sessionID, leaseID)
	if !ok {
		return
	}
	sess, ok := s.Store.Get(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	if !ok {
		s.Log.Info("console closed; session already ended", "mount", l.Mount, "role", l.Role, "why", why)
		return
	}
	if err := s.Auth.RevokeLease(ctx, sess.Token, l.VaultLeaseID); err != nil {
		s.Log.Warn("revoking credentials after the console failed", "user", sess.Username, "mount", l.Mount, "role", l.Role, "err", err)
		return
	}
	s.Log.Info("console closed; credentials revoked", "user", sess.Username, "mount", l.Mount, "role", l.Role, "why", why)
}

// tlsFor chooses the TLS settings for a console. A cluster says everything
// itself. Any other address uses the server-wide CA and certificate setting.
func (s *server) tlsFor(t console.Target) console.TLS {
	if t.Source == "cluster" {
		return console.TLS{Enabled: t.TLS, CAFile: t.CAFile, SkipVerify: t.SkipVerify}
	}
	// The server-wide settings are for databases, not API servers.
	if t.Engine == console.EngineKubernetes {
		return console.TLS{Enabled: true, CAData: t.CAData, SkipVerify: t.SkipVerify}
	}
	return console.TLS{Enabled: t.TLS, CAFile: s.Console.TLS.CAFile, SkipVerify: t.SkipVerify || s.Console.TLS.SkipVerify}
}

type clusterView struct {
	Name    string `json:"name"`
	Engine  string `json:"engine"`
	Address string `json:"address"`
	TLS     bool   `json:"tls"`
	Verify  bool   `json:"verify"`
	// ClientSource is where the cluster's client certificate comes from, if it
	// has one: files, vault_kv, vault_pki, or upload (the user brings it).
	ClientSource string `json:"client_source,omitempty"`
}

// clusters lists the places a user may point a credential at.
func (s *server) clusters(w http.ResponseWriter, _ *http.Request) {
	out := make([]clusterView, 0, len(s.Console.Clusters))
	for _, p := range s.Console.Clusters {
		out = append(out, clusterView{
			Name: p.Name, Engine: p.Engine, Address: net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
			TLS: p.TLS.Enabled, Verify: p.TLS.Enabled && p.TLS.Checks(), ClientSource: clientSource(p.TLS.Client),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func clientSource(c *certs.Source) string {
	if c == nil {
		return ""
	}
	return string(c.Kind)
}

// features tells the page which optional abilities this server has.
func (s *server) features(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"cert_upload": s.Console.AllowUpload})
}

// watchIdle ends the console once nothing has been typed for idle.
func (s *server) watchIdle(ctx context.Context, idle time.Duration, last *atomic.Int64, stop func(string)) {
	every := idle / 4
	if every < 10*time.Millisecond {
		every = 10 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if time.Since(time.Unix(0, last.Load())) >= idle {
				stop("idle")
				return
			}
		}
	}
}
