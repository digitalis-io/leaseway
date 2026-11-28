package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/digitalis-io/leaseway/internal/vault"
)

const (
	flowCookie   = "leaseway_oidc"
	callbackPath = "/oidc/callback"
	maxFlows     = 1000
)

// flow is one OIDC sign-in in progress, tied to the browser that started it.
type flow struct {
	mount, state, nonce string
	until               time.Time
}

type flowStore struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]flow
}

func newFlowStore(ttl time.Duration) *flowStore { return &flowStore{ttl: ttl, m: map[string]flow{}} }

func randomID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (f *flowStore) put(fl flow) (string, error) {
	id, err := randomID()
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for k, v := range f.m {
		if now.After(v.until) {
			delete(f.m, k)
		}
	}
	if len(f.m) >= maxFlows {
		return "", errors.New("too many sign-ins in progress")
	}
	fl.until = now.Add(f.ttl)
	f.m[id] = fl
	return id, nil
}

// take removes and returns the flow, so a callback works once.
func (f *flowStore) take(id string) (flow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.m[id]
	delete(f.m, id)
	if !ok || time.Now().After(fl.until) {
		return flow{}, false
	}
	return fl, true
}

// The cookie must be Lax, not Strict: the identity provider sends the browser
// back with a cross-site navigation, and Strict cookies are not sent then.
func (s *server) flowCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: flowCookie, Value: value, Path: callbackPath, MaxAge: maxAge,
		HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteLaxMode,
	}
}

func (s *server) oidcStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method string `json:"method"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "Send a JSON body with the sign-in method.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	m, err := s.find(ctx, in.Method)
	switch {
	case errors.Is(err, errNoMethods):
		writeError(w, http.StatusBadRequest, "Unknown sign-in method.")
		return
	case err != nil:
		s.Log.Error("listing sign-in methods failed", "err", err)
		writeError(w, http.StatusBadGateway, "Could not reach OpenBao or Vault.")
		return
	}
	if m.Type != vault.TypeOIDC {
		writeError(w, http.StatusBadRequest, "That sign-in method does not use a redirect.")
		return
	}
	nonce, err := randomID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not start the sign-in.")
		return
	}
	redirect := s.PublicURL + callbackPath
	authURL, state, err := s.Auth.OIDCStart(ctx, m.Path, s.OIDCRole, redirect, nonce)
	if errors.Is(err, vault.ErrOIDCRefused) {
		s.Log.Error("oidc start refused", "mount", m.Path, "role", s.OIDCRole, "redirect_uri", redirect)
		who := "the role " + s.OIDCRole
		if s.OIDCRole == "" {
			who = "a role (none is set here: pass -oidc-role, or give the mount a default_role)"
		}
		writeError(w, http.StatusBadGateway, "Vault would not start the sign-in. Check that "+who+" exists and that "+redirect+" is in its allowed_redirect_uris.")
		return
	}
	if err != nil {
		s.Log.Error("oidc start failed", "mount", m.Path, "err", err)
		writeError(w, http.StatusBadGateway, "Could not start the sign-in with OpenBao or Vault. Check the OIDC role and its allowed redirect URIs.")
		return
	}
	id, err := s.flows.put(flow{mount: m.Path, state: state, nonce: nonce})
	if err != nil {
		writeError(w, http.StatusTooManyRequests, "Too many sign-ins in progress. Try again shortly.")
		return
	}
	http.SetCookie(w, s.flowCookie(id, int(s.flows.ttl.Seconds())))
	writeJSON(w, http.StatusOK, map[string]string{"auth_url": authURL})
}

// oidcCallback is where the identity provider sends the browser back. It always
// ends in a redirect to the page, with login_error set when it failed.
func (s *server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(code string) {
		http.SetCookie(w, s.flowCookie("", -1))
		http.Redirect(w, r, "/?login_error="+url.QueryEscape(code), http.StatusSeeOther)
	}
	c, err := r.Cookie(flowCookie)
	if err != nil {
		fail("expired")
		return
	}
	fl, ok := s.flows.take(c.Value)
	if !ok {
		fail("expired")
		return
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		s.Log.Info("oidc refused by provider", "error", q.Get("error"))
		fail("denied")
		return
	}
	if q.Get("state") == "" || q.Get("state") != fl.state || q.Get("code") == "" {
		fail("state")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tok, err := s.Auth.OIDCCallback(ctx, fl.mount, fl.state, q.Get("code"), fl.nonce)
	if err != nil {
		s.Log.Error("oidc callback failed", "mount", fl.mount, "err", err)
		fail("failed")
		return
	}
	name := tok.DisplayName
	if name == "" {
		// Some servers leave display_name out of the login response but keep it on the token.
		if n, err := s.Auth.LookupSelf(ctx, tok.Value); err != nil {
			s.Log.Warn("token lookup failed", "err", err)
		} else {
			name = n
		}
	}
	if name == "" {
		name = "oidc user"
	}
	http.SetCookie(w, s.flowCookie("", -1))
	if !s.startSession(w, r, name, tok) {
		return
	}
	s.Log.Info("login", "user", name, "method", "oidc")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
