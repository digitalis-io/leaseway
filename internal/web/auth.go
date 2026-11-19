package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/digitalis-io/leaseway/internal/session"
	"github.com/digitalis-io/leaseway/internal/vault"
)

const (
	cookieName   = "leaseway_session"
	csrfHeader   = "X-Leaseway-CSRF"
	maxLoginBody = 16 << 10
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// csrf refuses state-changing requests that lack the custom header. A
// cross-site form or fetch cannot set it without a CORS preflight, which this
// server never approves.
func csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if r.Header.Get(csrfHeader) != "1" {
				writeError(w, http.StatusForbidden, "Missing CSRF header.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) setCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/",
		HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) current(r *http.Request) (session.Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return session.Session{}, false
	}
	return s.Store.Get(c.Value)
}

type ctxKey struct{}

// SessionFrom returns the session that requireSession attached to the request.
func SessionFrom(ctx context.Context) (session.Session, bool) {
	sess, ok := ctx.Value(ctxKey{}).(session.Session)
	return sess, ok
}

func (s *server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.current(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Not signed in.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

func (s *server) requireSessionFunc(f http.HandlerFunc) http.HandlerFunc {
	return s.requireSession(f).ServeHTTP
}

// revoke ends a Vault token we own. A failure is logged, not shown to the
// user: the session is gone either way and the token expires on its own.
func (s *server) revoke(sess session.Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Auth.RevokeSelf(ctx, sess.Token); err != nil {
		s.Log.Warn("token revoke failed", "user", sess.Username, "err", err)
	}
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method   string `json:"method"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "Request is too large.")
			return
		}
		writeError(w, http.StatusBadRequest, "Send a JSON body with username and password.")
		return
	}
	if in.Username == "" || in.Password == "" {
		writeError(w, http.StatusBadRequest, "Enter a username and password.")
		return
	}

	m, err := s.find(r.Context(), in.Method)
	switch {
	case errors.Is(err, errNoMethods):
		writeError(w, http.StatusBadRequest, "Unknown sign-in method.")
		return
	case err != nil:
		s.Log.Error("listing sign-in methods failed", "err", err)
		writeError(w, http.StatusBadGateway, "Could not reach OpenBao or Vault.")
		return
	}
	if m.Type == vault.TypeOIDC {
		writeError(w, http.StatusBadRequest, "That sign-in method uses a redirect, not a password.")
		return
	}

	tok, err := s.Auth.LoginPassword(r.Context(), m.Path, in.Username, in.Password)
	switch {
	case errors.Is(err, vault.ErrInvalidCredentials):
		s.Log.Info("login refused", "user", in.Username)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	case err != nil:
		s.Log.Error("login failed", "user", in.Username, "err", err)
		writeError(w, http.StatusBadGateway, "Could not reach OpenBao or Vault.")
		return
	}

	if !s.startSession(w, r, in.Username, tok) {
		return
	}
	s.Log.Info("login", "user", in.Username, "method", m.Type)
	writeJSON(w, http.StatusOK, map[string]string{"username": in.Username})
}

// startSession stores the session and sets its cookie. A new sign-in never
// reuses an existing session ID: a session already on this browser is ended.
func (s *server) startSession(w http.ResponseWriter, r *http.Request, username string, tok vault.Token) bool {
	if c, err := r.Cookie(cookieName); err == nil {
		if old, ok := s.Store.Delete(c.Value); ok {
			s.Consoles.StopSession(old.ID, "signed in again")
			s.Leases.DropSession(old.ID)
			s.revoke(old)
		}
	}
	id, err := s.Store.Create(username, tok.Value, tok.TTL)
	if err != nil {
		s.Log.Error("session create failed", "err", err)
		writeError(w, http.StatusInternalServerError, "Could not start a session.")
		return false
	}
	s.setCookie(w, id)
	return true
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		if sess, ok := s.Store.Delete(c.Value); ok {
			// Revoking the token also revokes the credentials issued under it.
			s.Consoles.StopSession(sess.ID, "signed out")
			s.Leases.DropSession(sess.ID)
			s.revoke(sess)
			s.Log.Info("logout", "user", sess.Username)
		}
	}
	s.clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) whoami(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"username": sess.Username})
}
