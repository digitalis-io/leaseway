package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/digitalis-io/leaseway/internal/cluster"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/lease"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/vault"
)

// leaseView is what the browser may see of a credential: never the password.
type targetView struct {
	Engine   string `json:"engine"`
	Database string `json:"database,omitempty"`
	Cluster  string `json:"cluster,omitempty"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TLS      bool   `json:"tls"`
	// SkipVerify is true when the certificate is not checked.
	SkipVerify bool   `json:"skip_verify"`
	Source     string `json:"source"` // "user", "cluster" or "vault"
	// ClientSource is where the client certificate comes from, if one is used.
	ClientSource string `json:"client_source,omitempty"`
}

type leaseView struct {
	Target     *targetView `json:"target"` // null when the address is not known yet
	ID         string      `json:"id"`
	Mount      string      `json:"mount"`
	Role       string      `json:"role"`
	Username   string      `json:"username"`
	TTLSeconds int64       `json:"ttl_seconds"`
	ExpiresAt  string      `json:"expires_at"`
}

func view(l lease.Lease) leaseView {
	left := time.Until(l.ExpiresAt)
	if left < 0 {
		left = 0
	}
	var tv *targetView
	if l.Target.Known() {
		tv = &targetView{Cluster: l.Target.Cluster, Engine: l.Target.Engine, Database: l.Target.Database, Host: l.Target.Host, Port: l.Target.Port, TLS: l.Target.TLS, SkipVerify: l.Target.SkipVerify, Source: l.Target.Source, ClientSource: clientSource(l.Target.Client)}
	}
	return leaseView{
		Target: tv,
		ID:     l.ID, Mount: l.Mount, Role: l.Role, Username: l.Username,
		TTLSeconds: int64((left + time.Second - 1) / time.Second),
		ExpiresAt:  l.ExpiresAt.UTC().Format(time.RFC3339),
	}
}

func (s *server) listLeases(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	out := []leaseView{}
	for _, l := range s.Leases.List(sess.ID) {
		out = append(out, view(l))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) createLease(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	mount, role := r.PathValue("mount"), r.PathValue("role")
	if !vault.ValidMountPath(mount) {
		writeError(w, http.StatusBadRequest, "That is not a valid mount name.")
		return
	}
	if !vault.ValidRoleName(role) {
		writeError(w, http.StatusBadRequest, "That is not a valid role name.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	creds, err := s.Auth.ReadCreds(ctx, sess.Token, mount, role)
	switch {
	case errors.Is(err, vault.ErrForbidden):
		writeError(w, http.StatusForbidden, "Your policy does not allow reading "+mount+"/creds/"+role+".")
		return
	case errors.Is(err, vault.ErrNotFound):
		writeError(w, http.StatusNotFound, "There is no role "+role+" on "+mount+".")
		return
	case err != nil:
		// The message may name the database; it holds no secret.
		s.Log.Error("reading credentials failed", "user", sess.Username, "mount", mount, "role", role, "err", err)
		writeError(w, http.StatusBadGateway, "The database could not create credentials. Try again or ask an administrator.")
		return
	}
	now := time.Now()
	l, err := s.Leases.Add(sess.ID, lease.Lease{
		Target: s.resolveTarget(ctx, sess.Token, sess.Username, mount, role),
		Mount:  mount, Role: role, Username: creds.Username, Password: creds.Password,
		VaultLeaseID: creds.LeaseID, Renewable: creds.Renewable,
		CreatedAt: now, ExpiresAt: now.Add(creds.TTL),
	})
	if err != nil {
		// Give back what was just issued instead of leaving it to run out.
		if rerr := s.Auth.RevokeLease(context.WithoutCancel(ctx), sess.Token, creds.LeaseID); rerr != nil {
			s.Log.Warn("revoke after refusal failed", "err", rerr)
		}
		if errors.Is(err, lease.ErrFull) {
			writeError(w, http.StatusTooManyRequests, "You have too many credentials open. Revoke one first.")
			return
		}
		s.Log.Error("storing credentials failed", "err", err)
		writeError(w, http.StatusInternalServerError, "Could not store the credentials.")
		return
	}
	s.Log.Info("credentials issued", "user", sess.Username, "mount", mount, "role", role, "db_user", creds.Username)
	writeJSON(w, http.StatusCreated, view(l))
}

func (s *server) revokeLease(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	l, ok := s.Leases.Get(sess.ID, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "No such credential.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// A console on this credential ends with it. Its own cleanup revokes too,
	// which Vault accepts for a lease that is already gone.
	s.Consoles.Stop(l.ID, "credentials revoked")
	if err := s.Auth.RevokeLease(ctx, sess.Token, l.VaultLeaseID); err != nil {
		// Keep it so the user can try again; it expires on its own anyway.
		s.Log.Error("revoke failed", "user", sess.Username, "mount", l.Mount, "role", l.Role, "err", err)
		writeError(w, revokeStatus(err), revokeMessage(err))
		return
	}
	s.Leases.Remove(sess.ID, l.ID)
	s.Log.Info("credentials revoked", "user", sess.Username, "mount", l.Mount, "role", l.Role)
	w.WriteHeader(http.StatusNoContent)
}

// resolveTarget decides where a console for this role will connect: the
// cluster that serves the credential if the administrator defined one,
// otherwise what Vault says about the connection, otherwise unknown, in which
// case the user is asked when they open the console.
func (s *server) resolveTarget(ctx context.Context, token logging.Secret, user, mount, role string) console.Target {
	conn, err := s.Auth.RoleConnection(ctx, token, mount, role)
	if err != nil {
		// Usually a policy without read access to the role; not worth more than a debug line.
		s.Log.Debug("role connection not available from Vault", "user", user, "mount", mount, "role", role, "err", err)
		conn = ""
	}
	var found vault.Target
	var ferr error = err
	if err == nil {
		if found, ferr = s.Auth.ConnectionTarget(ctx, token, mount, conn); ferr != nil {
			s.Log.Debug("database address not available from Vault", "user", user, "mount", mount, "connection", conn, "err", ferr)
		}
	}
	engine := ""
	if ferr == nil {
		engine = found.Engine
	}
	if p, ok := cluster.Pick(s.Console.Clusters, mount, conn, engine); ok {
		return p.Target()
	}
	if ferr != nil {
		return console.Target{}
	}
	return console.Target{Engine: found.Engine, Database: found.Database, Host: found.Host, Port: found.Port, TLS: found.TLS, Source: "vault"}
}

// revokeStatus and revokeMessage tell the user why a revoke failed, so they can
// act on it, and that the credential still ends by itself.
func revokeStatus(err error) int {
	if errors.Is(err, vault.ErrForbidden) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

func revokeMessage(err error) string {
	const tail = " The credential is kept and will expire on its own."
	if errors.Is(err, vault.ErrForbidden) {
		return "Your policy does not allow revoking credentials (it needs update on sys/leases/revoke)." + tail
	}
	var api *vault.APIError
	if errors.As(err, &api) && api.Message != "" {
		msg := strings.Join(strings.Fields(api.Message), " ")
		if len(msg) > 240 {
			msg = msg[:240] + "…"
		}
		return "Vault could not revoke it: " + msg + "." + tail
	}
	return "Could not reach OpenBao or Vault to revoke the credentials." + tail
}
