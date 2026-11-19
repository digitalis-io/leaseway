package web

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/digitalis-io/leaseway/internal/vault"
)

// vaultError answers a failed call made with the user's token. A refusal is
// reported as 403 so the page can fall back to typing the name by hand.
func (s *server) vaultError(w http.ResponseWriter, what string, err error, forbidden, notFound string) {
	switch {
	case errors.Is(err, vault.ErrForbidden):
		writeError(w, http.StatusForbidden, forbidden)
	case errors.Is(err, vault.ErrNotFound):
		writeError(w, http.StatusNotFound, notFound)
	default:
		s.Log.Error(what+" failed", "err", err)
		writeError(w, http.StatusBadGateway, "Could not reach OpenBao or Vault.")
	}
}

func (s *server) mounts(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	paths, err := s.Auth.DatabaseMounts(ctx, sess.Token)
	if err != nil {
		s.vaultError(w, "listing mounts", err, "Your account is not allowed to list database mounts.", "No mounts found.")
		return
	}
	sort.Strings(paths)
	out := make([]map[string]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, map[string]string{"path": p})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) roles(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	mount := r.PathValue("mount")
	if !vault.ValidMountPath(mount) {
		writeError(w, http.StatusBadRequest, "That is not a valid mount name.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	roles, err := s.Auth.ListRoles(ctx, sess.Token, mount)
	if err != nil {
		s.vaultError(w, "listing roles", err, "Your account is not allowed to list the roles of "+mount+".", "There is no database mount called "+mount+".")
		return
	}
	sort.Strings(roles)
	writeJSON(w, http.StatusOK, roles)
}
