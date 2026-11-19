package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/digitalis-io/leaseway/internal/vault"
)

type method struct {
	ID   string `json:"id"` // the mount path; unique
	Type string `json:"type"`
	Path string `json:"path"`
}

var errNoMethods = errors.New("no usable sign-in methods")

// methodList returns the methods to offer: the configured ones, otherwise
// what Vault shows without a token, otherwise plain userpass.
func (s *server) methodList(ctx context.Context) ([]method, error) {
	var found []vault.AuthMethod
	if len(s.AuthMounts) > 0 {
		for _, m := range s.AuthMounts {
			found = append(found, vault.AuthMethod{Type: m.Type, Path: m.Path})
		}
	} else {
		listed, err := s.Auth.AuthMethods(ctx)
		if err != nil {
			return nil, err
		}
		found = listed
	}
	var out []method
	for _, m := range found {
		if vault.Supported(m.Type) {
			out = append(out, method{ID: m.Path, Type: m.Type, Path: m.Path})
		}
	}
	if len(out) == 0 && len(s.AuthMounts) == 0 {
		// Vault hides its auth mounts unless listing_visibility is "unauth".
		s.Log.Warn("Vault shows no usable auth methods without a token; offering userpass only. Set -auth-mounts or tune the mounts with listing_visibility=unauth")
		out = []method{{ID: vault.TypeUserpass, Type: vault.TypeUserpass, Path: vault.TypeUserpass}}
	}
	sortMethods(out)
	return out, nil
}

// sortMethods keeps a stable order: userpass, ldap, oidc, then by path.
func sortMethods(ms []method) {
	rank := map[string]int{vault.TypeUserpass: 0, vault.TypeLDAP: 1, vault.TypeOIDC: 2}
	for i := 1; i < len(ms); i++ {
		for j := i; j > 0; j-- {
			a, b := ms[j-1], ms[j]
			if rank[a.Type] > rank[b.Type] || (rank[a.Type] == rank[b.Type] && a.Path > b.Path) {
				ms[j-1], ms[j] = b, a
			}
		}
	}
}

// find resolves a method id. An empty id means the first password method, so
// older clients that send no method keep working.
func (s *server) find(ctx context.Context, id string) (method, error) {
	ms, err := s.methodList(ctx)
	if err != nil {
		return method{}, err
	}
	for _, m := range ms {
		if (id == "" && m.Type != vault.TypeOIDC) || (id != "" && m.ID == id) {
			return m, nil
		}
	}
	return method{}, errNoMethods
}

func (s *server) methods(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ms, err := s.methodList(ctx)
	if err != nil {
		s.Log.Error("listing sign-in methods failed", "err", err)
		writeError(w, http.StatusBadGateway, "Could not reach OpenBao or Vault.")
		return
	}
	if ms == nil {
		ms = []method{}
	}
	writeJSON(w, http.StatusOK, ms)
}
