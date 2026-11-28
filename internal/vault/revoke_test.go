package vault_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/digitalis-io/leaseway/internal/vault"
)

// policyServer answers revoke calls the way a Vault whose policy allows only
// some of them would.
func policyServer(t *testing.T, bodyForm, pathForm int, msg string, calls *[]string) *vault.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls = append(*calls, r.Method+" "+r.URL.Path)
		status := pathForm
		if r.URL.Path == "/v1/sys/leases/revoke" {
			status = bodyForm
		}
		w.WriteHeader(status)
		if msg != "" {
			_, _ = w.Write([]byte(`{"errors":["` + msg + `"]}`))
		}
	}))
	t.Cleanup(srv.Close)
	c, _ := vault.New(srv.URL)
	return c
}

func TestRevokeLease(t *testing.T) {
	const lease = "database/creds/readonly/abc123"
	var calls []string

	// The usual call works: one request.
	c := policyServer(t, 204, 204, "", &calls)
	if err := c.RevokeLease(context.Background(), "tok", lease); err != nil || len(calls) != 1 {
		t.Fatalf("%v, calls %v", err, calls)
	}

	// Refused, but the path form is allowed: it is tried and succeeds.
	calls = nil
	c = policyServer(t, 403, 204, "", &calls)
	if err := c.RevokeLease(context.Background(), "tok", lease); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] != "PUT /v1/sys/leases/revoke/"+lease {
		t.Errorf("calls %v", calls)
	}

	// Refused both ways: forbidden.
	calls = nil
	c = policyServer(t, 403, 403, "", &calls)
	if err := c.RevokeLease(context.Background(), "tok", lease); !errors.Is(err, vault.ErrForbidden) {
		t.Errorf("both refused gave %v", err)
	}

	// Vault itself fails: the message is kept and the second form is not tried.
	calls = nil
	c = policyServer(t, 400, 204, "failed to revoke entry: boom", &calls)
	err := c.RevokeLease(context.Background(), "tok", lease)
	var api *vault.APIError
	if !errors.As(err, &api) || api.Status != 400 || !strings.Contains(api.Message, "boom") || len(calls) != 1 {
		t.Errorf("error %v, calls %v", err, calls)
	}

	// A lease that is already gone is fine.
	calls = nil
	c = policyServer(t, 400, 204, "lease not found", &calls)
	if err := c.RevokeLease(context.Background(), "tok", lease); err != nil {
		t.Errorf("a missing lease gave %v", err)
	}

	// A lease id that could climb out of the path is never put in a URL.
	calls = nil
	c = policyServer(t, 403, 204, "", &calls)
	if err := c.RevokeLease(context.Background(), "tok", "../auth/token/revoke"); !errors.Is(err, vault.ErrForbidden) || len(calls) != 1 {
		t.Errorf("unsafe id: %v, calls %v", err, calls)
	}
}
