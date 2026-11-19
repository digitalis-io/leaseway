package vault_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/digitalis-io/leaseway/internal/vault"
)

func kvServer(t *testing.T, status int, body string, gotPath *string) *vault.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*gotPath = r.URL.Path
		if r.Header.Get("X-Vault-Token") != "tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, _ := vault.New(srv.URL)
	return c
}

func TestReadKV(t *testing.T) {
	var path string
	v2 := kvServer(t, 200, `{"data":{"data":{"certificate":"C","private_key":"K","count":3},"metadata":{"version":1}}}`, &path)
	got, err := v2.ReadKV(context.Background(), "tok", "secret", "cassandra/client", 2)
	if err != nil || got["certificate"] != "C" || got["private_key"] != "K" {
		t.Fatalf("%v %v", got, err)
	}
	if _, numeric := got["count"]; numeric {
		t.Error("a non-text field was returned")
	}
	if path != "/v1/secret/data/cassandra/client" {
		t.Errorf("version 2 read %q", path)
	}

	v1 := kvServer(t, 200, `{"data":{"certificate":"C","private_key":"K"}}`, &path)
	if got, err := v1.ReadKV(context.Background(), "tok", "kv", "x", 1); err != nil || got["certificate"] != "C" || path != "/v1/kv/x" {
		t.Errorf("version 1: %v %v %q", got, err, path)
	}

	deleted := kvServer(t, 200, `{"data":{"data":null,"metadata":{"deletion_time":"x"}}}`, &path)
	if _, err := deleted.ReadKV(context.Background(), "tok", "secret", "x", 2); err != vault.ErrNotFound {
		t.Errorf("a deleted version 2 secret gave %v, want ErrNotFound", err)
	}
	if _, err := kvServer(t, 404, `{"errors":[]}`, &path).ReadKV(context.Background(), "tok", "secret", "x", 2); err != vault.ErrNotFound {
		t.Errorf("404: %v", err)
	}
	if _, err := kvServer(t, 403, `{"errors":["permission denied"]}`, &path).ReadKV(context.Background(), "tok", "secret", "x", 2); err != vault.ErrForbidden {
		t.Errorf("403: %v", err)
	}
	for _, bad := range []string{"../x", "/x", ""} {
		if _, err := v2.ReadKV(context.Background(), "tok", "secret", bad, 2); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
}

func TestIssueCert(t *testing.T) {
	var path string
	c := kvServer(t, 200, `{"data":{"certificate":"CERT","private_key":"KEY","issuing_ca":"ISSUER","ca_chain":["ROOT","INTER"]}}`, &path)
	got, err := c.IssueCert(context.Background(), "tok", "pki", "cassandra-client", "jdoe", "300s")
	if err != nil || got.Certificate != "CERT" || got.PrivateKey != "KEY" || got.CA != "ROOT\nINTER" {
		t.Fatalf("%+v %v", got, err)
	}
	if path != "/v1/pki/issue/cassandra-client" {
		t.Errorf("path %q", path)
	}
	noChain := kvServer(t, 200, `{"data":{"certificate":"C","private_key":"K","issuing_ca":"ISSUER"}}`, &path)
	if got, _ := noChain.IssueCert(context.Background(), "tok", "pki", "r", "cn", "60s"); got.CA != "ISSUER" {
		t.Errorf("without a chain the issuing CA is used, got %q", got.CA)
	}
	if _, err := kvServer(t, 200, `{"data":{}}`, &path).IssueCert(context.Background(), "tok", "pki", "r", "cn", "60s"); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("an empty response: %v", err)
	}
	if _, err := kvServer(t, 403, `{}`, &path).IssueCert(context.Background(), "tok", "pki", "r", "cn", "60s"); err != vault.ErrForbidden {
		t.Errorf("403: %v", err)
	}
	if _, err := kvServer(t, 404, `{}`, &path).IssueCert(context.Background(), "tok", "pki", "nope", "cn", "60s"); err != vault.ErrNotFound {
		t.Errorf("404: %v", err)
	}
	if _, err := c.IssueCert(context.Background(), "tok", "a b", "r", "cn", "60s"); err == nil {
		t.Error("an unsafe mount was accepted")
	}
}
