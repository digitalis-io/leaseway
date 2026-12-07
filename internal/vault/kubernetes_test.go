package vault_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/digitalis-io/leaseway/internal/vault"
)

func kubeServer(t *testing.T, h http.HandlerFunc) *vault.Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := vault.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKubernetesCreds(t *testing.T) {
	var gotMethod, gotPath, gotNS string
	c := kubeServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		gotNS = in["kubernetes_namespace"]
		_, _ = w.Write([]byte(`{"lease_id":"kubernetes/creds/viewer/abc","lease_duration":600,"renewable":false,
			"data":{"service_account_name":"v-sa","service_account_namespace":"dev","service_account_token":"eyJtok"}}`))
	})
	k, err := c.KubernetesCreds(context.Background(), "t", "kubernetes", "viewer", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/kubernetes/creds/viewer" || gotNS != "dev" {
		t.Errorf("request %s %s ns=%q", gotMethod, gotPath, gotNS)
	}
	if k.ServiceAccount != "v-sa" || k.Namespace != "dev" || k.Token.Reveal() != "eyJtok" || k.LeaseID != "kubernetes/creds/viewer/abc" || k.TTL != 10*time.Minute {
		t.Errorf("creds %+v", k)
	}
	if _, err := c.KubernetesCreds(context.Background(), "t", "kubernetes", "viewer", "Bad_NS"); err == nil {
		t.Error("a bad namespace was sent")
	}
}

func TestKubernetesCredsErrors(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		want   error
	}{
		"forbidden":     {403, `{"errors":["permission denied"]}`, vault.ErrForbidden},
		"unknown role":  {400, `{"errors":["role 'x' does not exist"]}`, vault.ErrNotFound},
		"no namespace":  {500, `{"errors":["1 error occurred:\n\t* error verifying namespace: 'kubernetes_namespace' is required unless the OpenBao role has a single namespace specified\n\n"]}`, vault.ErrNamespaceRequired},
		"no token":      {200, `{"lease_id":"l","data":{"service_account_namespace":"dev"}}`, nil},
		"bad namespace": {200, `{"lease_id":"l","data":{"service_account_name":"sa","service_account_token":"eyJtok","service_account_namespace":"dev $(id)"}}`, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := kubeServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := c.KubernetesCreds(context.Background(), "t", "kubernetes", "x", "")
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("err %v, want %v", err, tc.want)
			}
		})
	}
	c := kubeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"errors":["kubernetes_namespace 'prod' is not present in role's allowed_kubernetes_namespaces"]}`))
	})
	_, err := c.KubernetesCreds(context.Background(), "t", "kubernetes", "x", "")
	var api *vault.APIError
	if !errors.As(err, &api) || api.Status != 400 {
		t.Errorf("err %v, want an APIError", err)
	}
}

func TestKubernetesTarget(t *testing.T) {
	cases := map[string]struct {
		host     string
		wantHost string
		wantPort int
		ok       bool
	}{
		"with port":    {"https://10.0.0.1:6443", "10.0.0.1", 6443, true},
		"default port": {"https://api.example.com", "api.example.com", 443, true},
		"empty":        {"", "", 0, false},
		"http":         {"http://10.0.0.1:6443", "", 0, false},
		"path":         {"https://h/prefix", "", 0, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := kubeServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/kubernetes/config" {
					w.WriteHeader(404)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"kubernetes_host": tc.host, "kubernetes_ca_cert": "PEM"}})
			})
			kt, err := c.KubernetesTarget(context.Background(), "t", "kubernetes")
			if (err == nil) != tc.ok || (tc.ok && (kt.Host != tc.wantHost || kt.Port != tc.wantPort || kt.CA != "PEM")) {
				t.Errorf("got %+v, %v", kt, err)
			}
		})
	}
}

func TestSecretMountsKeepsDatabaseAndKubernetes(t *testing.T) {
	c := kubeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"secret":{"database/":{"type":"database"},"k8s/":{"type":"kubernetes"},"secret/":{"type":"kv"}}}}`))
	})
	ms, err := c.SecretMounts(context.Background(), "t")
	if err != nil || len(ms) != 2 {
		t.Fatalf("mounts %+v, %v", ms, err)
	}
	for _, m := range ms {
		if (m.Path == "database") != (m.Type == "database") {
			t.Errorf("mount %+v", m)
		}
	}
}
