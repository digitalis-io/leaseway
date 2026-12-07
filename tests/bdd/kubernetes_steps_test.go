//go:build bdd

package bdd_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/cucumber/godog"
)

// kubeVault is the part of the fake Vault that plays a Kubernetes secrets engine.
type kubeVault struct {
	mounts     map[string]bool     // Kubernetes mount paths
	namespaces map[string][]string // role -> allowed namespaces; "*" allows any
	host       string              // kubernetes_host in the mount config; empty refuses the read
	ca         string              // kubernetes_ca_cert
	seq        int
	namespace  []string // namespace sent with each credentials request
}

// serveKube answers the Kubernetes engine endpoints and reports whether it did.
// The caller holds f.mu.
func (f *fakeVault) serveKube(w http.ResponseWriter, r *http.Request) bool {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	mount, rest, _ := strings.Cut(path, "/")
	if !f.kube.mounts[mount] {
		return false
	}
	switch {
	case rest == "config" && r.Method == http.MethodGet:
		if f.kube.host == "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"kubernetes_host": f.kube.host, "kubernetes_ca_cert": f.kube.ca, "disable_local_ca_jwt": false,
		}})
		return true
	case strings.HasPrefix(rest, "creds/") && r.Method == http.MethodPost:
		role := strings.TrimPrefix(rest, "creds/")
		var in struct {
			Namespace string `json:"kubernetes_namespace"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.kube.namespace = append(f.kube.namespace, in.Namespace)
		f.credTokens = append(f.credTokens, r.Header.Get("X-Vault-Token"))
		allowed, known := f.kube.namespaces[role]
		ns := in.Namespace
		if ns == "" && len(allowed) == 1 && allowed[0] != "*" {
			ns = allowed[0]
		}
		switch {
		case f.denyCreds[role]:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case !known:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"errors":["role '%s' does not exist"]}`, role)
		case ns == "":
			// OpenBao answers a missing namespace with a 500, not a 400.
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"errors":["1 error occurred:\n\t* error verifying namespace: 'kubernetes_namespace' is required unless the OpenBao role has a single namespace specified\n\n"]}`))
		case !contains(allowed, ns) && !contains(allowed, "*"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"errors":["kubernetes_namespace '%s' is not present in role's allowed_kubernetes_namespaces or does not match role's label selector allowed_kubernetes_namespace_selector"]}`, ns)
		default:
			f.kube.seq++
			lease := fmt.Sprintf("%s/creds/%s/kube%d", mount, role, f.kube.seq)
			f.issuedLease = append(f.issuedLease, lease)
			_, _ = fmt.Fprintf(w, `{"lease_id":%q,"lease_duration":%d,"renewable":false,"data":{"service_account_name":"v-alice-%s-%d","service_account_namespace":%q,"service_account_token":"eyJ-kube-%d-secret"}}`,
				lease, f.leaseTTL, role, f.kube.seq, ns, f.kube.seq)
		}
		return true
	}
	return false
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// fakeKubeShell stands in for the shell: it reports the kubeconfig it was
// given, so the tests need no cluster.
const fakeKubeShell = `#!/bin/sh
echo "ARGS=[$*]"
cfg=$(cat "$KUBECONFIG")
echo "SERVER=$(echo "$cfg" | sed -n 's/.*"server":"\([^"]*\)".*/\1/p')"
echo "NAMESPACE=$(echo "$cfg" | sed -n 's/.*"namespace":"\([^"]*\)".*/\1/p')"
echo "ACCOUNT=$(echo "$cfg" | sed -n 's/.*"users":\[{"name":"\([^"]*\)".*/\1/p')"
tok=$(echo "$cfg" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
echo "TOKENLEN=${#tok}"
case "$cfg" in *insecure-skip-tls-verify*) echo "SKIP=on" ;; *) echo "SKIP=off" ;; esac
ca=$(echo "$cfg" | sed -n 's/.*"certificate-authority":"\([^"]*\)".*/\1/p')
if [ -n "$ca" ] && grep -q "BEGIN CERTIFICATE" "$ca"; then echo "CA=ok"; else echo "CA=none"; fi
echo "MODE=$(stat -c %a "$KUBECONFIG" 2>/dev/null || stat -f %Lp "$KUBECONFIG")"
case "$(env)" in *eyJ-kube*) echo "TOKEN_IN_ENV=yes" ;; esac
echo "PID=$$"
while read line; do
  case "$line" in
    exit) exit 0 ;;
    *) echo "ran: $line" ;;
  esac
done
`

func registerKubernetesSteps(sc *godog.ScenarioContext, w *loginWorld) {
	sc.Step(`^the Kubernetes mount "([^"]*)" has the role "([^"]*)" for the namespaces "([^"]*)"$`, func(mount, role, list string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if w.fv.kube.mounts == nil {
			w.fv.kube.mounts, w.fv.kube.namespaces = map[string]bool{}, map[string][]string{}
		}
		w.fv.kube.mounts[mount] = true
		w.fv.secretMounts[mount] = "kubernetes"
		w.fv.roles[mount] = append(w.fv.roles[mount], role)
		for _, ns := range strings.Split(list, ",") {
			w.fv.kube.namespaces[role] = append(w.fv.kube.namespaces[role], strings.TrimSpace(ns))
		}
	})
	sc.Step(`^the Vault knows the API server "([^"]*)"$`, func(host string) {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		w.fv.kube.host, w.fv.kube.ca = host, validPemPair("api").ca
	})
	request := func(body string) error {
		if err := w.send("POST", "/api/mounts/kubernetes/roles/"+url.PathEscape(w.kubeRole)+"/leases", body, true); err != nil {
			return err
		}
		var out struct{ ID string }
		if json.Unmarshal([]byte(w.body), &out) == nil && out.ID != "" {
			w.leaseID = out.ID
		}
		return nil
	}
	sc.Step(`^I request a Kubernetes token for the role "([^"]*)" in the namespace "([^"]*)"$`, func(role, ns string) error {
		w.kubeRole = role
		b, _ := json.Marshal(map[string]string{"type": "kubernetes", "namespace": ns})
		return request(string(b))
	})
	sc.Step(`^I request a Kubernetes token for the role "([^"]*)" without a namespace$`, func(role string) error {
		w.kubeRole = role
		return request(`{"type":"kubernetes"}`)
	})
	sc.Step(`^I request credentials for the role "([^"]*)" on the mount "([^"]*)" with the body '([^']*)'$`, func(role, mount, body string) error {
		return w.send("POST", "/api/mounts/"+url.PathEscape(mount)+"/roles/"+url.PathEscape(role)+"/leases", body, true)
	})
	sc.Step(`^the response describes a Kubernetes token for "([^"]*)" in the namespace "([^"]*)"$`, func(account, ns string) error {
		var out struct {
			Kind, Username, Namespace string
			TTLSeconds                int64 `json:"ttl_seconds"`
		}
		if err := json.Unmarshal([]byte(w.body), &out); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		if out.Kind != "kubernetes" || out.Namespace != ns || !strings.HasPrefix(out.Username, account) || out.TTLSeconds <= 0 {
			return fmt.Errorf("unexpected credential %s", w.body)
		}
		return nil
	})
	sc.Step(`^the Vault was asked for the namespace "([^"]*)"$`, func(ns string) error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if n := len(w.fv.kube.namespace); n == 0 || w.fv.kube.namespace[n-1] != ns {
			return fmt.Errorf("namespaces sent: %q", w.fv.kube.namespace)
		}
		return nil
	})
	sc.Step(`^the Vault was not asked for a Kubernetes token$`, func() error {
		w.fv.mu.Lock()
		defer w.fv.mu.Unlock()
		if len(w.fv.kube.namespace) != 0 {
			return fmt.Errorf("Vault was asked %d times", len(w.fv.kube.namespace))
		}
		return nil
	})
	sc.Step(`^the mount "([^"]*)" is listed as "([^"]*)"$`, func(path, typ string) error {
		var got []struct{ Path, Type string }
		if err := json.Unmarshal([]byte(w.body), &got); err != nil {
			return fmt.Errorf("body %q: %w", w.body, err)
		}
		for _, m := range got {
			if m.Path == path && m.Type == typ {
				return nil
			}
		}
		return fmt.Errorf("mount %s of type %s not in %s", path, typ, w.body)
	})
	sc.Step(`^no token has been sent to the browser$`, func() error {
		if strings.Contains(w.allBodies.String(), "eyJ-kube") {
			return fmt.Errorf("a response contains a token: %s", w.allBodies.String())
		}
		return nil
	})
	sc.Step(`^nothing Leaseway logged contains the token$`, func() error {
		out := w.logs.String()
		if strings.Contains(out, "eyJ-kube") {
			return fmt.Errorf("log leaks a token: %s", out)
		}
		if !strings.Contains(out, "credentials issued") {
			return fmt.Errorf("log has no sign that credentials were issued, so this check proves nothing: %s", out)
		}
		return nil
	})
	sc.Step(`^I ask for a console on my credential for the engine "([^"]*)" at "([^"]*)" port (\d+)$`, func(engine, host string, port int) error {
		b, _ := json.Marshal(map[string]any{"engine": engine, "host": host, "port": port})
		return w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true)
	})
	sc.Step(`^Kubernetes consoles are not allowed to share the server's user$`, func() error {
		w.strictKube = true
		return w.startApp()
	})
	sc.Step(`^I ask for a console on my credential with a Vault client certificate$`, func() error {
		b, _ := json.Marshal(map[string]any{"client": map[string]any{"source": "vault_kv", "mount": "secret", "path": "x"}})
		return w.send("POST", "/api/leases/"+url.PathEscape(w.leaseID)+"/console", string(b), true)
	})
}
