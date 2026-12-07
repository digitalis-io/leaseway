package cluster_test

import (
	"strings"
	"testing"

	"github.com/digitalis-io/leaseway/internal/cluster"
)

const good = `
clusters:
  - name: prod
    engine: cassandra
    address: 10.0.0.10:9042
    match: {mount: database, connection: cass-prod}
    tls: {enabled: true, verify: false, ca_file: /etc/ca.pem}
  - name: staging
    engine: cassandra
    address: stg.internal
    match: {mount: database}
`

func TestParse(t *testing.T) {
	ps, err := cluster.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].Host != "10.0.0.10" || ps[0].Port != 9042 || ps[1].Host != "stg.internal" || ps[1].Port != 9042 {
		t.Fatalf("parsed %+v", ps)
	}
	tg := ps[0].Target()
	if !tg.TLS || !tg.SkipVerify || tg.CAFile != "/etc/ca.pem" || tg.Cluster != "prod" || tg.Source != "cluster" {
		t.Errorf("target %+v", tg)
	}
	if tg := ps[1].Target(); tg.TLS || tg.SkipVerify {
		t.Errorf("a cluster without tls got %+v", tg)
	}
}

func TestVerifyDefaultsToTrue(t *testing.T) {
	ps, err := cluster.Parse([]byte("clusters:\n  - {name: a, engine: cassandra, address: h, tls: {enabled: true}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if tg := ps[0].Target(); !tg.TLS || tg.SkipVerify {
		t.Errorf("tls without a verify setting must verify: %+v", tg)
	}
}

func TestParseRefuses(t *testing.T) {
	cases := map[string]string{
		"no name":            "clusters:\n  - {engine: cassandra, address: h}\n",
		"bad name":           "clusters:\n  - {name: 'a b', engine: cassandra, address: h}\n",
		"duplicate name":     "clusters:\n  - {name: a, engine: cassandra, address: h}\n  - {name: a, engine: cassandra, address: h2}\n",
		"unknown engine":     "clusters:\n  - {name: a, engine: mysql, address: h}\n",
		"no address":         "clusters:\n  - {name: a, engine: cassandra}\n",
		"bad host":           "clusters:\n  - {name: a, engine: cassandra, address: 'a b:9042'}\n",
		"bad port":           "clusters:\n  - {name: a, engine: cassandra, address: 'h:abc'}\n",
		"port out of range":  "clusters:\n  - {name: a, engine: cassandra, address: 'h:70000'}\n",
		"ca without tls":     "clusters:\n  - {name: a, engine: cassandra, address: h, tls: {ca_file: /x}}\n",
		"verify without tls": "clusters:\n  - {name: a, engine: cassandra, address: h, tls: {verify: false}}\n",
		"unknown key":        "clusters:\n  - {name: a, engine: cassandra, address: h, adress: typo}\n",
		"bad database":       "clusters:\n  - {name: a, engine: postgres, address: h, database: 'x y'}\n",
		"not yaml":           "clusters: [\n",
	}
	for name, doc := range cases {
		if _, err := cluster.Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ps, err := cluster.Parse(nil); err != nil || len(ps) != 0 {
		t.Errorf("an empty file should give no clusters, got %v %v", ps, err)
	}
}

func parse(t *testing.T, doc string) []cluster.Profile {
	t.Helper()
	ps, err := cluster.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestPick(t *testing.T) {
	ps := parse(t, good)
	pick := func(mount, conn, engine string) string {
		p, ok := cluster.Pick(ps, mount, conn, engine)
		if !ok {
			return ""
		}
		return p.Name
	}
	cases := []struct{ mount, conn, engine, want string }{
		{"database", "cass-prod", "cassandra", "prod"},     // exact connection beats mount-only
		{"database", "cass-prod", "", "prod"},              // engine unknown
		{"database", "other-conn", "cassandra", "staging"}, // mount-only cluster
		{"database", "", "cassandra", "staging"},           // connection unknown: only the mount-only one is certain
		{"other", "cass-prod", "cassandra", ""},            // wrong mount
		{"database", "cass-prod", "postgres", ""},          // wrong engine
	}
	for _, c := range cases {
		if got := pick(c.mount, c.conn, c.engine); got != c.want {
			t.Errorf("Pick(%q,%q,%q) = %q, want %q", c.mount, c.conn, c.engine, got, c.want)
		}
	}
}

func TestPickTiesAndSingleCluster(t *testing.T) {
	two := parse(t, "clusters:\n  - {name: a, engine: cassandra, address: h1, match: {mount: database}}\n  - {name: b, engine: cassandra, address: h2, match: {mount: database}}\n")
	if _, ok := cluster.Pick(two, "database", "x", "cassandra"); ok {
		t.Error("two equally good clusters must not be picked between")
	}
	one := parse(t, "clusters:\n  - {name: only, engine: cassandra, address: h}\n")
	if p, ok := cluster.Pick(one, "anything", "", ""); !ok || p.Name != "only" {
		t.Error("the only cluster, with no match of its own, should be used")
	}
	if _, ok := cluster.Pick(one, "anything", "", "postgres"); ok {
		t.Error("the only cluster was used for the wrong engine")
	}
	scoped := parse(t, "clusters:\n  - {name: only, engine: cassandra, address: h, match: {mount: database}}\n")
	if _, ok := cluster.Pick(scoped, "elsewhere", "", "cassandra"); ok {
		t.Error("a lone cluster with a match that does not fit was used")
	}
	if _, ok := cluster.Pick(nil, "database", "c", "cassandra"); ok {
		t.Error("no clusters gave a match")
	}
}

func TestFindAndName(t *testing.T) {
	ps := parse(t, good)
	if p, ok := cluster.Find(ps, "staging"); !ok || p.Host != "stg.internal" {
		t.Error("Find")
	}
	if _, ok := cluster.Find(ps, "nope"); ok {
		t.Error("Find invented a cluster")
	}
	if !cluster.ValidName("prod-1.eu") || cluster.ValidName("") || cluster.ValidName(strings.Repeat("a", 64)) || cluster.ValidName("-x") {
		t.Error("ValidName")
	}
}

func TestKubernetesClusters(t *testing.T) {
	ps := parse(t, `
clusters:
  - name: k8s
    engine: kubernetes
    address: api.k8s.internal
    match: {mount: kubernetes}
    tls: {verify: false}
`)
	tg := ps[0].Target()
	if tg.Port != 6443 || !tg.TLS || !tg.SkipVerify || tg.Engine != "kubernetes" {
		t.Errorf("target %+v", tg)
	}
	if p, ok := cluster.Pick(ps, "kubernetes", "", "kubernetes"); !ok || p.Name != "k8s" {
		t.Error("the Kubernetes cluster was not picked for its mount")
	}
	lone := parse(t, "clusters:\n  - {name: k, engine: kubernetes, address: h}\n")
	if _, ok := cluster.Pick(lone, "database", "", ""); ok {
		t.Error("a lone Kubernetes cluster was used for a database credential")
	}
	if p, ok := cluster.Pick(lone, "kubernetes", "", "kubernetes"); !ok || p.Name != "k" {
		t.Error("a lone Kubernetes cluster was not used for a Kubernetes credential")
	}
	for name, doc := range map[string]string{
		"connection": "clusters:\n  - {name: k, engine: kubernetes, address: h, match: {mount: m, connection: c}}\n",
		"database":   "clusters:\n  - {name: k, engine: kubernetes, address: h, database: d}\n",
		"client":     "clusters:\n  - {name: k, engine: kubernetes, address: h, tls: {client: {source: upload}}}\n",
	} {
		if _, err := cluster.Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "does not apply to kubernetes") {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
