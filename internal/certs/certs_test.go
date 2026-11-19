package certs_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitalis-io/leaseway/internal/certs"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/vault"
)

type pair struct{ ca, cert, key string }

// newPair makes a CA and a client certificate signed by it.
func newPair(t *testing.T, notBefore, notAfter time.Time) pair {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: notBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "client"}, NotBefore: notBefore, NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return pair{ca: enc("CERTIFICATE", caDER), cert: enc("CERTIFICATE", der), key: enc("EC PRIVATE KEY", keyDER)}
}

func valid(t *testing.T) pair {
	return newPair(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func TestValidate(t *testing.T) {
	now := time.Now()
	ok := valid(t)
	other := valid(t)
	expired := newPair(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	future := newPair(t, now.Add(24*time.Hour), now.Add(48*time.Hour))
	cases := []struct {
		name string
		m    certs.Material
		want string // part of the message, "" for success
	}{
		{"good", certs.Material{Cert: ok.cert, Key: logging.Secret(ok.key), CA: ok.ca}, ""},
		{"good without a CA", certs.Material{Cert: ok.cert, Key: logging.Secret(ok.key)}, ""},
		{"key from another pair", certs.Material{Cert: ok.cert, Key: logging.Secret(other.key)}, "do not belong together"},
		{"garbage certificate", certs.Material{Cert: "nonsense", Key: logging.Secret(ok.key)}, "could not be read"},
		{"expired", certs.Material{Cert: expired.cert, Key: logging.Secret(expired.key)}, "expired on"},
		{"not yet valid", certs.Material{Cert: future.cert, Key: logging.Secret(future.key)}, "not valid until"},
		{"bad CA", certs.Material{Cert: ok.cert, Key: logging.Secret(ok.key), CA: "nonsense"}, "CA certificate"},
		{"no key", certs.Material{Cert: ok.cert}, "both needed"},
		{"too large", certs.Material{Cert: ok.cert + strings.Repeat("A", 33<<10), Key: logging.Secret(ok.key)}, "larger than"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := certs.Validate(c.m, now)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var ue *certs.UserError
			if !errors.As(err, &ue) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want a user error containing %q", err, c.want)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), c.m.Key.Reveal()) && c.m.Key != "" {
				t.Errorf("the error repeats the key: %v", err)
			}
		})
	}
}

type fakeVault struct {
	kv       map[string]string
	kvErr    error
	issued   vault.Issued
	issueErr error
	gotMount string
	gotPath  string
	gotVer   int
	gotCN    string
	gotTTL   string
	gotRole  string
	gotToken logging.Secret
}

func (f *fakeVault) ReadKV(_ context.Context, tok logging.Secret, mount, path string, ver int) (map[string]string, error) {
	f.gotToken, f.gotMount, f.gotPath, f.gotVer = tok, mount, path, ver
	return f.kv, f.kvErr
}

func (f *fakeVault) IssueCert(_ context.Context, tok logging.Secret, mount, role, cn, ttl string) (vault.Issued, error) {
	f.gotToken, f.gotMount, f.gotRole, f.gotCN, f.gotTTL = tok, mount, role, cn, ttl
	return f.issued, f.issueErr
}

func TestResolveFiles(t *testing.T) {
	p := valid(t)
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(cf, []byte(p.cert), 0o600)
	_ = os.WriteFile(kf, []byte(p.key), 0o600)
	m, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.Files, CertFile: cf, KeyFile: kf}, certs.Env{})
	if err != nil || m.Cert != p.cert || m.Key.Reveal() != p.key {
		t.Fatalf("got %+v, %v", m, err)
	}
	if _, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.Files, CertFile: cf, KeyFile: filepath.Join(dir, "missing")}, certs.Env{}); err == nil {
		t.Error("a missing key file was accepted")
	}
}

func TestResolveVaultKV(t *testing.T) {
	p := valid(t)
	f := &fakeVault{kv: map[string]string{"certificate": p.cert, "private_key": p.key, "ca": p.ca}}
	src := certs.Source{Kind: certs.VaultKV, Mount: "secret", Path: "cassandra/client"}
	m, err := certs.Resolve(context.Background(), src, certs.Env{Vault: f, Token: "tok"})
	if err != nil || m.CA != p.ca {
		t.Fatalf("got %+v, %v", m, err)
	}
	if f.gotToken != "tok" || f.gotMount != "secret" || f.gotPath != "cassandra/client" || f.gotVer != 2 {
		t.Errorf("read with %q %q %q v%d; want the user's token, the path, and version 2", f.gotToken, f.gotMount, f.gotPath, f.gotVer)
	}

	custom := &fakeVault{kv: map[string]string{"crt": p.cert, "key": p.key}}
	if _, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.VaultKV, Mount: "kv", Path: "x", Version: 1, CertField: "crt", KeyField: "key"}, certs.Env{Vault: custom}); err != nil || custom.gotVer != 1 {
		t.Errorf("custom fields and version 1: %v (v%d)", err, custom.gotVer)
	}

	for name, c := range map[string]struct {
		f    *fakeVault
		want string
	}{
		"forbidden":      {&fakeVault{kvErr: vault.ErrForbidden}, "does not allow reading secret/cassandra/client"},
		"missing":        {&fakeVault{kvErr: vault.ErrNotFound}, "no secret at secret/cassandra/client"},
		"fields missing": {&fakeVault{kv: map[string]string{"certificate": p.cert}}, "needs the fields certificate and private_key"},
	} {
		_, err := certs.Resolve(context.Background(), src, certs.Env{Vault: c.f})
		var ue *certs.UserError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a user error containing %q", name, err, c.want)
		}
	}
}

func TestResolveVaultPKI(t *testing.T) {
	p := valid(t)
	f := &fakeVault{issued: vault.Issued{Certificate: p.cert, PrivateKey: p.key, CA: p.ca}}
	src := certs.Source{Kind: certs.VaultPKI, Mount: "pki", Role: "cassandra-client"}
	if _, err := certs.Resolve(context.Background(), src, certs.Env{Vault: f, Token: "tok", User: "jdoe", Remaining: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if f.gotCN != "jdoe" || f.gotTTL != "300s" || f.gotMount != "pki" || f.gotRole != "cassandra-client" || f.gotToken != "tok" {
		t.Errorf("issued with cn %q ttl %q mount %q role %q", f.gotCN, f.gotTTL, f.gotMount, f.gotRole)
	}

	src.CommonName, src.TTL = "{{vault_user}}@leaseway", "2m"
	_, _ = certs.Resolve(context.Background(), src, certs.Env{Vault: f, User: "ann", Remaining: time.Hour})
	if f.gotCN != "ann@leaseway" || f.gotTTL != "120s" {
		t.Errorf("template and cap: cn %q ttl %q", f.gotCN, f.gotTTL)
	}
	// Never under a minute, even when the credential is about to end.
	src.TTL = ""
	_, _ = certs.Resolve(context.Background(), src, certs.Env{Vault: f, User: "ann", Remaining: 5 * time.Second})
	if f.gotTTL != "60s" {
		t.Errorf("minimum lifetime: %q", f.gotTTL)
	}
	if _, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.VaultPKI, Mount: "pki", Role: "r"}, certs.Env{Vault: f, User: "bad;name"}); err == nil {
		t.Error("an unsafe common name was sent to Vault")
	}
	for name, e := range map[string]error{"forbidden": vault.ErrForbidden, "no role": vault.ErrNotFound} {
		_, err := certs.Resolve(context.Background(), src, certs.Env{Vault: &fakeVault{issueErr: e}, User: "ann"})
		var ue *certs.UserError
		if !errors.As(err, &ue) {
			t.Errorf("%s: %v is not a user error", name, err)
		}
	}
}

func TestResolveUpload(t *testing.T) {
	p := valid(t)
	if _, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.Upload}, certs.Env{}); err == nil {
		t.Error("an upload source without an upload was accepted")
	}
	up := &certs.Material{Cert: p.cert, Key: logging.Secret(p.key)}
	if m, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.Upload, Uploaded: up}, certs.Env{}); err != nil || m.Cert != p.cert {
		t.Errorf("%v", err)
	}
	bad := &certs.Material{Cert: p.cert, Key: logging.Secret(valid(t).key)}
	if _, err := certs.Resolve(context.Background(), certs.Source{Kind: certs.Upload, Uploaded: bad}, certs.Env{}); err == nil {
		t.Error("a mismatched upload was accepted")
	}
}

func TestSourceCheck(t *testing.T) {
	ok := []certs.Source{
		{Kind: certs.Files, CertFile: "a", KeyFile: "b"},
		{Kind: certs.VaultKV, Mount: "secret", Path: "a/b"},
		{Kind: certs.VaultKV, Mount: "kv", Path: "a", Version: 1},
		{Kind: certs.VaultPKI, Mount: "pki", Role: "r", CommonName: "{{vault_user}}", TTL: "10m"},
		{Kind: certs.Upload},
	}
	for _, s := range ok {
		if err := s.Check(); err != nil {
			t.Errorf("%+v refused: %v", s, err)
		}
	}
	bad := []certs.Source{
		{Kind: "magic"}, {Kind: ""},
		{Kind: certs.Files, CertFile: "a"},
		{Kind: certs.VaultKV, Mount: "secret", Path: "../x"},
		{Kind: certs.VaultKV, Mount: "secret", Path: "/abs"},
		{Kind: certs.VaultKV, Mount: "secret", Path: "a b"},
		{Kind: certs.VaultKV, Mount: "a b", Path: "x"},
		{Kind: certs.VaultKV, Mount: "secret", Path: "x", Version: 3},
		{Kind: certs.VaultPKI, Mount: "pki"},
		{Kind: certs.VaultPKI, Mount: "pki", Role: "r", CommonName: "a;b"},
		{Kind: certs.VaultPKI, Mount: "pki", Role: "r", TTL: "soon"},
		{Kind: certs.VaultPKI, Mount: "pki", Role: "r", TTL: "-5m"},
	}
	for _, s := range bad {
		if err := s.Check(); err == nil {
			t.Errorf("%+v accepted", s)
		}
	}
}
