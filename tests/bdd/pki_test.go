//go:build bdd

package bdd_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"time"
)

// pemPair is a CA and a client certificate signed by it, as text.
type pemPair struct{ ca, cert, key string }

// newPemPair makes a pair valid over the given period.
func newPemPair(cn string, notBefore, notAfter time.Time) pemPair {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bdd-ca"}, NotBefore: notBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: notBefore, NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return pemPair{ca: enc("CERTIFICATE", caDER), cert: enc("CERTIFICATE", der), key: enc("EC PRIVATE KEY", keyDER)}
}

func validPemPair(cn string) pemPair {
	return newPemPair(cn, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func expiredPemPair(cn string) pemPair {
	return newPemPair(cn, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
}

// sig is a short fingerprint of a PEM block that tells two pairs apart: the
// first characters of its first line of data.
func sig(pemText string) string {
	lines := strings.Split(strings.TrimSpace(pemText), "\n")
	if len(lines) < 2 {
		return ""
	}
	l := lines[1]
	if len(l) > 16 {
		l = l[:16]
	}
	return l
}

// keyBody is a part of the private key that would show up if it leaked.
func keyBody(pair pemPair) string {
	lines := strings.Split(strings.TrimSpace(pair.key), "\n")
	if len(lines) < 3 {
		return pair.key
	}
	return lines[1]
}
