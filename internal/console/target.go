package console

import (
	"errors"
	"github.com/digitalis-io/leaseway/internal/certs"
	"net"
	"regexp"
	"strings"
)

// Target is the database address a console connects to.
type Target struct {
	// Engine is what the console talks to: cassandra, postgres or kubernetes.
	Engine string
	// Database is the database to open, for engines that ask for one.
	Database string
	Host     string
	Port     int
	TLS      bool
	// SkipVerify connects with TLS but does not check the server certificate.
	SkipVerify bool
	// CAFile is the CA to check the server with; "" means the server-wide one.
	CAFile string // not sent to the browser
	// CAData is a CA in PEM read from Vault; not sent to the browser.
	CAData string
	// Client says where the client certificate comes from, if the server wants
	// one. Not sent to the browser.
	Client *certs.Source
	// Cluster names the configured cluster this came from, if any.
	Cluster string
	Source  string // "user", "cluster", "server" or "vault"
}

// Known reports whether the target has an address.
func (t Target) Known() bool { return t.Host != "" }

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// ValidTarget checks an address typed by a user.
func ValidTarget(host string, port int) error {
	if len(host) > 253 || host == "" || (net.ParseIP(host) == nil && !hostName.MatchString(host)) {
		return errors.New("enter a host name or IP address")
	}
	if port < 1 || port > 65535 {
		return errors.New("enter a port between 1 and 65535")
	}
	return nil
}

// Policy limits which hosts a user may type. An empty policy allows any.
type Policy struct {
	names []string // exact names, or "*.suffix"
	nets  []*net.IPNet
}

// ParsePolicy reads host names, "*.suffix" patterns and CIDR ranges.
func ParsePolicy(items []string) (Policy, error) {
	var p Policy
	for _, it := range items {
		it = strings.ToLower(strings.TrimSpace(it))
		if it == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(it); err == nil {
			p.nets = append(p.nets, n)
			continue
		}
		if ip := net.ParseIP(it); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			p.nets = append(p.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		if !hostName.MatchString(strings.TrimPrefix(it, "*.")) {
			return Policy{}, errors.New("bad allowed host " + it)
		}
		p.names = append(p.names, it)
	}
	return p, nil
}

func (p Policy) Empty() bool { return len(p.names) == 0 && len(p.nets) == 0 }

// Allows reports whether host may be used. A name is never matched against a
// range, because its address could change between the check and the connection.
func (p Policy) Allows(host string) bool {
	if p.Empty() {
		return true
	}
	host = strings.ToLower(host)
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range p.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, n := range p.names {
		if n == host || (strings.HasPrefix(n, "*.") && strings.HasSuffix(host, n[1:])) {
			return true
		}
	}
	return false
}
