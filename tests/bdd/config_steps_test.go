//go:build bdd

package bdd_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/cucumber/godog"
	"github.com/digitalis-io/leaseway/internal/config"
)

// configWorld is per scenario: godog calls the initializer once per
// scenario, so parallel scenarios never share it.
type configWorld struct {
	env map[string]string
	cfg config.Config
	err error
}

func initConfigSteps(sc *godog.ScenarioContext) {
	w := &configWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = configWorld{env: map[string]string{}}
		return ctx, nil
	})
	sc.Step(`^the environment sets the listen address to "([^"]*)"$`, func(addr string) {
		w.env["LEASEWAY_LISTEN"] = addr
	})
	sc.Step(`^I start with no settings$`, func() { w.load() })
	sc.Step(`^I start listening on "([^"]*)" (without TLS|with TLS)$`, func(addr, tls string) {
		args := []string{"-listen", addr}
		if tls == "with TLS" {
			args = append(args, "-tls-cert", "cert.pem", "-tls-key", "key.pem")
		}
		w.load(args...)
	})
	sc.Step(`^I start with a TLS certificate but no key$`, func() { w.load("-tls-cert", "cert.pem") })
	sc.Step(`^I start with the flag listen "([^"]*)"$`, func(addr string) { w.load("-listen", addr) })
	sc.Step(`^I start with the Vault address "([^"]*)"$`, func(addr string) { w.load("-vault-addr", addr) })
	sc.Step(`^I start with the session idle time "([^"]*)" and maximum lifetime "([^"]*)"$`, func(idle, max string) {
		w.load("-session-idle", idle, "-session-max", max)
	})
	sc.Step(`^I start with the console idle time "([^"]*)"$`, func(v string) { w.load("-console-idle", v) })
	sc.Step(`^I start with console users from "([^"]*)" for "([^"]*)"$`, func(base, count string) {
		w.load("-console-uid-base", base, "-console-uid-count", count)
	})
	sc.Step(`^I start with the sign-in methods "([^"]*)"$`, func(v string) { w.load("-auth-mounts", v) })
	sc.Step(`^I start with the public address "([^"]*)"$`, func(v string) { w.load("-public-url", v) })
	sc.Step(`^I start with the database host "([^"]*)" and port "([^"]*)"$`, func(host, port string) {
		w.load("-cql-host", host, "-cql-port", port)
	})
	sc.Step(`^I start with the allowed hosts "([^"]*)"$`, func(v string) { w.load("-cql-allowed-hosts", v) })
	sc.Step(`^I start with the clusters file "([^"]*)"$`, func(path string) { w.load("-clusters-file", path) })
	sc.Step(`^I start with a clusters file containing "([^"]*)"$`, func(content string) error {
		return w.loadClusters(strings.ReplaceAll(content, `\n`, "\n"))
	})
	sc.Step(`^I start with the database host "([^"]*)" and a clusters file defining "([^"]*)"$`, func(host, name string) error {
		doc := fmt.Sprintf("clusters:\n  - {name: %s, engine: cassandra, address: x}\n", name)
		return w.loadClusters(doc, "-cql-host", host)
	})
	sc.Step(`^the service is (accepted|refused)$`, w.outcome)
	sc.Step(`^the service listens on loopback$`, func() error {
		host, _, err := net.SplitHostPort(w.cfg.Listen)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("listen host %q is not loopback", host)
		}
		return nil
	})
	sc.Step(`^the service listens on "([^"]*)"$`, func(addr string) error {
		if w.err != nil {
			return w.err
		}
		if w.cfg.Listen != addr {
			return fmt.Errorf("listens on %q, want %q", w.cfg.Listen, addr)
		}
		return nil
	})
}

func (w *configWorld) load(args ...string) {
	w.cfg, w.err = config.Load(args, func(k string) string { return w.env[k] })
}

func (w *configWorld) outcome(want string) error {
	switch {
	case want == "accepted" && w.err != nil:
		return fmt.Errorf("want accepted, got error: %w", w.err)
	case want == "refused" && w.err == nil:
		return fmt.Errorf("want refused, but %q was accepted", w.cfg.Listen)
	}
	return nil
}

// loadClusters writes the document to a temporary file and starts with it.
func (w *configWorld) loadClusters(doc string, extra ...string) error {
	f, err := os.CreateTemp("", "leaseway-clusters-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(doc); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	w.load(append([]string{"-clusters-file", f.Name()}, extra...)...)
	return nil
}
