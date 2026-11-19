//go:build bdd

package bdd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cucumber/godog"
	"github.com/digitalis-io/leaseway/internal/logging"
)

type redactionWorld struct {
	secret logging.Secret
	out    string
}

func initRedactionSteps(sc *godog.ScenarioContext) {
	w := &redactionWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = redactionWorld{}
		return ctx, nil
	})
	sc.Step(`^a secret "([^"]*)"$`, func(v string) { w.secret = logging.Secret(v) })
	sc.Step(`^I render it with (.+)$`, w.render)
	sc.Step(`^the output does not contain "([^"]*)"$`, func(s string) error {
		if strings.Contains(w.out, s) {
			return fmt.Errorf("output leaks %q: %s", s, w.out)
		}
		return nil
	})
	sc.Step(`^the output contains "([^"]*)"$`, func(s string) error {
		if !strings.Contains(w.out, s) {
			return fmt.Errorf("output %q lacks %q", w.out, s)
		}
		return nil
	})
	sc.Step(`^revealing it returns "([^"]*)"$`, func(want string) error {
		if got := w.secret.Reveal(); got != want {
			return fmt.Errorf("got %q, want %q", got, want)
		}
		return nil
	})
}

func (w *redactionWorld) render(how string) error {
	type holder struct {
		Password logging.Secret `json:"password"`
	}
	h := holder{Password: w.secret}
	switch how {
	case "%v", "%+v", "%#v", "%s", "%q", "%x":
		w.out = fmt.Sprintf(how, w.secret)
	case "JSON":
		b, err := json.Marshal(w.secret)
		if err != nil {
			return err
		}
		w.out = string(b)
	case "a struct in JSON":
		b, err := json.Marshal(h)
		if err != nil {
			return err
		}
		w.out = string(b)
	case "a struct with %+v":
		w.out = fmt.Sprintf("%+v", h)
	case "the logger":
		var buf bytes.Buffer
		log, err := logging.New(&buf, "info")
		if err != nil {
			return err
		}
		log.Info("login", "password", w.secret)
		w.out = buf.String()
	default:
		return fmt.Errorf("unknown rendering %q", how)
	}
	return nil
}
