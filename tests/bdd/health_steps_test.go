//go:build bdd

package bdd_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing/fstest"

	"github.com/cucumber/godog"
	"github.com/digitalis-io/leaseway/internal/web"
)

type healthWorld struct {
	srv  *httptest.Server
	resp *http.Response
}

func initHealthSteps(sc *godog.ScenarioContext) {
	w := &healthWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = healthWorld{srv: httptest.NewServer(web.Handler(web.Deps{}))}
		return ctx, nil
	})
	// Close in After so it runs even when a step failed.
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		if w.resp != nil {
			_ = w.resp.Body.Close()
		}
		if w.srv != nil {
			w.srv.Close()
		}
		return ctx, nil
	})
	sc.Step(`^the app files are built into the binary$`, func() {
		w.srv.Close()
		w.srv = httptest.NewServer(web.Handler(web.Deps{UI: fstest.MapFS{
			"index.html":               {Data: []byte(`<!doctype html><title>Leaseway</title>`)},
			"assets/index-abc123.js":   {Data: []byte(`console.log("app")`)},
			"assets/font-abc123.woff2": {Data: []byte("wOF2")},
			"secret.txt":               {Data: []byte("not for the web")},
		}}))
	})
	sc.Step(`^the response header "([^"]*)" (is|contains) "([^"]*)"$`, func(name, how, want string) error {
		got := w.resp.Header.Get(name)
		if (how == "is" && got != want) || (how == "contains" && !strings.Contains(got, want)) {
			return fmt.Errorf("header %s is %q, want it to %s %q", name, got, how, want)
		}
		return nil
	})
	sc.Step(`^the response body contains "([^"]*)"$`, func(want string) error {
		b, _ := io.ReadAll(w.resp.Body)
		if !strings.Contains(string(b), want) {
			return fmt.Errorf("body %q does not contain %q", b, want)
		}
		return nil
	})
	sc.Step(`^I request "([A-Z]+)" "([^"]*)"$`, func(method, path string) error {
		req, err := http.NewRequest(method, w.srv.URL+path, nil)
		if err != nil {
			return err
		}
		w.resp, err = http.DefaultClient.Do(req)
		return err
	})
	sc.Step(`^the response status is (\d+)$`, func(want int) error {
		if w.resp.StatusCode != want {
			return fmt.Errorf("status %d, want %d", w.resp.StatusCode, want)
		}
		return nil
	})
}
