package vault_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/digitalis-io/leaseway/internal/vault"
)

// serve answers the two reads DatabaseTarget makes: the role, then the connection.
func serve(t *testing.T, plugin, details string) *vault.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/roles/r1"):
			_, _ = w.Write([]byte(`{"data":{"db_name":"conn1"}}`))
		case strings.HasSuffix(r.URL.Path, "/config/conn1"):
			_, _ = fmt.Fprintf(w, `{"data":{"plugin_name":%q,"connection_details":%s}}`, plugin, details)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := vault.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDatabaseTarget(t *testing.T) {
	cass := "cassandra-database-plugin"
	pg := "postgresql-database-plugin"
	cases := []struct {
		name, plugin, details string
		want                  vault.Target
		err                   string
	}{
		{"cassandra first host", cass, `{"hosts":"a.internal, b.internal","port":9142,"tls":true}`,
			vault.Target{Engine: "cassandra", Host: "a.internal", Port: 9142, TLS: true}, ""},
		{"cassandra default port", cass, `{"hosts":"a.internal"}`, vault.Target{Engine: "cassandra", Host: "a.internal", Port: 9042}, ""},
		{"cassandra port as text", cass, `{"hosts":"a","port":"9043"}`, vault.Target{Engine: "cassandra", Host: "a", Port: 9043}, ""},
		{"cassandra no host", cass, `{"port":9042}`, vault.Target{}, "no host"},
		{"postgres full url", pg, `{"connection_url":"postgresql://{{username}}:{{password}}@pg.internal:5433/orders?sslmode=verify-full"}`,
			vault.Target{Engine: "postgres", Host: "pg.internal", Port: 5433, TLS: true, Database: "orders"}, ""},
		{"postgres default port and no tls", pg, `{"connection_url":"postgres://{{username}}:{{password}}@pg.internal/orders?sslmode=disable"}`,
			vault.Target{Engine: "postgres", Host: "pg.internal", Port: 5432, Database: "orders"}, ""},
		{"postgres sslmode require", pg, `{"connection_url":"postgresql://{{username}}:{{password}}@h/db?sslmode=require"}`,
			vault.Target{Engine: "postgres", Host: "h", Port: 5432, TLS: true, Database: "db"}, ""},
		{"postgres without sslmode", pg, `{"connection_url":"postgresql://{{username}}:{{password}}@h:5432/db"}`,
			vault.Target{Engine: "postgres", Host: "h", Port: 5432, Database: "db"}, ""},
		{"postgres key=value form is not read", pg, `{"connection_url":"host=h port=5432 dbname=x"}`, vault.Target{}, "no host"},
		{"postgres bad port", pg, `{"connection_url":"postgresql://u:p@h:99999/db"}`, vault.Target{}, "bad port"},
		{"unsupported plugin", "mongodb-database-plugin", `{"connection_url":"mongodb://h"}`, vault.Target{}, "unsupported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := serve(t, c.plugin, c.details).DatabaseTarget(context.Background(), "tok", "database", "r1")
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("error %v, want one containing %q", err, c.err)
				}
				if c.plugin == "mongodb-database-plugin" && !errors.Is(err, vault.ErrUnsupportedEngine) {
					t.Fatalf("error %v is not ErrUnsupportedEngine", err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %+v (%v), want %+v", got, err, c.want)
			}
		})
	}
}
