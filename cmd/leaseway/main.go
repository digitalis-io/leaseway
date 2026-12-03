package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/digitalis-io/leaseway/internal/config"
	"github.com/digitalis-io/leaseway/internal/console"
	"github.com/digitalis-io/leaseway/internal/logging"
	"github.com/digitalis-io/leaseway/internal/session"
	"github.com/digitalis-io/leaseway/internal/vault"
	"github.com/digitalis-io/leaseway/internal/web"
	webui "github.com/digitalis-io/leaseway/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "leaseway:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if err != nil {
		return err
	}
	log, err := logging.New(os.Stderr, cfg.LogLevel)
	if err != nil {
		return err
	}
	vc, err := vault.New(cfg.VaultAddr)
	if err != nil {
		return err
	}
	store, err := session.NewStore(session.Options{IdleTimeout: cfg.SessionIdle, MaxLifetime: cfg.SessionMax})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return web.Run(ctx, cfg, web.Deps{
		Auth: vc, Store: store, Log: log, SecureCookie: cfg.SecureCookies(),
		Console: web.ConsoleDeps{
			Engines: console.Engines{
				console.EngineCassandra:  console.Cassandra{Binary: cfg.CQLAIPath},
				console.EnginePostgres:   console.Postgres{Binary: cfg.PSQLPath},
				console.EngineKubernetes: console.Kubernetes{Shell: cfg.KubeShell},
			},
			IdleTimeout: cfg.ConsoleIdle, Clusters: cfg.Clusters, AllowUpload: cfg.AllowCertUpload, MaxPerSession: cfg.MaxConsoles, AllowedHosts: cfg.CQLAllowedHosts, DisallowSkipVerify: cfg.CQLDisallowSkipVerify,
			TLS: console.TLS{Enabled: cfg.CQLTLS, CAFile: cfg.CQLCAFile, SkipVerify: cfg.CQLSkipVerify},
		},
		UI: webui.FS(), AuthMounts: cfg.AuthMounts, PublicURL: cfg.PublicURL, OIDCRole: cfg.OIDCRole,
	})
}
