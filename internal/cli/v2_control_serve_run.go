package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
	"github.com/takomitkm/outboundall/internal/errs"
)

// runV2ControlServe starts the 102-side enrollment endpoint over HTTPS. The
// Headscale API key is read from the environment named by --api-key-env; it is
// never accepted on argv or written to the store.
func runV2ControlServe(args []string) error {
	fs := flag.NewFlagSet("v2 control serve", flag.ContinueOnError)
	var cfg controlServeConfig
	fs.StringVar(&cfg.Listen, "listen", "", "HTTPS listen address, e.g. 127.0.0.1:18443")
	fs.StringVar(&cfg.Store, "store", "", "durable control store path")
	fs.StringVar(&cfg.HeadscaleURL, "headscale-url", "", "Headscale HTTPS base URL")
	fs.StringVar(&cfg.APIKeyEnv, "api-key-env", "", "env var holding the Headscale API key")
	fs.StringVar(&cfg.AdminTokenEnv, "admin-token-env", "", "env var holding the admin bearer token (admin surface disabled when unset)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "TLS certificate path")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "TLS key path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateControlServeConfig(cfg); err != nil {
		return fmt.Errorf("%w: %v", errs.ErrUsage, err)
	}
	apiKey := os.Getenv(cfg.APIKeyEnv)
	if apiKey == "" {
		return fmt.Errorf("%w: env %s is empty", errs.ErrUsage, cfg.APIKeyEnv)
	}
	// An admin token env that is configured but empty is a misconfiguration:
	// refuse to start rather than silently exposing an unauthenticated admin
	// surface (or silently disabling it against the operator's intent).
	if cfg.AdminTokenEnv != "" && os.Getenv(cfg.AdminTokenEnv) == "" {
		return fmt.Errorf("%w: admin token env %s is empty", errs.ErrUsage, cfg.AdminTokenEnv)
	}
	svc, err := controlv2.LoadService(cfg.Store)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		svc = controlv2.NewService()
	}
	issuer := &controlv2.HeadscaleIssuer{BaseURL: cfg.HeadscaleURL, APIKey: apiKey}
	handler := controlv2.NewControlMux(svc, issuer,
		controlv2.EnrollOptions{PersistPath: cfg.Store},
		controlv2.AdminOptions{Token: os.Getenv(cfg.AdminTokenEnv), PersistPath: cfg.Store})
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey) }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	fmt.Println("V2 CONTROL STOPPED")
	return nil
}
