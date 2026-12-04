// Command v2node is a minimal OutboundAll v2 Node for acceptance testing:
// tsnet provider + WhoIs-gated bridge + loopback dial. It does not start sshd
// itself; the bridge dials the configured loopback target (an existing
// rootless sshd or test echo service).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	v2bridge "github.com/takomitkm/outboundall/internal/bridge/v2"
	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	v2enroll "github.com/takomitkm/outboundall/internal/enroll/v2"
	v2identity "github.com/takomitkm/outboundall/internal/identity/v2"
	v2tailnet "github.com/takomitkm/outboundall/internal/tailnet/v2"
)

// providerWhoIs adapts the tailnet provider to the bridge resolver interface.
type providerWhoIs struct{ p *v2tailnet.Provider }

func (w providerWhoIs) Resolve(ctx context.Context, remoteAddr string) (v2identity.TailnetPeerIdentity, error) {
	lc, err := w.p.LocalClient()
	if err != nil {
		return v2identity.TailnetPeerIdentity{}, err
	}
	return v2tailnet.ResolvePeer(ctx, lc, remoteAddr)
}

// registryAuthorizer adapts the enrollment registry to the bridge Authorizer.
type registryAuthorizer struct{ r *v2enroll.Registry }

func (a registryAuthorizer) Authorize(ctx context.Context, peer v2identity.TailnetPeerIdentity) (bool, error) {
	return a.r.AuthorizePeer(peer)
}

func main() {
	var (
		configPath   = flag.String("config", "", "v2 config.json path")
		registryPath = flag.String("registry", "", "v2 application registry path")
		authKey      = flag.String("authkey", os.Getenv("TS_AUTHKEY"), "short-lived enrollment key (env preferred)")
		verbose      = flag.Bool("v", false, "verbose tsnet logging (acceptance evidence)")
		revokeAfter  = flag.Duration("revoke-after", 0, "test-only: application revoke (close all bridge sessions) after this delay")
	)
	flag.Parse()
	if *configPath == "" || *registryPath == "" {
		log.Fatal("-config and -registry required")
	}

	cfg, err := cfgv2.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	reg, err := v2enroll.Load(*registryPath)
	if err != nil {
		log.Fatalf("registry: %v", err)
	}
	log.Printf("v2 node starting: hostname=%s tailnet=%s sshd=%s peers=%d",
		cfg.Tailnet.Hostname, cfg.Tailnet.ListenAddress, cfg.SSHD.Listen, len(reg.Peers))

	var provider *v2tailnet.Provider
	if *verbose {
		provider, err = v2tailnet.NewWithLogf(cfg, log.Printf)
	} else {
		provider, err = v2tailnet.New(cfg)
	}
	if err != nil {
		log.Fatalf("provider: %v", err)
	}
	defer provider.Close()

	ctx, cancel := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; log.Printf("signal, shutting down"); cancel() }()

	if err := provider.Start(ctx, *authKey); err != nil {
		log.Fatalf("start: %v", err)
	}
	st, err := provider.Status(ctx)
	if err != nil {
		log.Fatalf("status: %v", err)
	}
	log.Printf("tailnet ready: ips=%v", st.IPs)

	bridge, err := v2bridge.New(cfg, registryAuthorizer{r: reg}, providerWhoIs{p: provider}, cfg.SSHD.Listen)
	if err != nil {
		log.Fatalf("bridge: %v", err)
	}

	ln, err := provider.Listen("tcp", cfg.Tailnet.ListenAddress)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	log.Printf("tailnet listener on %s (no host OS listener)", ln.Addr())

	go func() {
		if err := bridge.Serve(ctx, ln); err != nil {
			log.Printf("serve: %v", err)
		}
	}()

	if *revokeAfter > 0 {
		go func() {
			time.Sleep(*revokeAfter)
			n := bridge.RevokeAll()
			log.Printf("REVOKE_ALL_CLOSED=%d", n)
		}()
	}

	<-ctx.Done()
	bridge.Close()
	_ = ln.Close()
	fmt.Println("v2node stopped")
}
