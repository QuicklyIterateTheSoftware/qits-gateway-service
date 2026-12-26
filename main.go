// Command qits-gateway-service is the platform's WireGuard gateway: it holds
// the tunnel peers dial, and forwards their flows into qits-private from its
// own address there (qits-3259).
//
// WireGuard and gVisor's network stack run in this process. The kernel carries
// the peers' TCP connections with BBR, over a TUN device made at start with
// NET_ADMIN (internal/kerneltcp); no root and no sysctl. Production code imports no qits module, so a dependency bump of a qits
// library never redeploys the gateway; every redeploy resets the flows in
// flight.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/app"
	"qits.wohlben.eu/qits-gateway-service/internal/config"
	"qits.wohlben.eu/qits-gateway-service/internal/idp"
	"qits.wohlben.eu/qits-gateway-service/internal/kerneltcp"
	"qits.wohlben.eu/qits-gateway-service/internal/logx"
	"qits.wohlben.eu/qits-gateway-service/internal/memlimit"
	"qits.wohlben.eu/qits-gateway-service/internal/peers"
	"qits.wohlben.eu/qits-gateway-service/internal/report"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "qits-gateway-service stopped:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	tokens := &idp.Source{URL: cfg.IdpURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}

	level := slog.LevelInfo
	if strings.EqualFold(os.Getenv("QITS_GATEWAY_LOG_LEVEL"), "debug") {
		level = slog.LevelDebug
	}
	var exporter *logx.Exporter
	if cfg.TelemetryEndpoint != "" {
		exporter = &logx.Exporter{
			Endpoint: cfg.TelemetryEndpoint, Auth: tokens, Service: cfg.ServiceName, Resource: cfg.ResourceAttributes,
			OnError: func(err error) { fmt.Fprintln(os.Stderr, "qits-gateway-service: log export failed:", err) },
		}
	}
	logs := logx.New(os.Stdout, level, exporter)
	log := logs.Logger("qits.gateway")
	slog.SetDefault(log)

	// The soft memory limit, from the container's limit (qits-3554).
	hard, soft := memlimit.Apply("/sys/fs/cgroup")
	log.Info("memory limit", "containerBytes", hard, "softLimitBytes", soft)

	exportCtx, stopExport := context.WithCancel(context.Background())
	exported := make(chan struct{})
	if exporter != nil {
		go func() { exporter.Run(exportCtx); close(exported) }()
	} else {
		close(exported)
	}
	defer func() { stopExport(); <-exported }()

	poller := &peers.Client{BaseURL: cfg.NetworkAccessURL, Application: cfg.Application, Auth: tokens}
	reports := &report.Client{BaseURL: cfg.NetworkAccessURL, Application: cfg.Application, Auth: tokens}
	g, err := app.Start(app.Options{
		Config: cfg, Poller: poller,
		// Asked only when the state volume holds no key: for two minutes,
		// then the start fails and the task is started again.
		Named: report.NamedKey(ctx, reports, 5*time.Second, 2*time.Minute, log),
		// Uses the container's NET_ADMIN, and gives it up.
		KernelTCP: kerneltcp.Open,
		Log:       log, PeerLog: logs.Logger(peers.Logger), FlowLog: logs.Logger("qits.gateway.flow"),
	})
	if err != nil {
		return err
	}
	defer g.Close()

	mux := http.NewServeMux()
	g.Probes.Register(mux)
	srv := &http.Server{Addr: cfg.HTTPAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()

	reporter := &report.Reporter{
		Client: reports,
		Key:    g.Key,
		Fixed: report.Report{
			ListenPort:    cfg.ListenPort,
			TunnelAddress: cfg.TunnelAddress().String(),
			TunnelCidr:    cfg.Address.Masked().String(),
			DNSAddress:    cfg.TunnelAddress().String(),
			MTU:           cfg.MTU,
			Domain:        cfg.Domain,
			RoutedCidrs:   cidrs(cfg),
		},
		Domain: cfg.Domain, Override: cfg.PublicAddress, Log: log,
	}
	go reporter.Run(ctx)
	go g.Run(ctx)

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("health listener: %w", err)
		}
	}
	log.Info("stopping")
	shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	if err := g.Peers.Sync(); err != nil {
		log.Warn("the endpoints could not be saved at stop", "error", err)
	}
	return nil
}

func cidrs(c config.Config) []string {
	out := make([]string, 0, len(c.RoutedCIDRs))
	for _, p := range c.RoutedCIDRs {
		out = append(out, p.String())
	}
	return out
}
