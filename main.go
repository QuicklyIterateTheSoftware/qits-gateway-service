// Command qits-gateway-service is the platform's WireGuard gateway: it holds
// the tunnel peers dial, and forwards their flows into qits-private from its
// own address there (qits-3259).
//
// WireGuard and the TCP/IP stack both run in this process (wireguard-go on a
// gVisor netstack), so the container needs no NET_ADMIN, no sysctl and no
// root. Production code imports no qits module, so a dependency bump of a qits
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
	g, err := app.Start(app.Options{
		Config: cfg, Poller: poller,
		Log: log, PeerLog: logs.Logger(peers.Logger), FlowLog: logs.Logger("qits.gateway.flow"),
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
		Client: &report.Client{BaseURL: cfg.NetworkAccessURL, Application: cfg.Application, Auth: tokens},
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
		Standby: !cfg.HoldsTunnel,
	}
	if cfg.HoldsTunnel {
		log.Info("this deployment holds the tunnel", "decidedBy", cfg.HoldsTunnelBy)
	} else {
		log.Info("standby: this deployment does not hold the tunnel and never reports itself", "decidedBy", cfg.HoldsTunnelBy)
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
