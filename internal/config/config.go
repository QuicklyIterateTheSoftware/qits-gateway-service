// Package config reads the gateway's settings from the environment.
//
// The deployer sets QITS_DOMAIN, QITS_ENVIRONMENT, QITS_APPLICATION and the
// idp client (QITS_RESOURCE_IDP_*). Everything else has a default that fits
// the platform; the QITS_GATEWAY_* names exist for tests and for a break-glass
// change.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is every setting the gateway reads.
type Config struct {
	// Domain is QITS_DOMAIN: the zone peers resolve, reported as `domain`,
	// and the apex whose A record is the public address.
	Domain string
	// Environment is QITS_ENVIRONMENT, the prefix of the wire aliases.
	Environment string
	// Application is QITS_APPLICATION: the name the gateway reports under.
	Application string

	// StateDir holds private.key and peers.json (the private volume).
	StateDir string
	// ImportDir is the edge's WireGuard volume, mounted read-only.
	ImportDir string
	// HoldsTunnel is true when this deployment holds the tunnel: its spec
	// mounts the edge's volume at ImportDir, which only the cutover spec
	// does, together with the publish of the UDP port. False is standby:
	// the gateway never reports itself, whatever its state volume says.
	// QITS_GATEWAY_HOLDS_TUNNEL=true|false overrides the mount check.
	HoldsTunnel bool
	// HoldsTunnelBy says how HoldsTunnel was decided, for the start log.
	HoldsTunnelBy string

	// ListenPort is the UDP port WireGuard binds.
	ListenPort int
	// Address is the gateway's own tunnel address with its prefix: 100.96.0.1/24.
	Address netip.Prefix
	// MTU of the tunnel.
	MTU int
	// RoutedCIDRs are the networks peers reach through the gateway.
	RoutedCIDRs []netip.Prefix

	// DNSAlias and EdgeAlias are the wire aliases behind 100.96.0.1.
	DNSAlias  string
	EdgeAlias string
	// DNSPort is the tunnel-view DNS port on both aliases.
	DNSPort int

	// PublicAddress, when valid, replaces the apex lookup.
	PublicAddress netip.Addr

	// HTTPAddr is where health listens.
	HTTPAddr string

	// IdpURL, ClientID and ClientSecret are the gateway's own idp client.
	IdpURL       string
	ClientID     string
	ClientSecret string

	// NetworkAccessURL is qits-network-access's origin, without a path.
	NetworkAccessURL string

	// TelemetryEndpoint is the OTLP/HTTP base; empty turns the export off.
	TelemetryEndpoint string
	// ServiceName is OTEL_SERVICE_NAME, else Application: the logs' service.name.
	ServiceName string
	// ResourceAttributes are OTEL_RESOURCE_ATTRIBUTES (k=v,k=v) in their order:
	// the deployer writes service.version, deployment.environment.name and
	// service.instance.id there for every service.
	ResourceAttributes [][2]string

	// PollWait is how long one peer long-poll waits for a change.
	PollWait time.Duration
}

// Load reads the environment. It fails on a missing or malformed value; there
// is no mode without the idp client.
func Load() (Config, error) { return load(os.LookupEnv) }

func load(lookup func(string) (string, bool)) (Config, error) {
	get := func(name, fallback string) string {
		if v, ok := lookup(name); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}
	var errs []error
	c := Config{
		Domain:      strings.TrimSuffix(strings.ToLower(get("QITS_DOMAIN", "")), "."),
		Environment: get("QITS_ENVIRONMENT", ""),
		Application: get("QITS_APPLICATION", "qits-gateway"),
		StateDir:    get("QITS_GATEWAY_STATE_DIR", "/state"),
		ImportDir:   get("QITS_GATEWAY_IMPORT_DIR", "/import/edge-wireguard"),
		HTTPAddr:    get("QITS_GATEWAY_HTTP_ADDR", ":8080"),
	}
	if c.Domain == "" {
		errs = append(errs, errors.New("QITS_DOMAIN is not set"))
	}
	intOf := func(name, fallback string, low, high int) int {
		raw := get(name, fallback)
		n, err := strconv.Atoi(raw)
		if err != nil || n < low || n > high {
			errs = append(errs, fmt.Errorf("%s is %q, not a number from %d to %d", name, raw, low, high))
		}
		return n
	}
	c.ListenPort = intOf("QITS_GATEWAY_LISTEN_PORT", "47812", 1, 65535)
	c.MTU = intOf("QITS_GATEWAY_MTU", "1380", 576, 65535)
	c.DNSPort = intOf("QITS_GATEWAY_DNS_PORT", "5300", 1, 65535)

	raw := get("QITS_GATEWAY_ADDRESS", "100.96.0.1/24")
	if p, err := netip.ParsePrefix(raw); err != nil || !p.Addr().Is4() {
		errs = append(errs, fmt.Errorf("QITS_GATEWAY_ADDRESS is %q, not an IPv4 CIDR like 100.96.0.1/24", raw))
	} else {
		c.Address = p
	}
	for _, part := range strings.Split(get("QITS_GATEWAY_ROUTED_CIDRS", "10.231.0.0/20"), ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil || !p.Addr().Is4() {
			errs = append(errs, fmt.Errorf("QITS_GATEWAY_ROUTED_CIDRS holds %q, not an IPv4 CIDR", part))
			continue
		}
		p = p.Masked()
		if c.Address.IsValid() && (p.Contains(c.Address.Addr()) || c.Address.Masked().Contains(p.Addr())) {
			errs = append(errs, fmt.Errorf("QITS_GATEWAY_ROUTED_CIDRS holds %s, which overlaps the tunnel %s", p, c.Address.Masked()))
			continue
		}
		c.RoutedCIDRs = append(c.RoutedCIDRs, p)
	}

	alias := func(name, suffix string) string {
		if v := get(name, ""); v != "" {
			return v
		}
		if c.Environment == "" {
			errs = append(errs, fmt.Errorf("QITS_ENVIRONMENT is not set, so %s has no default", name))
			return ""
		}
		return c.Environment + "-" + suffix
	}
	c.DNSAlias = alias("QITS_GATEWAY_DNS_ALIAS", "qits-dns")
	c.EdgeAlias = alias("QITS_GATEWAY_EDGE_ALIAS", "qits-edge-private")

	if v := get("QITS_GATEWAY_PUBLIC_ADDRESS", ""); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			errs = append(errs, fmt.Errorf("QITS_GATEWAY_PUBLIC_ADDRESS is %q, not an IPv4 address", v))
		} else {
			c.PublicAddress = a
		}
	}

	c.IdpURL = strings.TrimSuffix(get("QITS_RESOURCE_IDP_URL", "https://idp.qits."+c.Domain+"/idp"), "/")
	c.ClientID = get("QITS_RESOURCE_IDP_CLIENT_ID", "")
	c.ClientSecret = get("QITS_RESOURCE_IDP_CLIENT_SECRET", "")
	if c.ClientID == "" || c.ClientSecret == "" {
		errs = append(errs, errors.New("QITS_RESOURCE_IDP_CLIENT_ID and QITS_RESOURCE_IDP_CLIENT_SECRET must be set (resources: idp:client)"))
	}
	c.NetworkAccessURL = strings.TrimSuffix(get("QITS_NETWORK_ACCESS_URL", "https://network-access.qits."+c.Domain), "/")
	if v, ok := lookup("QITS_TELEMETRY_ENDPOINT"); ok {
		c.TelemetryEndpoint = strings.TrimSuffix(strings.TrimSpace(v), "/")
	} else {
		c.TelemetryEndpoint = "https://observability.qits." + c.Domain + "/observability/api/otel"
	}
	if v := get("QITS_GATEWAY_HOLDS_TUNNEL", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("QITS_GATEWAY_HOLDS_TUNNEL is %q, not true or false", v))
		}
		c.HoldsTunnel, c.HoldsTunnelBy = b, "QITS_GATEWAY_HOLDS_TUNNEL"
	} else {
		mounted, err := mountPoint(c.ImportDir)
		c.HoldsTunnel, c.HoldsTunnelBy = mounted, "a mount at "+c.ImportDir
		if err != nil {
			c.HoldsTunnelBy = "no readable mount table (" + err.Error() + "), so standby"
		} else if !mounted {
			c.HoldsTunnelBy = "no mount at " + c.ImportDir
		}
	}
	c.ServiceName = get("OTEL_SERVICE_NAME", c.Application)
	for _, part := range strings.Split(get("OTEL_RESOURCE_ATTRIBUTES", ""), ",") {
		k, v, ok := strings.Cut(part, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || k == "service.name" {
			continue
		}
		if u, err := url.PathUnescape(v); err == nil {
			v = u
		}
		c.ResourceAttributes = append(c.ResourceAttributes, [2]string{k, v})
	}
	wait := get("QITS_GATEWAY_POLL_WAIT", "25s")
	if d, err := time.ParseDuration(wait); err != nil || d < time.Second || d > 5*time.Minute {
		errs = append(errs, fmt.Errorf("QITS_GATEWAY_POLL_WAIT is %q, not a duration from 1s to 5m", wait))
	} else {
		c.PollWait = d
	}
	return c, errors.Join(errs...)
}

// mountInfo is the process' mount table; a variable for the tests.
var mountInfo = func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }

// mountPoint says whether dir is a mount point. The fifth field of a
// mountinfo line is the mount point, with space, tab, newline and backslash
// written as octal escapes.
func mountPoint(dir string) (bool, error) {
	raw, err := mountInfo()
	if err != nil {
		return false, err
	}
	want := filepath.Clean(dir)
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 && filepath.Clean(unescape.Replace(f[4])) == want {
			return true, nil
		}
	}
	return false, nil
}

// TunnelAddress is the gateway's own address in the tunnel: 100.96.0.1.
func (c Config) TunnelAddress() netip.Addr { return c.Address.Addr() }
