package config

import (
	"fmt"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaults(t *testing.T) {
	c, err := load(env(map[string]string{
		"QITS_DOMAIN": "Example.TEST", "QITS_ENVIRONMENT": "dev",
		"QITS_RESOURCE_IDP_CLIENT_ID": "id", "QITS_RESOURCE_IDP_CLIENT_SECRET": "secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain != "example.test" || c.ListenPort != 47812 || c.MTU != 1380 || c.Address.String() != "100.96.0.1/24" ||
		c.RoutedCIDRs[0].String() != "10.231.0.0/20" || c.DNSAlias != "dev-qits-dns" || c.EdgeAlias != "dev-qits-edge-private" ||
		c.DNSPort != 5300 || c.IdpURL != "https://idp.qits.example.test/idp" ||
		c.NetworkAccessURL != "https://network-access.qits.example.test" ||
		c.TelemetryEndpoint != "https://observability.qits.example.test/observability/api/otel" ||
		c.StateDir != "/state" || c.ImportDir != "/import/edge-wireguard" || c.Application != "qits-gateway" {
		t.Fatalf("defaults: %+v", c)
	}
}

// No idp client, no start: there is no open mode.
func TestRefusesWithoutTheIdpClient(t *testing.T) {
	_, err := load(env(map[string]string{"QITS_DOMAIN": "example.test", "QITS_ENVIRONMENT": "dev"}))
	if err == nil || !strings.Contains(err.Error(), "QITS_RESOURCE_IDP_CLIENT_ID") {
		t.Fatalf("got %v", err)
	}
}

func TestRefusesARoutedCIDROverlappingTheTunnel(t *testing.T) {
	_, err := load(env(map[string]string{
		"QITS_DOMAIN": "example.test", "QITS_ENVIRONMENT": "dev",
		"QITS_RESOURCE_IDP_CLIENT_ID": "id", "QITS_RESOURCE_IDP_CLIENT_SECRET": "secret",
		"QITS_GATEWAY_ROUTED_CIDRS": "100.96.0.0/16",
	}))
	if err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("got %v", err)
	}
}

// The deployer's OpenTelemetry identity reaches the log export.
func TestOpenTelemetryIdentity(t *testing.T) {
	c, err := load(env(map[string]string{
		"QITS_DOMAIN": "example.test", "QITS_ENVIRONMENT": "dev",
		"QITS_RESOURCE_IDP_CLIENT_ID": "id", "QITS_RESOURCE_IDP_CLIENT_SECRET": "secret",
		"OTEL_SERVICE_NAME":        "qits-gateway",
		"OTEL_RESOURCE_ATTRIBUTES": "service.version=abc,deployment.environment.name=dev,service.name=x,service.instance.id=dev-qits-gateway%2E1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"service.version", "abc"}, {"deployment.environment.name", "dev"}, {"service.instance.id", "dev-qits-gateway.1"}}
	if c.ServiceName != "qits-gateway" || fmt.Sprint(c.ResourceAttributes) != fmt.Sprint(want) {
		t.Fatalf("got %q %v", c.ServiceName, c.ResourceAttributes)
	}
}

// Standby unless the edge's volume is mounted at the import directory; the
// setting overrides the mount check.
func TestHoldsTunnel(t *testing.T) {
	base := map[string]string{
		"QITS_DOMAIN": "example.test", "QITS_ENVIRONMENT": "dev",
		"QITS_RESOURCE_IDP_CLIENT_ID": "id", "QITS_RESOURCE_IDP_CLIENT_SECRET": "secret",
	}
	table := "22 1 0:21 / / rw - overlay overlay rw\n" +
		"25 22 8:1 /qits-gateway-state/_data /state rw - ext4 /dev/sda1 rw\n"
	cases := []struct {
		name   string
		mounts string
		setVal string
		want   bool
	}{
		{"standby: no mount", table, "", false},
		{"cutover: the edge's volume", table + "26 22 8:1 /qits-edge-private-wireguard/_data /import/edge-wireguard ro - ext4 /dev/sda1 rw\n", "", true},
		{"a path with a space", table + "26 22 8:1 /v /import/edge\\040wireguard ro - ext4 /dev/sda1 rw\n", "", false},
		{"the setting wins over a mount", table + "26 22 8:1 /v /import/edge-wireguard ro - ext4 /dev/sda1 rw\n", "false", false},
		{"the setting wins over no mount", table, "true", true},
	}
	defer func(old func() ([]byte, error)) { mountInfo = old }(mountInfo)
	for _, c := range cases {
		mountInfo = func() ([]byte, error) { return []byte(c.mounts), nil }
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		if c.setVal != "" {
			m["QITS_GATEWAY_HOLDS_TUNNEL"] = c.setVal
		}
		got, err := load(env(m))
		if err != nil || got.HoldsTunnel != c.want {
			t.Errorf("%s: holds %v (%s), want %v; %v", c.name, got.HoldsTunnel, got.HoldsTunnelBy, c.want, err)
		}
	}
	mountInfo = func() ([]byte, error) { return nil, fmt.Errorf("no /proc") }
	if got, err := load(env(base)); err != nil || got.HoldsTunnel {
		t.Errorf("an unreadable mount table must mean standby: %v %v", got.HoldsTunnel, err)
	}
	base["QITS_GATEWAY_HOLDS_TUNNEL"] = "maybe"
	if _, err := load(env(base)); err == nil || !strings.Contains(err.Error(), "QITS_GATEWAY_HOLDS_TUNNEL") {
		t.Errorf("a bad setting must refuse: %v", err)
	}
}
