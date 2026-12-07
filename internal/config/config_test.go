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
