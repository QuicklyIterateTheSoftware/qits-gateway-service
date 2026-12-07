// Package contracts_test holds the gateway's contracts to the platform's
// contract tooling (qits-integrations-golib contracts): its own consumer
// pacts and the call guard. There is no OpenAPI check: the gateway serves no
// API, only its health probes, which are not documented.
//
// It is a module of its own, so the production module requires no qits module
// and a bump of a qits library moves only this go.mod (qits-3259).
package contracts_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pact-foundation/pact-go/v2/consumer"
	"github.com/pact-foundation/pact-go/v2/matchers"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/contracts"

	"qits.wohlben.eu/qits-gateway-service/internal/idp"
	"qits.wohlben.eu/qits-gateway-service/internal/peers"
	"qits.wohlben.eu/qits-gateway-service/internal/report"
)

const (
	consumerName  = "qits-gateway-service"
	networkAccess = "qits-network-access-service"

	// The provider states, as qits-network-access names them (ProviderStates.java).
	anAnnouncedPrivateEdge = "an announced private edge"
	aDevicePeer            = "a device peer behind an announced private edge"
	aGatewayRow            = "a device peer behind a gateway that routes the overlay"

	uuidRegex  = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	isoInstant = `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`
	ipv4       = `^\d{1,3}(\.\d{1,3}){3}$`
	cidr       = `^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$`
	wgKey      = `^[A-Za-z0-9+/]{43}=$`
)

// plain sends a request with a fixed bearer: the pact holds the call, not the token.
type plain struct{}

func (plain) Do(c *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", "Bearer pact")
	return c.Do(r)
}

var bearer = matchers.Term("Bearer pact", `^Bearer .+$`)

// networkAccessPact is everything the gateway asks qits-network-access
// (report-gateway.md, "Contracts offered").
func networkAccessPact() contracts.ConsumerPact {
	startup := contracts.OnEvent("StartupEvent")
	return contracts.ConsumerPact{Consumer: consumerName, Provider: networkAccess, Rows: []contracts.Row{
		{
			Trigger: startup, State: anAnnouncedPrivateEdge, OperationID: "getPrivateEdge",
			Client: "internal/report.Client.CurrentEdge",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest("GET", "/network-access/api/private-edge", func(b *consumer.V4RequestBuilder) {
					b.Header("Authorization", bearer)
				}).WillRespondWith(200, func(b *consumer.V4ResponseBuilder) {
					b.Header("Content-Type", matchers.Term("application/json", "application/json.*"))
					b.JSONBody(map[string]any{"publicKey": matchers.Term("AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=", wgKey)})
				})
			},
			Call: func(ctx context.Context, base string) error {
				key, found, err := (&report.Client{BaseURL: base, Application: "qits-gateway", Auth: plain{}}).CurrentEdge(ctx)
				if err == nil && (!found || key == "") {
					err = fmt.Errorf("no private edge read")
				}
				return err
			},
		},
		{
			Trigger: startup, State: anAnnouncedPrivateEdge, OperationID: "reportPrivateEdge",
			Client: "internal/report.Client.Put",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest("PUT", "/network-access/api/private-edges/qits-gateway", func(b *consumer.V4RequestBuilder) {
					b.Header("Authorization", bearer)
					b.Header("Content-Type", matchers.S("application/json"))
					b.JSONBody(map[string]any{
						"publicKey":     matchers.Term(gatewayKey, wgKey),
						"publicAddress": matchers.Term("46.224.171.33", ipv4),
						"listenPort":    matchers.Like(47812),
						"tunnelAddress": matchers.Term("100.96.0.1", ipv4),
						"tunnelCidr":    matchers.Term("100.96.0.0/24", cidr),
						"dnsAddress":    matchers.Term("100.96.0.1", ipv4),
						"mtu":           matchers.Like(1380),
						"domain":        matchers.Like("wohlben.eu"),
						"routedCidrs":   matchers.EachLike(matchers.Term("10.231.0.0/20", cidr), 1),
						"reportedAt":    matchers.Term("2026-12-06T12:00:00Z", isoInstant),
					})
				}).WillRespondWith(204)
			},
			Call: func(ctx context.Context, base string) error {
				return (&report.Client{BaseURL: base, Application: "qits-gateway", Auth: plain{}}).Put(ctx, report.Report{
					PublicKey: gatewayKey, PublicAddress: "46.224.171.33", ListenPort: 47812,
					TunnelAddress: "100.96.0.1", TunnelCidr: "100.96.0.0/24", DNSAddress: "100.96.0.1", MTU: 1380,
					Domain: "wohlben.eu", RoutedCidrs: []string{"10.231.0.0/20"},
					ReportedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
				})
			},
		},
		deleteRow(startup, aGatewayRow, 204, "(a rollback: the row is there)"),
		deleteRow(startup, anAnnouncedPrivateEdge, 404, "(standby: no row)"),
		peersRow(startup, "", ""),
		peersRow(contracts.OnSchedule("peer long-poll"), "stale-revision", "(after a revision)"),
	}}
}

// deleteRow is the standby gateway deleting its own row at start (a rollback
// of the cutover); 404 is the usual standby answer.
func deleteRow(trigger contracts.Trigger, state string, status int, variant string) contracts.Row {
	return contracts.Row{
		Trigger: trigger, State: state, OperationID: "deletePrivateEdge", Variant: variant,
		Client: "internal/report.Client.Delete",
		Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
			return i.WithRequest("DELETE", "/network-access/api/private-edges/qits-gateway", func(b *consumer.V4RequestBuilder) {
				b.Header("Authorization", bearer)
			}).WillRespondWith(status)
		},
		Call: func(ctx context.Context, base string) error {
			deleted, err := (&report.Client{BaseURL: base, Application: "qits-gateway", Auth: plain{}}).Delete(ctx)
			if err == nil && deleted != (status == 204) {
				err = fmt.Errorf("deleted %v on %d", deleted, status)
			}
			return err
		},
	}
}

const gatewayKey = "AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="

// peersRow is the peer long-poll: the first ask at start (no revision, the
// answer comes at once) and a later one after a revision that is no longer
// current (it also comes at once).
func peersRow(trigger contracts.Trigger, after, variant string) contracts.Row {
	return contracts.Row{
		Trigger: trigger, State: aDevicePeer, OperationID: "getEdgePeers", Variant: variant,
		Client: "internal/peers.Client.Poll",
		Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
			return i.WithRequest("GET", "/network-access/api/private-edges/qits-gateway/peers", func(b *consumer.V4RequestBuilder) {
				b.Header("Authorization", bearer)
				if after != "" {
					b.Query("after", matchers.Term(after, ".+"))
					b.Query("wait", matchers.S("25s"))
				}
			}).WillRespondWith(200, func(b *consumer.V4ResponseBuilder) {
				b.Header("Content-Type", matchers.Term("application/json", "application/json.*"))
				b.JSONBody(map[string]any{
					"revision": matchers.Like("3f2a9c"),
					"peers": matchers.EachLike(map[string]any{
						"peerId":    matchers.Term("00000000-0000-4000-8000-000000000001", uuidRegex),
						"kind":      matchers.Like("DEVICE"),
						"name":      matchers.Like("laptop"),
						"publicKey": matchers.Term(gatewayKey, wgKey),
						"tunnelIp":  matchers.Term("100.96.0.10", ipv4),
					}, 1),
				})
			})
		},
		Call: func(ctx context.Context, base string) error {
			a, err := (&peers.Client{BaseURL: base, Application: "qits-gateway", Auth: plain{}}).Poll(ctx, after, 25*time.Second)
			if err == nil && (len(a.Peers) == 0 || a.Peers[0].TunnelIP == "") {
				err = fmt.Errorf("no peer read")
			}
			return err
		},
	}
}

// idpPact is the client-credentials token, built from qits-idp's golden
// masters, made by the gateway's own stdlib client.
func idpPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, idpgoldenmasters.FS, "qits-idp-service")
	return gm.Pact(t, consumerName, nil, contracts.GoldenRow{
		Trigger: contracts.OnCall("idp.Source.Token"), State: "a service client calling its peers", OperationID: "issueToken",
		Client:         "internal/idp.Source.Mint",
		RequestHeaders: map[string]string{"Authorization": "{authorization}"},
		Consumes:       []string{"access_token", "expires_in"},
		Call: func(ctx context.Context, base string, op contracts.Operation) error {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(op.Params["authorization"], "Basic "))
			if err != nil {
				return err
			}
			id, secret, _ := strings.Cut(string(raw), ":")
			_, _, err = (&idp.Source{URL: base + "/idp", ClientID: id, ClientSecret: secret}).Mint(ctx)
			return err
		},
	})
}

func ownPacts(t *testing.T) []contracts.ConsumerPact {
	return []contracts.ConsumerPact{networkAccessPact(), idpPact(t)}
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

// TestEveryCallHasAPact fails when the code makes a call no pact covers.
func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{
		Pacts: ownPacts(t),
		Excluded: map[string]string{
			"internal/logx.Exporter.send": "the OTLP log export to qits-observability is an exporter's protocol, not a REST API; telemetry.Setup is exempt for the same reason",
		},
	})
}
