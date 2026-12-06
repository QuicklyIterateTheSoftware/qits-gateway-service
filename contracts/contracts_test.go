// Package contracts_test holds the gateway's contracts to the platform's
// contract tooling (qits-integrations-golib contracts): its own consumer
// pacts, the call guard and the OpenAPI check.
//
// It is a module of its own, so the production module requires no qits module
// and a bump of a qits library moves only this go.mod (qits-3259).
package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"

	"qits.wohlben.eu/qits-gateway-service/internal/health"
)

// TestOpenAPI keeps docs/openapi.yml in step with the routes.
func TestOpenAPI(t *testing.T) {
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{Register: func(m contracts.Mux) {
		(&health.Probes{}).Register(m)
	}})
}

