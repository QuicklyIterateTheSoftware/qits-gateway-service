// Package health serves /gateway/q/health/live, /gateway/q/health/ready and
// /gateway/q/health in the shape a Quarkus service answers:
//
//	{"status":"UP","checks":[{"name":"device","status":"UP"}]}
//
// 200 when every check is UP, 503 when one is DOWN.
package health

import (
	"encoding/json"
	"net/http"
)

// Prefix is the gateway's path prefix.
const Prefix = "/gateway"

// Mux is what Register needs of a mux: the contracts check records the routes
// through it.
type Mux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Check is nil when UP, else why it is DOWN.
type Check struct {
	Name string
	Fn   func() error
}

// Probes holds the checks.
type Probes struct {
	Live  []Check
	Ready []Check
}

type result struct {
	Name   string            `json:"name"`
	Status string            `json:"status"`
	Data   map[string]string `json:"data,omitempty"`
}

func answer(w http.ResponseWriter, checks []Check) {
	body := struct {
		Status string   `json:"status"`
		Checks []result `json:"checks"`
	}{Status: "UP", Checks: []result{}}
	for _, c := range checks {
		r := result{Name: c.Name, Status: "UP"}
		if err := c.Fn(); err != nil {
			r.Status, r.Data = "DOWN", map[string]string{"reason": err.Error()}
			body.Status = "DOWN"
		}
		body.Checks = append(body.Checks, r)
	}
	w.Header().Set("Content-Type", "application/json")
	if body.Status != "UP" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(body)
}

// Register adds the three routes.
func (p *Probes) Register(m Mux) {
	m.HandleFunc("GET "+Prefix+"/q/health/live", func(w http.ResponseWriter, _ *http.Request) { answer(w, p.Live) })
	m.HandleFunc("GET "+Prefix+"/q/health/ready", func(w http.ResponseWriter, _ *http.Request) { answer(w, p.Ready) })
	m.HandleFunc("GET "+Prefix+"/q/health", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, append(append([]Check{}, p.Live...), p.Ready...))
	})
}
