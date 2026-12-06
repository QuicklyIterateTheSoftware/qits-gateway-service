package health

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadyIsDownUntilEveryCheckIsUp(t *testing.T) {
	var peersErr error = errors.New("no peer set applied yet")
	p := &Probes{
		Live:  []Check{{Name: "device", Fn: func() error { return nil }}},
		Ready: []Check{{Name: "peers", Fn: func() error { return peersErr }}},
	}
	mux := http.NewServeMux()
	p.Register(mux)
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code, w.Body.String()
	}
	if code, body := get("/gateway/q/health/ready"); code != 503 || !strings.Contains(body, `"status":"DOWN"`) {
		t.Fatalf("ready: %d %s", code, body)
	}
	if code, _ := get("/gateway/q/health/live"); code != 200 {
		t.Fatalf("live: %d", code)
	}
	peersErr = nil
	if code, body := get("/gateway/q/health"); code != 200 || !strings.Contains(body, `{"name":"peers","status":"UP"}`) {
		t.Fatalf("all: %d %s", code, body)
	}
}
