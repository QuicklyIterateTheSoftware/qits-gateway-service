package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type bearer struct{}

func (bearer) Do(c *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", "Bearer test")
	return c.Do(r)
}

func TestStdoutAndOTLP(t *testing.T) {
	bodies := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/otel/v1/logs" || r.Header.Get("Authorization") != "Bearer test" {
			w.WriteHeader(400)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodies <- raw
	}))
	defer srv.Close()
	exp := &Exporter{Endpoint: srv.URL + "/otel", Auth: bearer{}, Service: "qits-gateway"}
	var out bytes.Buffer
	logs := New(&out, slog.LevelInfo, exp)
	logs.Logger("qits.gateway.flow").Info("flow", "peerId", "p1", "bytesIn", 7, "interim", true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { exp.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil || line["logger"] != "qits.gateway.flow" || line["peerId"] != "p1" {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	raw := <-bodies
	for _, want := range []string{`"service.name"`, `"name":"qits.gateway.flow"`, `"key":"peerId","value":{"stringValue":"p1"}`,
		`"key":"bytesIn","value":{"intValue":"7"}`, `"key":"interim","value":{"boolValue":true}`, `"severityText":"INFO"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("the OTLP body lacks %s: %s", want, raw)
		}
	}
}
