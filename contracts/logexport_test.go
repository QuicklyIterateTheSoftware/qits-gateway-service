package contracts_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"qits.wohlben.eu/qits-gateway-service/internal/logx"
)

type testBearer struct{}

func (testBearer) Do(c *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", "Bearer test")
	return c.Do(r)
}

// TestLogExportIsOTLPProtobuf: qits-observability's ingest takes only
// application/x-protobuf (OtelReceiverResource) and parses an
// ExportLogsServiceRequest. The gateway encodes it by hand, so this test reads
// it with the generated OTLP types the platform's other Go services export with.
func TestLogExportIsOTLPProtobuf(t *testing.T) {
	bodies := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-protobuf" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodies <- raw
	}))
	defer srv.Close()

	exp := &logx.Exporter{Endpoint: srv.URL, Auth: testBearer{}, Service: "qits-gateway",
		Resource: [][2]string{{"service.version", "abc"}},
		OnError:  func(err error) { t.Errorf("export: %v", err) }}
	logs := logx.New(io.Discard, slog.LevelInfo, exp)
	logs.Logger("qits.gateway.flow").Warn("flow", "peerId", "p1", "bytesIn", 7, "interim", true, "ratio", 0.5)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { exp.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	var req collogs.ExportLogsServiceRequest
	if err := proto.Unmarshal(<-bodies, &req); err != nil {
		t.Fatalf("not an ExportLogsServiceRequest: %v", err)
	}
	rl := req.GetResourceLogs()[0]
	if got := rl.GetResource().GetAttributes(); len(got) != 2 || got[0].GetKey() != "service.name" || got[0].GetValue().GetStringValue() != "qits-gateway" ||
		got[1].GetKey() != "service.version" || got[1].GetValue().GetStringValue() != "abc" {
		t.Fatalf("resource %v", got)
	}
	sl := rl.GetScopeLogs()[0]
	rec := sl.GetLogRecords()[0]
	if sl.GetScope().GetName() != "qits.gateway.flow" || rec.GetBody().GetStringValue() != "flow" ||
		rec.GetSeverityText() != "WARN" || rec.GetSeverityNumber() != 13 || rec.GetTimeUnixNano() == 0 {
		t.Fatalf("record %v", rec)
	}
	a := rec.GetAttributes()
	if len(a) != 4 || a[0].GetValue().GetStringValue() != "p1" || a[1].GetValue().GetIntValue() != 7 ||
		!a[2].GetValue().GetBoolValue() || a[3].GetValue().GetDoubleValue() != 0.5 {
		t.Fatalf("attributes %v", a)
	}
}
