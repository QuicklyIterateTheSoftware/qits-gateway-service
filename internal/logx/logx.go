// Package logx writes the gateway's logs: JSON lines on stdout and, when an
// endpoint is set, OTLP/HTTP JSON logs to qits-observability with the
// gateway's bearer. Each logger has a name (qits.gateway.flow,
// qits.gateway.peer, qits.gateway), which is the OTLP scope.
package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Doer sends a request with the gateway's bearer.
type Doer interface {
	Do(client *http.Client, req *http.Request) (*http.Response, error)
}

// Logs makes the named loggers.
type Logs struct {
	out      io.Writer
	level    slog.Leveler
	exporter *Exporter
	mu       sync.Mutex
}

// New writes to out; exporter may be nil (stdout only).
func New(out io.Writer, level slog.Leveler, exporter *Exporter) *Logs {
	return &Logs{out: out, level: level, exporter: exporter}
}

// Logger is the logger called name.
func (l *Logs) Logger(name string) *slog.Logger {
	json := slog.NewJSONHandler(lockedWriter{l}, &slog.HandlerOptions{Level: l.level})
	return slog.New(&handler{json: json.WithAttrs([]slog.Attr{slog.String("logger", name)}), name: name, exporter: l.exporter, level: l.level})
}

type lockedWriter struct{ l *Logs }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	return w.l.out.Write(p)
}

type handler struct {
	json     slog.Handler
	name     string
	attrs    []slog.Attr
	exporter *Exporter
	level    slog.Leveler
}

func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	if h.exporter != nil {
		attrs := append([]slog.Attr{}, h.attrs...)
		r.Attrs(func(a slog.Attr) bool { attrs = append(attrs, a); return true })
		h.exporter.enqueue(h.name, r.Time, r.Level, r.Message, attrs)
	}
	return h.json.Handle(ctx, r)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{json: h.json.WithAttrs(attrs), name: h.name, attrs: append(append([]slog.Attr{}, h.attrs...), attrs...), exporter: h.exporter, level: h.level}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{json: h.json.WithGroup(name), name: h.name, attrs: h.attrs, exporter: h.exporter, level: h.level}
}

// Exporter batches log records and posts them to <Endpoint>/v1/logs.
type Exporter struct {
	// Endpoint is the OTLP/HTTP base, without /v1/logs.
	Endpoint string
	Auth     Doer
	// Service is service.name.
	Service string
	// HTTP is the client; nil is one with a 10 s timeout.
	HTTP *http.Client
	// OnError is told about a failed post; nil drops it. It must not log
	// through an exported logger.
	OnError func(error)

	once    sync.Once
	queue   chan record
	dropped int64
	mu      sync.Mutex
}

type record struct {
	scope   string
	time    time.Time
	level   slog.Level
	message string
	attrs   []slog.Attr
}

func (e *Exporter) init() { e.once.Do(func() { e.queue = make(chan record, 4096) }) }

func (e *Exporter) enqueue(scope string, t time.Time, level slog.Level, msg string, attrs []slog.Attr) {
	e.init()
	select {
	case e.queue <- record{scope, t, level, msg, attrs}:
	default:
		e.mu.Lock()
		e.dropped++
		e.mu.Unlock()
	}
}

// Run sends batches every 5 s, or at 256 records, until ctx ends; then it
// sends what is left.
func (e *Exporter) Run(ctx context.Context) {
	e.init()
	var batch []record
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := e.send(ctx, batch); err != nil && e.OnError != nil {
			e.OnError(err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
		drain:
			for {
				select {
				case r := <-e.queue:
					batch = append(batch, r)
				default:
					break drain
				}
			}
			done, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			flush(done)
			cancel()
			return
		case r := <-e.queue:
			batch = append(batch, r)
			if len(batch) >= 256 {
				flush(ctx)
			}
		case <-tick.C:
			flush(ctx)
		}
	}
}

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func value(v slog.Value) map[string]any {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindInt64:
		return map[string]any{"intValue": strconv.FormatInt(v.Int64(), 10)}
	case slog.KindUint64:
		return map[string]any{"intValue": strconv.FormatUint(v.Uint64(), 10)}
	case slog.KindBool:
		return map[string]any{"boolValue": v.Bool()}
	case slog.KindFloat64:
		return map[string]any{"doubleValue": v.Float64()}
	case slog.KindTime:
		return map[string]any{"stringValue": v.Time().UTC().Format(time.RFC3339Nano)}
	default:
		return map[string]any{"stringValue": v.String()}
	}
}

func severity(l slog.Level) (int, string) {
	switch {
	case l >= slog.LevelError:
		return 17, "ERROR"
	case l >= slog.LevelWarn:
		return 13, "WARN"
	case l >= slog.LevelInfo:
		return 9, "INFO"
	default:
		return 5, "DEBUG"
	}
}

// Body is the OTLP JSON of a batch; exported for the test.
func (e *Exporter) Body(batch []record) ([]byte, error) {
	scopes := map[string][]map[string]any{}
	var order []string
	for _, r := range batch {
		n, text := severity(r.level)
		attrs := make([]kv, 0, len(r.attrs))
		for _, a := range r.attrs {
			attrs = append(attrs, kv{Key: a.Key, Value: value(a.Value)})
		}
		if _, ok := scopes[r.scope]; !ok {
			order = append(order, r.scope)
		}
		scopes[r.scope] = append(scopes[r.scope], map[string]any{
			"timeUnixNano":   strconv.FormatInt(r.time.UnixNano(), 10),
			"severityNumber": n,
			"severityText":   text,
			"body":           map[string]any{"stringValue": r.message},
			"attributes":     attrs,
		})
	}
	var scopeLogs []map[string]any
	for _, s := range order {
		scopeLogs = append(scopeLogs, map[string]any{"scope": map[string]any{"name": s}, "logRecords": scopes[s]})
	}
	return json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []kv{{Key: "service.name", Value: map[string]any{"stringValue": e.Service}}}},
		"scopeLogs": scopeLogs,
	}}})
}

func (e *Exporter) send(ctx context.Context, batch []record) error {
	body, err := e.Body(batch)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(e.Endpoint, "/")+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := e.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := e.Auth.Do(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("logx: the log export answered %d", resp.StatusCode)
	}
	return nil
}
