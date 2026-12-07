// Package logx writes the gateway's logs: JSON lines on stdout and, when an
// endpoint is set, OTLP/HTTP protobuf logs to qits-observability with the
// gateway's bearer. Each logger has a name (qits.gateway.flow,
// qits.gateway.peer, qits.gateway), which is the OTLP scope.
package logx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	// Resource are further resource attributes, key and value.
	Resource [][2]string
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

func (e *Exporter) send(ctx context.Context, batch []record) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(e.Endpoint, "/")+"/v1/logs", bytes.NewReader(e.Body(batch)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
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
