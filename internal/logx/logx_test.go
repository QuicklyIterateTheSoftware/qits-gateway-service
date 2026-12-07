package logx

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
		if r.URL.Path != "/otel/v1/logs" || r.Header.Get("Authorization") != "Bearer test" ||
			r.Header.Get("Content-Type") != "application/x-protobuf" {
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
	rl := one(t, fields(t, raw), 1)
	res := one(t, fields(t, rl), 1)
	if got := attrs(t, res, 1); got["service.name"] != "s:qits-gateway" {
		t.Fatalf("resource %v", got)
	}
	sl := one(t, fields(t, rl), 2)
	scope := one(t, fields(t, sl), 1)
	if name := string(one(t, fields(t, scope), 1)); name != "qits.gateway.flow" {
		t.Fatalf("scope %q", name)
	}
	rec := fields(t, one(t, fields(t, sl), 2))
	if len(rec[1]) != 1 || len(rec[11]) != 1 || string(one(t, rec, 3)) != "INFO" || string(one(t, fields(t, one(t, rec, 5)), 1)) != "flow" {
		t.Fatalf("record %v", rec)
	}
	if n, _ := binary.Uvarint(one(t, rec, 2)); n != 9 {
		t.Fatalf("severity %d", n)
	}
	want := map[string]string{"peerId": "s:p1", "bytesIn": "i:7", "interim": "b:1"}
	if got := attrs(t, one(t, fields(t, one(t, fields(t, rl), 2)), 2), 6); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("attributes %v, want %v", got, want)
	}
}

// fields splits one protobuf message into its fields. A varint is stored as
// its encoding, a fixed64 as its 8 bytes, a length-delimited field as its
// content.
func fields(t *testing.T, b []byte) map[int][][]byte {
	t.Helper()
	out := map[int][][]byte{}
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			t.Fatalf("bad tag in %x", b)
		}
		b = b[n:]
		f := int(key >> 3)
		switch key & 7 {
		case 0:
			_, m := binary.Uvarint(b)
			out[f] = append(out[f], b[:m])
			b = b[m:]
		case 1:
			out[f] = append(out[f], b[:8])
			b = b[8:]
		case 2:
			l, m := binary.Uvarint(b)
			out[f] = append(out[f], b[m:m+int(l)])
			b = b[m+int(l):]
		default:
			t.Fatalf("wire type %d", key&7)
		}
	}
	return out
}

func one(t *testing.T, m map[int][][]byte, f int) []byte {
	t.Helper()
	if len(m[f]) != 1 {
		t.Fatalf("field %d occurs %d times", f, len(m[f]))
	}
	return m[f][0]
}

// attrs reads the KeyValue list in field f of msg as key -> "kind:value".
func attrs(t *testing.T, msg []byte, f int) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, kv := range fields(t, msg)[f] {
		m := fields(t, kv)
		v := fields(t, one(t, m, 2))
		switch {
		case v[1] != nil:
			out[string(one(t, m, 1))] = "s:" + string(one(t, v, 1))
		case v[2] != nil:
			n, _ := binary.Uvarint(one(t, v, 2))
			out[string(one(t, m, 1))] = fmt.Sprintf("b:%d", n)
		case v[3] != nil:
			n, _ := binary.Uvarint(one(t, v, 3))
			out[string(one(t, m, 1))] = fmt.Sprintf("i:%d", n)
		}
	}
	return out
}
