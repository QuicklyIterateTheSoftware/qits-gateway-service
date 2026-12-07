package logx

import (
	"encoding/binary"
	"log/slog"
	"math"
	"time"
)

// The OTLP protobuf wire format of a logs export, written by hand so the
// production module needs no protobuf or OpenTelemetry module. qits-observability
// takes only application/x-protobuf: an OTLP/JSON body answers 415.
//
// Field numbers are those of opentelemetry-proto (collector/logs/v1,
// logs/v1, resource/v1, common/v1).

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
)

type pb []byte

func (b pb) tag(field, wire int) pb { return binary.AppendUvarint(b, uint64(field)<<3|uint64(wire)) }

func (b pb) varint(field int, v uint64) pb {
	return binary.AppendUvarint(b.tag(field, wireVarint), v)
}

func (b pb) fixed64(field int, v uint64) pb {
	return binary.LittleEndian.AppendUint64(b.tag(field, wireFixed64), v)
}

func (b pb) bytes(field int, v []byte) pb {
	return append(binary.AppendUvarint(b.tag(field, wireBytes), uint64(len(v))), v...)
}

func (b pb) str(field int, v string) pb { return b.bytes(field, []byte(v)) }

// anyValue is common.v1.AnyValue.
func anyValue(v slog.Value) pb {
	v = v.Resolve()
	var b pb
	switch v.Kind() {
	case slog.KindInt64:
		return b.varint(3, uint64(v.Int64()))
	case slog.KindUint64:
		return b.varint(3, v.Uint64())
	case slog.KindBool:
		var n uint64
		if v.Bool() {
			n = 1
		}
		return b.varint(2, n)
	case slog.KindFloat64:
		return b.fixed64(4, math.Float64bits(v.Float64()))
	case slog.KindTime:
		return b.str(1, v.Time().UTC().Format(time.RFC3339Nano))
	default:
		return b.str(1, v.String())
	}
}

// keyValue is common.v1.KeyValue.
func keyValue(key string, value pb) pb {
	var b pb
	return b.str(1, key).bytes(2, value)
}

// logRecord is logs.v1.LogRecord.
func logRecord(r record) pb {
	n, text := severity(r.level)
	var body pb
	var b pb
	b = b.fixed64(1, uint64(r.time.UnixNano())).
		varint(2, uint64(n)).
		str(3, text).
		bytes(5, body.str(1, r.message))
	for _, a := range r.attrs {
		b = b.bytes(6, keyValue(a.Key, anyValue(a.Value)))
	}
	return b.fixed64(11, uint64(r.time.UnixNano()))
}

// Body is the ExportLogsServiceRequest of a batch, one ScopeLogs per logger
// in the order the loggers first appear.
func (e *Exporter) Body(batch []record) []byte {
	scopes := map[string]pb{}
	var order []string
	for _, r := range batch {
		if _, ok := scopes[r.scope]; !ok {
			order = append(order, r.scope)
		}
		scopes[r.scope] = scopes[r.scope].bytes(2, logRecord(r))
	}
	var service, resource, resourceLogs pb
	resource = resource.bytes(1, keyValue("service.name", service.str(1, e.Service)))
	for _, a := range e.Resource {
		var v pb
		resource = resource.bytes(1, keyValue(a[0], v.str(1, a[1])))
	}
	resourceLogs = resourceLogs.bytes(1, resource)
	for _, s := range order {
		var scope, scopeLogs pb
		scopeLogs = scopeLogs.bytes(1, scope.str(1, s))
		scopeLogs = append(scopeLogs, scopes[s]...)
		resourceLogs = resourceLogs.bytes(2, scopeLogs)
	}
	var request pb
	return request.bytes(1, resourceLogs)
}
