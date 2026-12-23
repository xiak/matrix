package sitehttp

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
	control "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// Logs admits one prebound writer, on a separate listener from the uplink.
// The only values exported to the file use case are body and proposed offset.
// Resource, scope and record attributes cannot establish tenant or source.
func Logs(pin string, accept func([]control.Record, string) error) http.Handler {
	slots := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/x-protobuf")
		if r.Method != "POST" || r.URL.Path != "/v1/logs" || r.URL.RawQuery != "" {
			w.WriteHeader(404)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || site.Hash(r.TLS.PeerCertificates[0].Raw) != pin {
			w.WriteHeader(403)
			return
		}
		now := time.Now()
		for _, cert := range r.TLS.VerifiedChains[0] {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				w.WriteHeader(403)
				return
			}
		}
		if r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("Content-Encoding") != "" {
			w.WriteHeader(415)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-r.Context().Done():
			return
		case <-time.After(125 * time.Millisecond):
			w.WriteHeader(429)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		defer clear(b)
		if err != nil {
			w.WriteHeader(413)
			return
		}
		// ExportLogsServiceRequest v1 and LogsData have the identical resource_logs
		// field 1. The latter needs no gRPC server or JSON gateway.
		var data logs.LogsData
		if (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(b, &data) != nil || len(data.ProtoReflect().GetUnknown()) != 0 {
			w.WriteHeader(400)
			return
		}
		var records []control.Record
		for _, resource := range data.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, row := range scope.LogRecords {
					if len(records) >= 2048 {
						w.WriteHeader(413)
						return
					}
					records = append(records, record(row))
				}
			}
		}
		switch err := accept(records, site.Hash(b)); {
		case err == nil:
			w.WriteHeader(200) // Empty ExportLogsServiceResponse, never partial_success.
		case errors.Is(err, site.ErrForbidden):
			w.WriteHeader(403)
		case errors.Is(err, site.ErrGap), errors.Is(err, site.ErrInvalid):
			w.WriteHeader(400)
		case errors.Is(err, control.ErrBusy):
			w.WriteHeader(429)
		default:
			w.WriteHeader(503)
		}
	})
}

func record(row *logs.LogRecord) control.Record {
	r := control.Record{Offset: -1, Body: []byte(row.GetBody().GetStringValue())}
	seen := false
	for _, kv := range row.Attributes {
		if kv.Key != "log.file.record_offset" {
			continue
		}
		value, ok := kv.GetValue().GetValue().(*common.AnyValue_IntValue)
		if seen || !ok {
			return control.Record{Offset: -1}
		}
		r.Offset, seen = value.IntValue, true
	}
	return r
}
