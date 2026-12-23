package sitehttp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
	control "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestBoundLogBatches(t *testing.T) {
	now := time.Now()
	cert := &x509.Certificate{Raw: []byte("trusted"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	offset := &common.KeyValue{Key: "log.file.record_offset", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: 82}}}
	row := &logs.LogRecord{Attributes: []*common.KeyValue{offset}, Body: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: "test"}}}
	batch := &logs.LogsData{ResourceLogs: []*logs.ResourceLogs{{ScopeLogs: []*logs.ScopeLogs{{LogRecords: []*logs.LogRecord{row, row}}}}}}
	raw, err := proto.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	row.Attributes = append(row.Attributes, offset)
	if record(row).Offset != -1 {
		t.Fatal("ambiguous offset")
	}
	for _, tc := range []struct {
		pin    string
		body   []byte
		result error
		want   int
	}{
		{"retired", raw, nil, 403}, {"trusted", []byte{255}, nil, 400}, {"trusted", raw, nil, 200}, {"trusted", raw, site.ErrGap, 400},
		{"trusted", raw, site.ErrForbidden, 403}, {"trusted", raw, control.ErrBusy, 429}, {"trusted", raw, control.ErrNotReady, 503},
		{"trusted", make([]byte, (256<<10)+1), nil, 413},
	} {
		called := false
		h := Logs(site.Hash([]byte(tc.pin)), func(batch []control.Record, digest string) error {
			called = true
			if len(batch) != 2 || batch[0].Offset != 82 || string(batch[1].Body) != "test" || digest != site.Hash(raw) {
				t.Fatal("incomplete OTLP batch")
			}
			return tc.result
		})
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/v1/logs", bytes.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/x-protobuf")
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		h.ServeHTTP(w, r)
		if w.Code != tc.want || w.Body.Len() != 0 || called != (tc.pin == "trusted" && bytes.Equal(tc.body, raw)) {
			t.Fatal(w.Code, tc.want, called)
		}
	}
}
