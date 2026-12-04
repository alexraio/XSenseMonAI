package shipper

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/buffer"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

func TestVectorShipperGzipBearerAndOfflineDrain(t *testing.T) {
	var failMode atomic.Bool
	failMode.Store(true)
	var received []schema.EndpointEvent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("expected gzip Content-Encoding, got %q", r.Header.Get("Content-Encoding"))
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer gz.Close()
		raw, err := io.ReadAll(gz)
		if err != nil {
			t.Fatalf("read gzip body: %v", err)
		}
		var batch []schema.EndpointEvent
		if err := json.Unmarshal(raw, &batch); err != nil {
			t.Fatalf("unmarshal batch: %v", err)
		}
		received = append(received, batch...)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	q, err := buffer.NewDiskQueue(t.TempDir(), 5)
	if err != nil {
		t.Fatalf("NewDiskQueue: %v", err)
	}
	s := NewVectorShipper(srv.URL, "test-token-123", false, q, false)

	ev1 := schema.NewBaseEvent("macbook-dev", "darwin", []string{"192.168.1.50"}, nil, "balanced", "auth", "sudo_failed", "high", "failed")
	if err := s.Flush(context.Background(), []schema.EndpointEvent{ev1}); err == nil {
		t.Fatal("expected error when server returns 503")
	}
	if q.Len() != 1 {
		t.Fatalf("expected event buffered in DiskQueue, got len=%d", q.Len())
	}

	failMode.Store(false)
	ev2 := schema.NewBaseEvent("macbook-dev", "darwin", []string{"192.168.1.50"}, nil, "balanced", "heartbeat", "agent_heartbeat", "info", "alive")
	if err := s.Flush(context.Background(), []schema.EndpointEvent{ev2}); err != nil {
		t.Fatalf("expected successful drain + flush, got %v", err)
	}
	if q.Len() != 0 {
		t.Fatalf("expected empty queue after drain, got len=%d", q.Len())
	}
	if len(received) != 2 || received[0].SubType != "sudo_failed" || received[1].SubType != "agent_heartbeat" {
		t.Fatalf("unexpected received order/count: %+v", received)
	}
}
