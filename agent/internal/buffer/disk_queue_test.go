package buffer

import (
	"fmt"
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

func TestDiskQueueEnqueuePeekCommitAndRestart(t *testing.T) {
	dir := t.TempDir()
	q, err := NewDiskQueue(dir, 5)
	if err != nil {
		t.Fatalf("NewDiskQueue: %v", err)
	}

	evs := []schema.EndpointEvent{
		schema.NewBaseEvent("host1", "linux", nil, nil, "balanced", "auth", "ssh_failed", "medium", "failed"),
		schema.NewBaseEvent("host1", "linux", nil, nil, "balanced", "persistence", "cron_change", "high", "added"),
	}
	if err := q.Enqueue(evs); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if q.Len() != 2 {
		t.Fatalf("expected len=2, got %d", q.Len())
	}

	// Simulate restart by creating a new DiskQueue pointing to the same directory
	q2, err := NewDiskQueue(dir, 5)
	if err != nil {
		t.Fatalf("NewDiskQueue reload: %v", err)
	}
	batch, count, err := q2.PeekBatch(1)
	if err != nil || count != 1 || len(batch) != 1 {
		t.Fatalf("PeekBatch failed: err=%v count=%d len=%d", err, count, len(batch))
	}
	if batch[0].Category != "auth" {
		t.Fatalf("expected auth first, got %s", batch[0].Category)
	}
	if err := q2.CommitBatch(1); err != nil {
		t.Fatalf("CommitBatch: %v", err)
	}
	if q2.Len() != 1 {
		t.Fatalf("expected len=1 after commit, got %d", q2.Len())
	}
}

func TestDiskQueueCircularCapDropsOldest(t *testing.T) {
	dir := t.TempDir()
	q := &DiskQueue{
		path:     dir + "/queue.ndjson",
		maxBytes: 600,
	}

	var batch []schema.EndpointEvent
	for i := 0; i < 10; i++ {
		ev := schema.NewBaseEvent("host1", "linux", nil, nil, "balanced", "system", fmt.Sprintf("ev_%d", i), "info", "ok")
		ev.RawLog = "padding-data-to-exceed-600-bytes-cap-quickly"
		batch = append(batch, ev)
	}
	if err := q.Enqueue(batch); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if q.Len() == 0 || q.Len() >= 10 {
		t.Fatalf("expected circular cap to drop oldest events, got len=%d", q.Len())
	}
	got, _, err := q.PeekBatch(10)
	if err != nil {
		t.Fatalf("PeekBatch: %v", err)
	}
	if got[len(got)-1].SubType != "ev_9" {
		t.Fatalf("expected newest event ev_9 retained, got %s", got[len(got)-1].SubType)
	}
}
