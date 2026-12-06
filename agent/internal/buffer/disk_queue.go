// Package buffer provides a bounded, disk-backed circular queue for offline event resilience.
package buffer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

// DiskQueue persists queued EndpointEvents as NDJSON capped at `maxBytes`.
type DiskQueue struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
}

// NewDiskQueue initializes a disk-backed queue inside `stateDir`.
func NewDiskQueue(stateDir string, maxMB int) (*DiskQueue, error) {
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, fmt.Errorf("create state dir %s: %w", stateDir, err)
	}
	if maxMB <= 0 {
		maxMB = 50
	}
	return &DiskQueue{
		path:     filepath.Join(stateDir, "queue.ndjson"),
		maxBytes: int64(maxMB) * 1024 * 1024,
	}, nil
}

// Enqueue appends events to disk, enforcing the circular byte cap (dropping oldest lines).
func (q *DiskQueue) Enqueue(events []schema.EndpointEvent) error {
	if len(events) == 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	existingLines, _ := q.readLinesLocked()
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		existingLines = append(existingLines, b)
	}

	// Enforce circular cap by dropping oldest records first
	var totalBytes int64
	for _, line := range existingLines {
		totalBytes += int64(len(line) + 1)
	}
	startIdx := 0
	for startIdx < len(existingLines) && totalBytes > q.maxBytes {
		totalBytes -= int64(len(existingLines[startIdx]) + 1)
		startIdx++
	}
	if startIdx > 0 {
		existingLines = existingLines[startIdx:]
	}

	return q.writeLinesLocked(existingLines)
}

// PeekBatch returns up to `limit` queued events without removing them from disk.
func (q *DiskQueue) PeekBatch(limit int) ([]schema.EndpointEvent, int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	lines, err := q.readLinesLocked()
	if err != nil {
		return nil, 0, err
	}
	if len(lines) == 0 {
		return nil, 0, nil
	}
	if limit <= 0 || limit > len(lines) {
		limit = len(lines)
	}

	events := make([]schema.EndpointEvent, 0, limit)
	for i := 0; i < limit; i++ {
		var ev schema.EndpointEvent
		if err := json.Unmarshal(lines[i], &ev); err != nil {
			continue
		}
		events = append(events, ev)
	}
	return events, limit, nil
}

// CommitBatch removes the first `count` lines from the queue after a successful delivery.
func (q *DiskQueue) CommitBatch(count int) error {
	if count <= 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	lines, err := q.readLinesLocked()
	if err != nil {
		return err
	}
	if count >= len(lines) {
		return q.writeLinesLocked(nil)
	}
	return q.writeLinesLocked(lines[count:])
}

// Len returns the number of currently queued events.
func (q *DiskQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	lines, err := q.readLinesLocked()
	if err != nil {
		return 0
	}
	return len(lines)
}

func (q *DiskQueue) readLinesLocked() ([][]byte, error) {
	raw, err := os.ReadFile(q.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	rawLines := bytes.Split(raw, []byte("\n"))
	out := make([][]byte, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

func (q *DiskQueue) writeLinesLocked(lines [][]byte) error {
	if len(lines) == 0 {
		if err := os.Remove(q.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var buf bytes.Buffer
	for _, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	tmpPath := q.path + ".tmp"
	if err := os.WriteFile(tmpPath, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, q.path)
}
