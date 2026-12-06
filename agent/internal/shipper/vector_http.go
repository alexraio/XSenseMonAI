// Package shipper delivers gzipped JSON event batches to Vector http_server with Bearer auth.
package shipper

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/buffer"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

const defaultBatchSize = 200

// VectorShipper sends events to Vector and falls back to DiskQueue on transient failures.
type VectorShipper struct {
	endpoint    string
	bearerToken string
	client      *http.Client
	queue       *buffer.DiskQueue
	dryRun      bool
}

// NewVectorShipper constructs a VectorShipper with optional TLS skip-verify and DiskQueue backing.
func NewVectorShipper(endpoint, bearerToken string, insecureTLS bool, queue *buffer.DiskQueue, dryRun bool) *VectorShipper {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS}, //nolint:gosec // explicit opt-in via agent.yaml
	}
	return &VectorShipper{
		endpoint:    strings.TrimSpace(endpoint),
		bearerToken: strings.TrimSpace(bearerToken),
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
		},
		queue:  queue,
		dryRun: dryRun,
	}
}

// Flush drains queued offline events first, then ships `fresh` events (buffering on failure).
func (s *VectorShipper) Flush(ctx context.Context, fresh []schema.EndpointEvent) error {
	if s.dryRun {
		return nil
	}

	// 1. Drain previously buffered events first
	if s.queue != nil {
		for {
			queued, count, err := s.queue.PeekBatch(defaultBatchSize)
			if err != nil {
				return fmt.Errorf("peek disk queue: %w", err)
			}
			if count == 0 {
				break
			}
			if len(queued) > 0 {
				if err := s.postBatch(ctx, queued); err != nil {
					// Append fresh events to disk queue so nothing is lost
					if len(fresh) > 0 {
						_ = s.queue.Enqueue(fresh)
					}
					return err
				}
			}
			if err := s.queue.CommitBatch(count); err != nil {
				return fmt.Errorf("commit disk queue: %w", err)
			}
		}
	}

	// 2. Ship fresh events in bounded chunks
	for start := 0; start < len(fresh); start += defaultBatchSize {
		end := start + defaultBatchSize
		if end > len(fresh) {
			end = len(fresh)
		}
		chunk := fresh[start:end]
		if err := s.postBatch(ctx, chunk); err != nil {
			if s.queue != nil {
				_ = s.queue.Enqueue(fresh[start:])
			}
			return err
		}
	}
	return nil
}

func (s *VectorShipper) postBatch(ctx context.Context, events []schema.EndpointEvent) error {
	if len(events) == 0 {
		return nil
	}
	rawJSON, err := json.Marshal(events)
	if err != nil {
		return fmt.Errorf("marshal events: %w", err)
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(rawJSON); err != nil {
		return fmt.Errorf("gzip write: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("gzip close: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, &gzBuf)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("post to vector %s: %w", s.endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("vector rejected batch (status=%d): %s", resp.StatusCode, strings.TrimSpace(string(bodySnippet)))
	}
	return nil
}
