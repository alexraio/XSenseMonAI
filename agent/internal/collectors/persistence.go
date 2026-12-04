package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

type baselineEntry struct {
	Kind string `json:"kind"`
	Hash string `json:"hash"`
}

// PersistenceMonitor hashes persistence targets and emits delta-only changes after baseline init.
type PersistenceMonitor struct {
	statePath string
	targets   []discovery.PersistenceTarget
	report    discovery.DiscoveryReport
	profile   string
}

// NewPersistenceMonitor initializes a persistence baseline diff monitor.
func NewPersistenceMonitor(stateDir string, report discovery.DiscoveryReport, profile string) *PersistenceMonitor {
	return &PersistenceMonitor{
		statePath: filepath.Join(stateDir, "persistence_baseline.json"),
		targets:   report.PersistenceTargets,
		report:    report,
		profile:   profile,
	}
}

// Scan computes current SHA-256 hashes and returns `baseline_initialized` on first run or deltas afterwards.
func (m *PersistenceMonitor) Scan() ([]schema.EndpointEvent, error) {
	current := m.snapshot()
	previous, hasBaseline, err := m.loadBaseline()
	if err != nil {
		return nil, err
	}

	if !hasBaseline {
		if err := m.saveBaseline(current); err != nil {
			return nil, err
		}
		ev := schema.NewBaseEvent(
			m.report.Host,
			m.report.Platform,
			m.report.HostIPs,
			m.report.HostMACs,
			m.profile,
			"persistence",
			"persistence_baseline",
			"info",
			"baseline_initialized",
		)
		ev.PersistenceKind = "baseline"
		ev.PersistenceChange = "baseline_initialized"
		ev.RawLog = fmt.Sprintf("Initialized persistence baseline with %d tracked files", len(current))
		return []schema.EndpointEvent{ev}, nil
	}

	var events []schema.EndpointEvent
	allPaths := make([]string, 0, len(current)+len(previous))
	seen := make(map[string]bool)
	for p := range current {
		seen[p] = true
		allPaths = append(allPaths, p)
	}
	for p := range previous {
		if !seen[p] {
			allPaths = append(allPaths, p)
		}
	}
	sort.Strings(allPaths)

	for _, p := range allPaths {
		cur, inCur := current[p]
		prev, inPrev := previous[p]

		var change, kind string
		switch {
		case inCur && !inPrev:
			change = "added"
			kind = cur.Kind
		case !inCur && inPrev:
			change = "removed"
			kind = prev.Kind
		case inCur && inPrev && cur.Hash != prev.Hash:
			change = "modified"
			kind = cur.Kind
		default:
			continue
		}

		ev := schema.NewBaseEvent(
			m.report.Host,
			m.report.Platform,
			m.report.HostIPs,
			m.report.HostMACs,
			m.profile,
			"persistence",
			kind+"_change",
			"high",
			change,
		)
		ev.PersistenceKind = kind
		ev.PersistencePath = p
		ev.PersistenceChange = change
		ev.RawLog = fmt.Sprintf("Persistence %s (%s): %s", change, kind, p)
		events = append(events, ev)
	}

	if len(events) > 0 {
		if err := m.saveBaseline(current); err != nil {
			return events, err
		}
	}
	return events, nil
}

func (m *PersistenceMonitor) snapshot() map[string]baselineEntry {
	out := make(map[string]baselineEntry)
	for _, target := range m.targets {
		info, err := os.Stat(target.Path)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if h, err := hashFileSHA256(target.Path); err == nil {
				out[target.Path] = baselineEntry{Kind: target.Kind, Hash: h}
			}
			continue
		}
		_ = filepath.WalkDir(target.Path, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				// Graceful degrade in unprivileged mode
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") && d.Name() != ".plist" {
				return nil
			}
			if h, err := hashFileSHA256(path); err == nil {
				out[path] = baselineEntry{Kind: target.Kind, Hash: h}
			}
			return nil
		})
	}
	for k, entry := range collectPlatformPersistenceEntries() {
		out[k] = entry
	}
	return out
}

func hashFileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (m *PersistenceMonitor) loadBaseline() (map[string]baselineEntry, bool, error) {
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var data map[string]baselineEntry
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (m *PersistenceMonitor) saveBaseline(data map[string]baselineEntry) error {
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statePath)
}
