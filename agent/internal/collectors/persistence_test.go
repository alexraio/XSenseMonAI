package collectors

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

func TestPersistenceBaselineAndDeltaDetection(t *testing.T) {
	watchDir := filepath.Join(t.TempDir(), "LaunchAgents")
	if err := os.MkdirAll(watchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingPlist := filepath.Join(watchDir, "com.vendor.legit.plist")
	if err := os.WriteFile(existingPlist, []byte("<plist>v1</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}

	report := discovery.DiscoveryReport{
		Host:     "macbook-dev",
		Platform: "darwin",
		HostIPs:  []string{"192.168.1.50"},
		PersistenceTargets: []discovery.PersistenceTarget{
			{Kind: "launch_agent", Path: watchDir},
		},
	}

	mon := NewPersistenceMonitor(t.TempDir(), report, "balanced")

	// 1. First scan initializes baseline silently
	evs1, err := mon.Scan()
	if err != nil {
		t.Fatalf("Scan 1: %v", err)
	}
	if len(evs1) != 1 || evs1[0].PersistenceChange != "baseline_initialized" {
		t.Fatalf("expected baseline_initialized event, got %+v", evs1)
	}

	// 2. Unchanged scan emits zero events
	evs2, err := mon.Scan()
	if err != nil {
		t.Fatalf("Scan 2: %v", err)
	}
	if len(evs2) != 0 {
		t.Fatalf("expected 0 events when unchanged, got %+v", evs2)
	}

	// 3. Add, modify, and remove persistence artifacts
	addedPlist := filepath.Join(watchDir, "com.evil.persist.plist")
	if err := os.WriteFile(addedPlist, []byte("<plist>evil</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existingPlist, []byte("<plist>v2-tampered</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}

	evs3, err := mon.Scan()
	if err != nil {
		t.Fatalf("Scan 3: %v", err)
	}
	if len(evs3) != 2 {
		t.Fatalf("expected 2 delta events (added + modified), got %d: %+v", len(evs3), evs3)
	}

	// 4. Remove added file -> removed delta
	if err := os.Remove(addedPlist); err != nil {
		t.Fatal(err)
	}
	evs4, err := mon.Scan()
	if err != nil {
		t.Fatalf("Scan 4: %v", err)
	}
	if len(evs4) != 1 || evs4[0].PersistenceChange != "removed" {
		t.Fatalf("expected removed event, got %+v", evs4)
	}
}
