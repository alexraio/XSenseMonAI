package collectors

import (
	"testing"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

func TestParseProcNetLine(t *testing.T) {
	// 192.168.1.50 (0x3201A8C0 little-endian) : 49152 (0xC000) -> 198.51.100.77 (0x4D6433C6) : 4444 (0x115C)
	line := "   0: 3201A8C0:C000 4D6433C6:115C 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000"
	entry, ok := ParseProcNetLine(line, "tcp", false)
	if !ok {
		t.Fatal("expected ProcNetLine to parse")
	}
	if entry.SrcIP != "192.168.1.50" || entry.SrcPort != "49152" || entry.DstIP != "198.51.100.77" || entry.DstPort != "4444" || entry.Inode != "98765" {
		t.Fatalf("unexpected ProcNetEntry: %+v", entry)
	}
}

func TestParseLsofOutputAndDeduplicator(t *testing.T) {
	lsofOut := "p4123\ncupdater\nLalessio\nf9\nPTCP\nn192.168.1.50:54321->198.51.100.77:4444\nTST=ESTABLISHED\nf10\nPTCP\nn*:8888\nTST=LISTEN\n"
	samples := ParseLsofOutput(lsofOut)
	if len(samples) != 2 {
		t.Fatalf("expected 2 lsof samples, got %d: %+v", len(samples), samples)
	}
	if samples[0].Action != "connect" || samples[0].DstIP != "198.51.100.77" || samples[0].DstPort != "4444" {
		t.Fatalf("unexpected outbound sample: %+v", samples[0])
	}
	if samples[1].Action != "listen" || samples[1].SrcPort != "8888" {
		t.Fatalf("unexpected listen sample: %+v", samples[1])
	}

	samples[0].BinaryPath = "/tmp/updater"
	report := discovery.DiscoveryReport{Host: "macbook-dev", Platform: "darwin", HostIPs: []string{"192.168.1.50"}}
	dedup := NewSocketDeduplicator(60)
	t0 := time.Now().UTC()

	// 1st pass: outbound -> outbound_socket/info, initial LISTEN -> listen_baseline/info
	evs1 := dedup.FilterAndConvert(samples, report, "balanced", t0)
	if len(evs1) != 2 {
		t.Fatalf("expected 2 events on first pass, got %d", len(evs1))
	}
	if evs1[0].SubType != "outbound_socket" || evs1[1].SubType != "listen_baseline" || evs1[1].SeverityHint != "info" {
		t.Fatalf("unexpected 1st pass subtypes/severity: %+v", evs1)
	}

	// 2nd pass within 60s TTL -> deduplicated to 0
	evs2 := dedup.FilterAndConvert(samples, report, "balanced", t0.Add(20*time.Second))
	if len(evs2) != 0 {
		t.Fatalf("expected 0 deduplicated events within 60s, got %d", len(evs2))
	}

	// 3rd pass after 61s: outbound re-emits, baseline listener stays silent;
	// new loopback listener -> listen_loopback/info; new wildcard listener -> listen_new/high.
	extended := append(
		samples,
		SocketSample{Proto: "tcp", SrcIP: "127.0.0.1", SrcPort: "9000", Action: "listen", PID: 5001, ProcessName: "localdev"},
		SocketSample{Proto: "tcp", SrcIP: "0.0.0.0", SrcPort: "9999", Action: "listen", PID: 5002, ProcessName: "backdoor"},
	)
	evs3 := dedup.FilterAndConvert(extended, report, "balanced", t0.Add(61*time.Second))
	if len(evs3) != 3 {
		t.Fatalf("expected 3 events on 3rd pass (1 outbound + 1 loopback + 1 new wildcard), got %d: %+v", len(evs3), evs3)
	}
	if evs3[0].SubType != "outbound_socket" ||
		evs3[1].SubType != "listen_loopback" || evs3[1].SeverityHint != "info" ||
		evs3[2].SubType != "listen_new" || evs3[2].SeverityHint != "high" {
		t.Fatalf("unexpected 3rd pass events: %+v", evs3)
	}
}
