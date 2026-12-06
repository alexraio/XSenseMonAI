package privacy

import (
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/config"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

func TestRedactSecrets(t *testing.T) {
	in := `curl -H "Authorization: Bearer supersecret123456" --password=mysecretpass --token abcdef98765 sk-1234567890abcdef123456`
	out := RedactSecrets(in)
	if out == in {
		t.Fatalf("expected secrets to be redacted, got %q", out)
	}
	for _, leaked := range []string{"supersecret123456", "mysecretpass", "abcdef98765", "sk-1234567890abcdef123456"} {
		if containsSubstr(out, leaked) {
			t.Fatalf("secret %q leaked in %q", leaked, out)
		}
	}
}

func TestApplyProfileBalancedVsMinimal(t *testing.T) {
	ev := schema.NewBaseEvent("macbook-dev", "darwin", []string{"192.168.1.50"}, nil, "balanced", "network_socket", "outbound_socket", "info", "connect")
	ev.DstIP = "198.51.100.77"
	ev.DstPort = "443"
	ev.Cmdline = "curl --token=topsecret123 https://example.com"

	balCopy := ev
	if keep := ApplyProfile(&balCopy, config.ProfileBalanced); !keep {
		t.Fatal("balanced mode must keep port 443 socket for pfBlockerNG attribution")
	}
	if balCopy.Cmdline == "" || containsSubstr(balCopy.Cmdline, "topsecret123") {
		t.Fatalf("balanced mode must keep redacted cmdline, got %q", balCopy.Cmdline)
	}

	minCopy := ev
	if keep := ApplyProfile(&minCopy, config.ProfileMinimal); keep {
		t.Fatal("minimal mode must drop standard outbound port 443 socket")
	}
	if minCopy.Cmdline != "" {
		t.Fatalf("minimal mode must strip cmdline, got %q", minCopy.Cmdline)
	}

	uncommon := ev
	uncommon.DstPort = "4444"
	if keep := ApplyProfile(&uncommon, config.ProfileMinimal); !keep {
		t.Fatal("minimal mode must keep non-standard outbound port 4444")
	}
	if uncommon.Cmdline != "" {
		t.Fatalf("minimal mode must strip cmdline on uncommon port, got %q", uncommon.Cmdline)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexString(s, sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
