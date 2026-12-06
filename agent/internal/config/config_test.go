package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAMLAndOverrides(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	yamlContent := `
vector_url: "http://192.168.1.10:5142/v1/events"
bearer_token: "my-secret-token"
privacy_profile: "minimal"
buffer_max_mb: 25
overrides:
  extra_auth_logs:
    - /var/log/custom.log
  disable_collectors: [heartbeat]
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PrivacyProfile != ProfileMinimal {
		t.Fatalf("expected minimal profile, got %s", cfg.PrivacyProfile)
	}
	if cfg.BufferMaxMB != 25 || !cfg.IsCollectorDisabled("heartbeat") {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if len(cfg.Overrides.ExtraAuthLogs) != 1 || cfg.Overrides.ExtraAuthLogs[0] != "/var/log/custom.log" {
		t.Fatalf("unexpected overrides: %+v", cfg.Overrides)
	}
}
