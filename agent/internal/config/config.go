// Package config parses agent.yaml (or JSON) and environment overrides with zero external dependencies.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	ProfileBalanced = "balanced"
	ProfileMinimal  = "minimal"
)

// OverridesConfig allows users to augment or disable discovered sources.
type OverridesConfig struct {
	ExtraAuthLogs         []string `json:"extra_auth_logs"`
	ExtraPersistencePaths []string `json:"extra_persistence_paths"`
	DisableCollectors     []string `json:"disable_collectors"`
}

// Config holds runtime settings for xsensemon-agent.
type Config struct {
	VectorURL                      string          `json:"vector_url"`
	BearerToken                    string          `json:"bearer_token"`
	PrivacyProfile                 string          `json:"privacy_profile"`
	TLSInsecureSkipVerify          bool            `json:"tls_insecure_skip_verify"`
	StateDir                       string          `json:"state_dir"`
	BufferMaxMB                    int             `json:"buffer_max_mb"`
	FlushIntervalSeconds           int             `json:"flush_interval_seconds"`
	HeartbeatIntervalSeconds       int             `json:"heartbeat_interval_seconds"`
	SocketPollIntervalSeconds      int             `json:"socket_poll_interval_seconds"`
	SocketDedupWindowSeconds       int             `json:"socket_dedup_window_seconds"`
	PersistencePollIntervalSeconds int             `json:"persistence_poll_interval_seconds"`
	Overrides                      OverridesConfig `json:"overrides"`
}

// DefaultConfig returns sensible defaults for balanced endpoint auditing.
func DefaultConfig() Config {
	return Config{
		VectorURL:                      "http://127.0.0.1:5142/v1/events",
		BearerToken:                    "",
		PrivacyProfile:                 ProfileBalanced,
		TLSInsecureSkipVerify:          false,
		StateDir:                       "",
		BufferMaxMB:                    50,
		FlushIntervalSeconds:           10,
		HeartbeatIntervalSeconds:       300,
		SocketPollIntervalSeconds:      15,
		SocketDedupWindowSeconds:       60,
		PersistencePollIntervalSeconds: 60,
	}
}

// DefaultStateDir picks a writable persistent directory depending on OS and privilege level.
func DefaultStateDir(isPrivileged bool, isQNAP bool) string {
	if runtime.GOOS == "windows" {
		if isPrivileged {
			base := strings.TrimSpace(os.Getenv("ProgramData"))
			if base == "" {
				base = `C:\ProgramData`
			}
			return filepath.Join(base, "XSenseMonAgent")
		}
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			return filepath.Join(localApp, "XSenseMonAgent")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".xsensemon-agent")
		}
		return filepath.Join(os.TempDir(), "XSenseMonAgent")
	}
	if isQNAP {
		for _, candidate := range []string{"/share/CACHEDEV1_DATA/.xsensemon-agent", "/etc/config/xsensemon-agent"} {
			if _, err := os.Stat(filepath.Dir(candidate)); err == nil {
				return candidate
			}
		}
	}
	if isPrivileged {
		return "/var/lib/xsensemon-agent"
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".xsensemon-agent")
	}
	return filepath.Join(os.TempDir(), "xsensemon-agent")
}

// Load reads YAML or JSON configuration from `path` (if provided) and applies env overrides.
func Load(path string) (Config, error) {
	cfg := DefaultConfig()

	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config %s: %w", path, err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, "{") {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return cfg, fmt.Errorf("parse json config %s: %w", path, err)
			}
		} else {
			if err := parseSimpleYAML(trimmed, &cfg); err != nil {
				return cfg, fmt.Errorf("parse yaml config %s: %w", path, err)
			}
		}
	}

	if v := getenvFirst("XSENSEMON_VECTOR_URL", "PFSENSEMON_VECTOR_URL"); v != "" {
		cfg.VectorURL = v
	}
	if v := getenvFirst("XSENSEMON_AGENT_TOKEN", "PFSENSEMON_AGENT_TOKEN"); v != "" {
		cfg.BearerToken = v
	}
	if v := getenvFirst("XSENSEMON_PRIVACY_PROFILE", "PFSENSEMON_PRIVACY_PROFILE"); v != "" {
		cfg.PrivacyProfile = v
	}
	if v := getenvFirst("XSENSEMON_STATE_DIR", "PFSENSEMON_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func getenvFirst(primary, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(fallback))
}

// Validate normalizes defaults and checks required invariants.
func (c *Config) Validate() error {
	c.PrivacyProfile = strings.ToLower(strings.TrimSpace(c.PrivacyProfile))
	if c.PrivacyProfile == "" {
		c.PrivacyProfile = ProfileBalanced
	}
	if c.PrivacyProfile != ProfileBalanced && c.PrivacyProfile != ProfileMinimal {
		return fmt.Errorf("invalid privacy_profile %q: must be 'balanced' or 'minimal'", c.PrivacyProfile)
	}
	c.VectorURL = strings.TrimSpace(c.VectorURL)
	if c.VectorURL == "" {
		return fmt.Errorf("vector_url cannot be empty")
	}
	if c.BufferMaxMB <= 0 {
		c.BufferMaxMB = 50
	}
	if c.FlushIntervalSeconds <= 0 {
		c.FlushIntervalSeconds = 10
	}
	if c.HeartbeatIntervalSeconds <= 0 {
		c.HeartbeatIntervalSeconds = 300
	}
	if c.SocketPollIntervalSeconds <= 0 {
		c.SocketPollIntervalSeconds = 15
	}
	if c.SocketDedupWindowSeconds <= 0 {
		c.SocketDedupWindowSeconds = 60
	}
	if c.PersistencePollIntervalSeconds <= 0 {
		c.PersistencePollIntervalSeconds = 60
	}
	return nil
}

// IsCollectorDisabled reports whether `name` appears in overrides.disable_collectors.
func (c Config) IsCollectorDisabled(name string) bool {
	target := strings.ToLower(strings.TrimSpace(name))
	for _, item := range c.Overrides.DisableCollectors {
		if strings.ToLower(strings.TrimSpace(item)) == target {
			return true
		}
	}
	return false
}

func stripInlineComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseInlineList(val string) []string {
	inner := strings.TrimSpace(val)
	if !strings.HasPrefix(inner, "[") || !strings.HasSuffix(inner, "]") {
		return nil
	}
	inner = strings.TrimSpace(inner[1 : len(inner)-1])
	if inner == "" {
		return []string{}
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := unquoteYAML(p)
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func parseSimpleYAML(text string, cfg *Config) error {
	lines := strings.Split(text, "\n")
	section := ""
	listKey := ""

	for _, rawLine := range lines {
		clean := stripInlineComment(rawLine)
		if strings.TrimSpace(clean) == "" {
			continue
		}
		indent := len(clean) - len(strings.TrimLeft(clean, " \t"))
		trimmed := strings.TrimSpace(clean)

		if indent == 0 {
			listKey = ""
			section = ""
		}

		if strings.HasPrefix(trimmed, "- ") && listKey != "" {
			item := unquoteYAML(strings.TrimPrefix(trimmed, "- "))
			if item != "" {
				switch listKey {
				case "extra_auth_logs":
					cfg.Overrides.ExtraAuthLogs = append(cfg.Overrides.ExtraAuthLogs, item)
				case "extra_persistence_paths":
					cfg.Overrides.ExtraPersistencePaths = append(cfg.Overrides.ExtraPersistencePaths, item)
				case "disable_collectors":
					cfg.Overrides.DisableCollectors = append(cfg.Overrides.DisableCollectors, item)
				}
			}
			continue
		}

		colonIdx := strings.Index(trimmed, ":")
		if colonIdx < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:colonIdx])
		val := strings.TrimSpace(trimmed[colonIdx+1:])

		if val == "" {
			if indent == 0 && key == "overrides" {
				section = "overrides"
				listKey = ""
			} else if section == "overrides" {
				listKey = key
			}
			continue
		}

		listKey = ""
		if section == "overrides" && indent > 0 {
			items := parseInlineList(val)
			if items != nil {
				switch key {
				case "extra_auth_logs":
					cfg.Overrides.ExtraAuthLogs = items
				case "extra_persistence_paths":
					cfg.Overrides.ExtraPersistencePaths = items
				case "disable_collectors":
					cfg.Overrides.DisableCollectors = items
				}
			}
			continue
		}

		v := unquoteYAML(val)
		switch key {
		case "vector_url":
			cfg.VectorURL = v
		case "bearer_token":
			cfg.BearerToken = v
		case "privacy_profile":
			cfg.PrivacyProfile = v
		case "tls_insecure_skip_verify":
			cfg.TLSInsecureSkipVerify = strings.EqualFold(v, "true")
		case "state_dir":
			cfg.StateDir = v
		case "buffer_max_mb":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.BufferMaxMB = n
			}
		case "flush_interval_seconds":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.FlushIntervalSeconds = n
			}
		case "heartbeat_interval_seconds":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.HeartbeatIntervalSeconds = n
			}
		case "socket_poll_interval_seconds":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.SocketPollIntervalSeconds = n
			}
		case "socket_dedup_window_seconds":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.SocketDedupWindowSeconds = n
			}
		case "persistence_poll_interval_seconds":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.PersistencePollIntervalSeconds = n
			}
		}
	}
	return nil
}
