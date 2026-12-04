// Package privacy enforces edge secret redaction and balanced/minimal privacy profiles.
package privacy

import (
	"regexp"
	"strings"

	"github.com/alexraio/pfsensemon/agent/internal/config"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

var (
	bearerRe = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+|bearer\s+)[a-z0-9._\-]{8,}`)
	kvFlagRe = regexp.MustCompile(`(?i)(--?(?:password|passwd|pass|token|secret|api[-_]?key|auth)\s*[=\s]\s*)([^\s"']+|"[^"]*"|'[^']*')`)
	skKeyRe  = regexp.MustCompile(`\b(?:sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{20,}|AAF-[a-zA-Z0-9_\-]{16,})\b`)
	tgBotRe  = regexp.MustCompile(`\b\d{6,}:AA[a-zA-Z0-9_\-]{20,}\b`)
)

// StandardOutboundPorts matches pfSense's default WHITELIST_OUTBOUND_PORTS for minimal mode.
var StandardOutboundPorts = map[string]bool{
	"53":    true,
	"80":    true,
	"123":   true,
	"443":   true,
	"465":   true,
	"587":   true,
	"853":   true,
	"993":   true,
	"1194":  true,
	"51820": true,
}

// RedactSecrets masks credentials, API tokens, and password flags in CLI/log strings.
func RedactSecrets(input string) string {
	if input == "" {
		return ""
	}
	out := bearerRe.ReplaceAllString(input, "${1}[REDACTED]")
	out = kvFlagRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = skKeyRe.ReplaceAllString(out, "[REDACTED_KEY]")
	out = tgBotRe.ReplaceAllString(out, "[REDACTED_BOT_TOKEN]")
	return out
}

// ApplyProfile mutates `ev` according to `profile` and returns false if the event should be dropped.
func ApplyProfile(ev *schema.EndpointEvent, profile string) bool {
	if ev == nil {
		return false
	}
	prof := strings.ToLower(strings.TrimSpace(profile))
	if prof == "" {
		prof = config.ProfileBalanced
	}
	ev.PrivacyProfile = prof

	// Always redact secrets in raw logs
	if ev.RawLog != "" {
		ev.RawLog = RedactSecrets(ev.RawLog)
	}

	if prof == config.ProfileMinimal {
		// Minimal mode strips command-line arguments completely
		ev.Cmdline = ""
		// Minimal mode drops routine outbound connections to standard web/DNS/VPN ports
		if ev.Category == "network_socket" && ev.Action != "listen" && StandardOutboundPorts[ev.DstPort] {
			return false
		}
		return true
	}

	// Balanced mode keeps cmdline with secret redaction
	if ev.Cmdline != "" {
		ev.Cmdline = RedactSecrets(ev.Cmdline)
	}
	return true
}
