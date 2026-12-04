package collectors

import (
	"regexp"
	"strings"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

var (
	sshFailedRe   = regexp.MustCompile(`(?i)Failed\s+(?:password|publickey|keyboard-interactive[^\s]*)\s+for\s+(?:invalid\s+user\s+)?(?P<user>[a-zA-Z0-9_.\-]+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})`)
	sshAcceptedRe = regexp.MustCompile(`(?i)Accepted\s+(?:password|publickey)\s+for\s+(?P<user>[a-zA-Z0-9_.\-]+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})`)
	sudoCmdRe     = regexp.MustCompile(`(?i)sudo(?:\[\d+\])?:\s+(?P<user>[a-zA-Z0-9_.\-]+)\s+:.*(?:COMMAND=(?P<cmd>.+)|(?P<fail>authentication failure|NOT in sudoers|incorrect password))`)
	userModRe     = regexp.MustCompile(`(?i)\b(?:useradd|adduser|usermod|dscl)\b.*?(?P<user>[a-zA-Z0-9_.\-]+)?$`)
	qnapLoginFail = regexp.MustCompile(`(?i)(?:login\s+fail|failed\s+to\s+log\s+in|authentication\s+failed)`)
	qnapUserRe    = regexp.MustCompile(`(?i)\buser[:=\s]+(?P<user>[a-zA-Z0-9_.\-]+)`)
	ipv4ExtractRe = regexp.MustCompile(`\b(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\b`)
)

// ParseAuthLogLine parses a single macOS, Linux, or QNAP auth log line into an EndpointEvent.
func ParseAuthLogLine(line string, report discovery.DiscoveryReport, profile string) (schema.EndpointEvent, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return schema.EndpointEvent{}, false
	}

	if m := sshFailedRe.FindStringSubmatch(trimmed); m != nil {
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "ssh_failed", "medium", "failed")
		ev.User = matchGroup(sshFailedRe, m, "user")
		ev.SrcIP = matchGroup(sshFailedRe, m, "ip")
		ev.ProcessName = "sshd"
		ev.RawLog = trimmed
		return ev, true
	}

	if m := sshAcceptedRe.FindStringSubmatch(trimmed); m != nil {
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "ssh_accepted", "info", "pass")
		ev.User = matchGroup(sshAcceptedRe, m, "user")
		ev.SrcIP = matchGroup(sshAcceptedRe, m, "ip")
		ev.ProcessName = "sshd"
		ev.RawLog = trimmed
		return ev, true
	}

	if m := sudoCmdRe.FindStringSubmatch(trimmed); m != nil {
		failPart := matchGroup(sudoCmdRe, m, "fail")
		cmdPart := strings.TrimSpace(matchGroup(sudoCmdRe, m, "cmd"))
		subType := "sudo_exec"
		sev := "low"
		action := "pass"
		if failPart != "" {
			subType = "sudo_failed"
			sev = "high"
			action = "failed"
		}
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", subType, sev, action)
		ev.User = matchGroup(sudoCmdRe, m, "user")
		ev.ProcessName = "sudo"
		ev.Cmdline = cmdPart
		ev.RawLog = trimmed
		return ev, true
	}

	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "useradd") || strings.Contains(lower, "adduser") ||
		strings.Contains(lower, "usermod") || (strings.Contains(lower, "dscl") && strings.Contains(lower, "-create")) {
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "user_mod", "high", "modified")
		if m := userModRe.FindStringSubmatch(trimmed); m != nil {
			ev.User = matchGroup(userModRe, m, "user")
		}
		ev.RawLog = trimmed
		return ev, true
	}

	if report.Platform == "qnap" || strings.Contains(lower, "qlog") || strings.Contains(lower, "qts") {
		if qnapLoginFail.MatchString(trimmed) {
			ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "qnap_auth_failed", "medium", "failed")
			if mu := qnapUserRe.FindStringSubmatch(trimmed); mu != nil {
				ev.User = matchGroup(qnapUserRe, mu, "user")
			}
			if mi := ipv4ExtractRe.FindStringSubmatch(trimmed); mi != nil {
				ev.SrcIP = matchGroup(ipv4ExtractRe, mi, "ip")
			}
			ev.RawLog = trimmed
			return ev, true
		}
	}

	return schema.EndpointEvent{}, false
}

func matchGroup(re *regexp.Regexp, match []string, name string) string {
	idx := re.SubexpIndex(name)
	if idx < 0 || idx >= len(match) {
		return ""
	}
	return strings.TrimSpace(match[idx])
}
