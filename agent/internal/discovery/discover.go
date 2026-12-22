// Package discovery implements ordered OS/distro & QNAP NAS source auto-discovery.
package discovery

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/alexraio/xsensemon/agent/internal/config"
)

// PersistenceTarget describes a directory or file monitored for baseline integrity diffs.
type PersistenceTarget struct {
	Kind string
	Path string
}

// DiscoveryReport summarizes detected OS platform, host identity, privileges, and log sources.
type DiscoveryReport struct {
	Platform             string
	Host                 string
	HostIPs              []string
	HostMACs             []string
	IsPrivileged         bool
	UseJournald          bool
	UseMacOSUnifiedLog   bool
	UseWindowsEventLog   bool
	WindowsEventChannels []string
	AuthLogPaths         []string
	PersistenceTargets   []PersistenceTarget
	SocketSource         string
	Warnings             []string
}

// Run probes the local host (or simulated root when rootPrefix != "") in ordered priority.
func Run(cfg config.Config) DiscoveryReport {
	return RunWithProbe(cfg, runtime.GOOS, "", isCurrentUserPrivileged())
}

// RunWithProbe performs deterministic discovery against an optional filesystem root (for testing).
func RunWithProbe(cfg config.Config, goos string, rootPrefix string, privileged bool) DiscoveryReport {
	platform := detectPlatform(goos, rootPrefix)
	host := detectShortHostname()
	ips, macs := detectNetworkIdentities()

	report := DiscoveryReport{
		Platform:     platform,
		Host:         host,
		HostIPs:      ips,
		HostMACs:     macs,
		IsPrivileged: privileged,
	}

	if !privileged {
		report.Warnings = append(
			report.Warnings,
			"Running without root/admin privileges (degraded user-space mode): system-wide auth logs and root-owned sockets may be skipped.",
		)
	}

	switch platform {
	case "darwin":
		probeDarwin(&report, rootPrefix)
	case "qnap":
		probeQNAP(&report, rootPrefix)
	case "linux":
		probeLinux(&report, rootPrefix)
	case "windows":
		probeWindows(&report, rootPrefix)
	}

	// Merge manual overrides from agent.yaml
	for _, extraLog := range cfg.Overrides.ExtraAuthLogs {
		p := strings.TrimSpace(extraLog)
		if p != "" && !containsString(report.AuthLogPaths, p) {
			if fileExists(joinRoot(rootPrefix, p)) {
				report.AuthLogPaths = append(report.AuthLogPaths, p)
			} else {
				report.Warnings = append(report.Warnings, fmt.Sprintf("Override auth log not found: %s", p))
			}
		}
	}
	for _, extraPers := range cfg.Overrides.ExtraPersistencePaths {
		p := strings.TrimSpace(extraPers)
		if p != "" {
			if pathExists(joinRoot(rootPrefix, p)) {
				report.PersistenceTargets = append(report.PersistenceTargets, PersistenceTarget{
					Kind: "custom_override",
					Path: p,
				})
			} else {
				report.Warnings = append(report.Warnings, fmt.Sprintf("Override persistence path not found: %s", p))
			}
		}
	}

	return report
}

func detectPlatform(goos string, rootPrefix string) string {
	forced := strings.ToLower(strings.TrimSpace(os.Getenv("XSENSEMON_FORCE_PLATFORM")))
	if forced == "" {
		forced = strings.ToLower(strings.TrimSpace(os.Getenv("PFSENSEMON_FORCE_PLATFORM")))
	}
	if forced != "" {
		return forced
	}
	if goos == "linux" {
		if fileExists(joinRoot(rootPrefix, "/etc/config/uLinux.conf")) ||
			fileExists(joinRoot(rootPrefix, "/sbin/getcfg")) ||
			pathExists(joinRoot(rootPrefix, "/share/CACHEDEV1_DATA")) {
			return "qnap"
		}
	}
	return goos
}

func probeDarwin(report *DiscoveryReport, rootPrefix string) {
	if rootPrefix == "" {
		if _, err := exec.LookPath("log"); err == nil {
			report.UseMacOSUnifiedLog = true
		}
		if _, err := exec.LookPath("lsof"); err == nil {
			report.SocketSource = "lsof"
		}
	} else {
		if fileExists(joinRoot(rootPrefix, "/usr/bin/log")) {
			report.UseMacOSUnifiedLog = true
		}
		if fileExists(joinRoot(rootPrefix, "/usr/sbin/lsof")) {
			report.SocketSource = "lsof"
		}
	}

	candidates := []PersistenceTarget{
		{Kind: "launch_daemon", Path: "/Library/LaunchDaemons"},
		{Kind: "launch_agent", Path: "/Library/LaunchAgents"},
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && rootPrefix == "" {
		candidates = append(candidates,
			PersistenceTarget{Kind: "user_launch_agent", Path: filepath.Join(home, "Library", "LaunchAgents")},
			PersistenceTarget{Kind: "ssh_authorized_keys", Path: filepath.Join(home, ".ssh", "authorized_keys")},
		)
	}
	candidates = append(candidates, PersistenceTarget{Kind: "ssh_authorized_keys", Path: "/var/root/.ssh/authorized_keys"})

	for _, t := range candidates {
		if pathExists(joinRoot(rootPrefix, t.Path)) {
			report.PersistenceTargets = append(report.PersistenceTargets, t)
		}
	}
}

func probeQNAP(report *DiscoveryReport, rootPrefix string) {
	// QNAP QTS / QuTS hero ordered log candidates (native or mounted into Container Station)
	qnapLogs := []string{
		"/etc/logs/event.log",
		"/etc/logs/conn.log",
		"/var/log/auth.log",
		"/var/log/messages",
	}
	for _, p := range qnapLogs {
		if fileReadable(joinRoot(rootPrefix, p)) {
			report.AuthLogPaths = append(report.AuthLogPaths, p)
		}
	}
	if len(report.AuthLogPaths) == 0 {
		report.Warnings = append(report.Warnings, "No readable QNAP auth logs found (check permissions or mount /etc/logs in Container Station).")
	}

	if pathExists(joinRoot(rootPrefix, "/proc/net/tcp")) || rootPrefix == "" {
		report.SocketSource = "proc_net"
	}

	qnapPersistence := []PersistenceTarget{
		{Kind: "qnap_crontab", Path: "/etc/config/crontab"},
		{Kind: "qnap_autorun", Path: "/tmp/config/autorun.sh"},
		{Kind: "qnap_ssh_keys", Path: "/etc/config/ssh/authorized_keys"},
		{Kind: "cron_dir", Path: "/etc/cron.d"},
		{Kind: "ssh_authorized_keys", Path: "/root/.ssh/authorized_keys"},
	}
	for _, t := range qnapPersistence {
		if pathExists(joinRoot(rootPrefix, t.Path)) {
			report.PersistenceTargets = append(report.PersistenceTargets, t)
		}
	}
}

func probeLinux(report *DiscoveryReport, rootPrefix string) {
	// Ordered probe: systemd-journald -> Debian/Ubuntu auth.log -> RHEL secure -> Alpine messages
	if rootPrefix == "" {
		if _, err := exec.LookPath("journalctl"); err == nil {
			report.UseJournald = true
		}
	} else if fileExists(joinRoot(rootPrefix, "/usr/bin/journalctl")) || fileExists(joinRoot(rootPrefix, "/bin/journalctl")) {
		report.UseJournald = true
	}

	linuxLogs := []string{
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/messages",
	}
	for _, p := range linuxLogs {
		if fileReadable(joinRoot(rootPrefix, p)) {
			report.AuthLogPaths = append(report.AuthLogPaths, p)
		}
	}

	if pathExists(joinRoot(rootPrefix, "/proc/net/tcp")) || rootPrefix == "" {
		report.SocketSource = "proc_net"
	}

	linuxPersistence := []PersistenceTarget{
		{Kind: "systemd_unit", Path: "/etc/systemd/system"},
		{Kind: "cron_dir", Path: "/etc/cron.d"},
		{Kind: "cron_spool", Path: "/var/spool/cron"},
		{Kind: "crontab", Path: "/etc/crontab"},
		{Kind: "ssh_authorized_keys", Path: "/root/.ssh/authorized_keys"},
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && rootPrefix == "" {
		linuxPersistence = append(linuxPersistence, PersistenceTarget{
			Kind: "ssh_authorized_keys",
			Path: filepath.Join(home, ".ssh", "authorized_keys"),
		})
	}
	for _, t := range linuxPersistence {
		if pathExists(joinRoot(rootPrefix, t.Path)) {
			report.PersistenceTargets = append(report.PersistenceTargets, t)
		}
	}
}

func probeWindows(report *DiscoveryReport, rootPrefix string) {
	report.SocketSource = "windows_netstat_cim"
	report.UseWindowsEventLog = true

	if report.IsPrivileged {
		report.WindowsEventChannels = []string{
			"Security",
			"System",
			"Microsoft-Windows-PowerShell/Operational",
		}
	} else {
		report.WindowsEventChannels = []string{
			"System",
			"Microsoft-Windows-PowerShell/Operational",
		}
		report.Warnings = append(
			report.Warnings,
			"Windows Security Event Log channel skipped without Administrator/SYSTEM privileges.",
		)
	}

	// File-based persistence targets (Startup folders + OpenSSH authorized_keys)
	winFileTargets := []PersistenceTarget{
		{Kind: "windows_startup_folder", Path: `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`},
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" && rootPrefix == "" {
		winFileTargets = append(winFileTargets, PersistenceTarget{
			Kind: "windows_startup_folder",
			Path: filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
		})
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && rootPrefix == "" {
		winFileTargets = append(winFileTargets, PersistenceTarget{
			Kind: "ssh_authorized_keys",
			Path: filepath.Join(home, ".ssh", "authorized_keys"),
		})
	}
	for _, t := range winFileTargets {
		if pathExists(joinRoot(rootPrefix, t.Path)) {
			report.PersistenceTargets = append(report.PersistenceTargets, t)
		}
	}

	// Logical Registry & Scheduled Tasks targets (scanned via persistence_extra_windows.go)
	report.PersistenceTargets = append(
		report.PersistenceTargets,
		PersistenceTarget{Kind: "windows_registry_run", Path: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`},
		PersistenceTarget{Kind: "windows_registry_run", Path: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`},
		PersistenceTarget{Kind: "windows_scheduled_tasks", Path: `schtasks:\`},
	)
}

// FormatSummary renders a human-readable diagnostic report for `xsensemon-agent discover`.
func (r DiscoveryReport) FormatSummary() string {
	var sb strings.Builder
	sb.WriteString("=== XSenseMon Endpoint Agent Discovery ===\n")
	sb.WriteString(fmt.Sprintf("Platform:      %s\n", r.Platform))
	sb.WriteString(fmt.Sprintf("Host:          %s\n", r.Host))
	sb.WriteString(fmt.Sprintf("Host IPs:      %s\n", strings.Join(r.HostIPs, ", ")))
	sb.WriteString(fmt.Sprintf("Host MACs:     %s\n", strings.Join(r.HostMACs, ", ")))
	sb.WriteString(fmt.Sprintf("Privileged:    %v\n", r.IsPrivileged))
	sb.WriteString(fmt.Sprintf("Socket Source: %s\n", r.SocketSource))
	sb.WriteString(fmt.Sprintf("Journald:      %v | macOS Unified Log: %v | Windows EventLog: %v\n", r.UseJournald, r.UseMacOSUnifiedLog, r.UseWindowsEventLog))
	if len(r.WindowsEventChannels) > 0 {
		sb.WriteString(fmt.Sprintf("Win Channels:  %s\n", strings.Join(r.WindowsEventChannels, ", ")))
	}
	sb.WriteString("Auth Log Paths:\n")
	if len(r.AuthLogPaths) == 0 {
		sb.WriteString("  (none)\n")
	} else {
		for _, p := range r.AuthLogPaths {
			sb.WriteString(fmt.Sprintf("  - %s\n", p))
		}
	}
	sb.WriteString("Persistence Targets:\n")
	if len(r.PersistenceTargets) == 0 {
		sb.WriteString("  (none)\n")
	} else {
		for _, t := range r.PersistenceTargets {
			sb.WriteString(fmt.Sprintf("  - [%s] %s\n", t.Kind, t.Path))
		}
	}
	if len(r.Warnings) > 0 {
		sb.WriteString("Warnings:\n")
		for _, w := range r.Warnings {
			sb.WriteString(fmt.Sprintf("  ! %s\n", w))
		}
	}
	return sb.String()
}

func detectShortHostname() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "unknown-host"
	}
	h = strings.ToLower(strings.TrimSpace(h))
	for _, suffix := range []string{".localdomain", ".home.arpa", ".internal", ".local", ".lan", ".home"} {
		if strings.HasSuffix(h, suffix) {
			h = strings.TrimSuffix(h, suffix)
			break
		}
	}
	if idx := strings.Index(h, "."); idx > 0 {
		h = h[:idx]
	}
	return h
}

func detectNetworkIdentities() ([]string, []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}, []string{}
	}
	ipSet := make(map[string]bool)
	macSet := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if hw := strings.ToLower(iface.HardwareAddr.String()); hw != "" {
			macSet[hw] = true
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				ipSet[v4.String()] = true
			}
		}
	}

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	macs := make([]string, 0, len(macSet))
	for m := range macSet {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	return ips, macs
}

func joinRoot(rootPrefix, target string) string {
	if rootPrefix == "" {
		return target
	}
	return filepath.Join(rootPrefix, strings.TrimPrefix(target, "/"))
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func fileReadable(p string) bool {
	if !fileExists(p) {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func containsString(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
