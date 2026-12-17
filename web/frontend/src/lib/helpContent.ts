export interface HelpTopic {
  title: string
  summary: string
  caution?: string
  example?: string
}

export const NAV_TOOLTIPS = {
  nav_dashboard: 'Live security KPIs, telemetry timeline, watchdog alerts, and recent AI reports.',
  nav_network: 'Discovered LAN devices, enrolled endpoint agents, and raw event explorer.',
  nav_reports: 'AI security analyses with findings, remediation steps, and rule suggestions.',
  nav_rules: 'Zero-Token suppression rules and Rule Advisor suggestions for flows, endpoints, and FRITZ!Box.',
  nav_settings: 'Router topology, LLM engine, privacy audit, notifications, thresholds, and backups.',
  net_devices: 'LAN hosts merged from DHCP leases, PTR lookups, FRITZ!Box, and agents.',
  net_agents: 'Health, version, and opt-in watchdog status for enrolled endpoint agents.',
  net_enroll: 'Copy-paste installation commands and Bearer tokens for macOS, Linux, Windows, and QNAP.',
  net_events: 'Bounded LogQL viewer for raw firewall, router, and endpoint logs.',
  rules_flows: 'Identity-aware traffic rules (Hostname -> MAC -> IP) evaluated before AI calls.',
  rules_endpoint: 'Rules silencing known benign auth, persistence, or socket events on hosts.',
  rules_fritzbox: 'Rules silencing benign FRITZ!Box TR-064 events such as scheduled reconnects.',
  settings_router: 'Primary router mode, Double-NAT DMZ detection, and interface CIDR mappings.',
  settings_ai: 'Analyzer LLM provider, reasoning budget, cloud anonymization, and XSenseBot.',
  settings_privacy: 'Audit log of outbound cloud LLM calls, masked entity counts, and retention.',
  settings_notifications: 'Telegram Bot and SMTP email alerting configuration and test triggers.',
  settings_detection: 'Onboarding/steady lifecycle, Zero-Token thresholds, outbound port/external IP exclusions, and watchdog timers.',
  settings_system: 'Self-signed HTTPS listener, TLS certificates, service status, and encrypted backups.',
} as const satisfies Record<string, string>

export type NavTooltipId = keyof typeof NAV_TOOLTIPS

export const HELP_TOPICS = {
  tier_1_outbound: {
    title: 'Tier 1: Outbound & Lateral Anomalies',
    summary:
      'Blocked internal/lateral packets or outbound traffic on uncommon ports (outside standard web, DNS, and NTP). Kept 1:1 in Loki because unexpected outbound connections often indicate malware, C2 callbacks, or misconfigured services.',
  },
  tier_2_auth: {
    title: 'Tier 2: Access & Authentication',
    summary:
      'Explicitly allowed inbound WAN connections (such as VPNs or forwarded ports) plus firewall login, SSH, and VPN daemon events. Stored 1:1 for full access auditing.',
  },
  tier_3_wan_blocks: {
    title: 'Tier 3: Blocked Inbound WAN Noise',
    summary:
      'Unsolicited Internet scans dropped on the WAN interface, aggregated by Vector in 60-second windows. In Steady-State mode these never trigger AI alerts alone unless a scanner IP also matches Tier 1 or Tier 2 activity.',
  },
  monitoring_mode: {
    title: 'Onboarding vs. Steady-State Mode',
    summary:
      'Auto mode runs Onboarding for the first 48 hours—including noisy Tier 3 WAN scans in reports so you can verify telemetry—then switches to Steady-State, where only Tier 1, Tier 2, or correlated threats invoke the AI.',
  },
  telemetry_watchdog: {
    title: 'Telemetry Silence Watchdog',
    summary:
      'A Zero-Token health monitor that checks every 60 seconds for Loki or Vector outages, stale analyzer/collector heartbeats, router syslog silence, and opt-in endpoint agent drops.',
  },
  pipeline_hot_reload: {
    title: 'Pipeline & Hot-Reload Sync',
    summary:
      'Shows whether Vector, Analyzer, and FRITZ!Box Collector have applied the latest configuration version from the web store without restarting containers or mounting the Docker socket.',
  },
  run_analysis_now: {
    title: 'Run Analysis Now',
    summary:
      'Queues an immediate evaluation cycle in the Analyzer using the Zero-Token filter first. The LLM is only called if active anomalies or unacknowledged threshold breaches exist.',
  },
  device_source: {
    title: 'Device Discovery Sources',
    summary:
      'DHCP comes from router lease logs (includes MAC and hostname). DNS (PTR) resolves an IP via reverse DNS; its MAC address populates automatically when a DHCP lease or Endpoint Agent reports.',
  },
  agent_watchdog: {
    title: 'Per-Host Agent Watchdog',
    summary:
      'Alerts via Telegram/Email if this endpoint agent stops sending heartbeats beyond the configured silence window.',
    caution:
      'Enable this on always-on servers and NAS devices. Leave it disabled for laptops or workstations that sleep regularly to avoid false offline alerts.',
  },
  agent_enrollment: {
    title: 'Endpoint Agent Enrollment',
    summary:
      'Deploys the read-only Go agent (pfsensemon-agent) to attribute firewall flows to exact local processes and monitor auth or persistence changes. Balanced profile keeps redacted command lines; Minimal strips command lines completely.',
  },
  event_explorer: {
    title: 'Event Explorer',
    summary:
      'Runs bounded LogQL queries against Loki for router, endpoint, or FRITZ!Box logs (excluding AI reports) so you can inspect raw packets and create suppression rules directly from observed events.',
  },
  report_severity: {
    title: 'Report Severity Levels',
    summary:
      'INFO summarizes notable or baseline changes; WARNING indicates unexpected traffic, auth anomalies, or posture shifts to review; CRITICAL flags likely compromise, lateral probing, or urgent security exposure.',
  },
  suggested_suppression_rules: {
    title: 'Suggested Suppression Rules',
    summary:
      'Deterministic benign-noise candidates extracted by the Analyzer from repeated traffic or host patterns (for example BitTorrent DHT, scheduled backups, or known daemons).',
    caution:
      'Silencing a rule stops future alerts for that matching pattern. Always review the host, port, and process before saving.',
  },
  report_anonymized: {
    title: 'Cloud LLM Anonymization',
    summary:
      'Sensitive local identifiers (private IPs, internal subnets, own WAN IP, hostnames, MACs, emails, and local usernames) were replaced with placeholders before sending telemetry to the cloud model, then restored locally.',
  },
  trigger_reasons: {
    title: 'Trigger Reasons',
    summary:
      'The exact deterministic Zero-Token conditions (such as Tier 1 outbound anomalies, Tier 2 auth failures, or Tier 3 scan thresholds) that caused this analysis window to invoke the AI.',
  },
  zero_token_rules: {
    title: 'Zero-Token Suppression Rules',
    summary:
      'Evaluated locally in Python before any LLM request. Matching benign traffic or endpoint activity is suppressed deterministically at zero token cost, while still remaining visible in Loki logs.',
  },
  rule_advisor: {
    title: 'Rule Advisor',
    summary:
      'Scans recent Loki telemetry and AI reports to surface high-volume benign candidates ready for review. Broad wildcard candidates are marked with a caution badge.',
    caution:
      'Never suppress rules blindly. Confirm the source device, destination, and port belong to legitimate software, and avoid overly broad wildcards.',
  },
  known_flows: {
    title: 'Known Flows (Hostname -> MAC -> IP)',
    summary:
      'Suppresses benign Tier 1 allowed/blocked flows using an identity hierarchy: Hostname first (survives DHCP rotation and Wi-Fi MAC randomization), then MAC address, then IP/CIDR.',
  },
  endpoint_rules: {
    title: 'Endpoint Rules',
    summary:
      'Suppresses expected host-level events reported by pfsensemon-agent—such as known SSH keys, scheduled cron/LaunchDaemon paths, or routine outbound sockets from trusted binaries.',
  },
  fritzbox_rules: {
    title: 'FRITZ!Box Rules',
    summary:
      'Suppresses expected AVM FRITZ!Box TR-064 events, such as nightly ISP PPPoE reconnects or known guest devices, optionally scoped to a daily UTC time window.',
    example: 'time_window_utc: "02:00-04:00"',
  },
  whitelisted_outbound_ports: {
    title: 'Whitelisted Outbound Ports',
    summary:
      'Allowed outbound destination ports (LAN to WAN, action=pass) dropped early by Vector before reaching Loki or the Analyzer. Saving automatically triggers a Vector hot-reload.',
    caution:
      'Keep this list limited to standard infrastructure ports (DNS, HTTP/S, NTP, Mail, VPN). Add host-specific uncommon ports as narrow Known Flows rules instead.',
    example: '53,80,123,443,465,587,853,993,51820,1194',
  },
  trusted_external_ips: {
    title: 'Trusted External IPs / CIDRs',
    summary:
      'External public IPs or CIDR ranges (such as your own VPS or remote office) excluded across Tier 1 outbound anomalies, Tier 2 allowed inbound/auth events, and Tier 3 WAN blocks.',
    caution:
      'Use only for external infrastructure you own and trust. Broad CIDR ranges can hide genuine inbound probes or outbound callbacks.',
    example: '198.51.100.10,203.0.113.0/24',
  },
  double_nat_dmz: {
    title: 'Behind Upstream Router / FRITZ!Box DMZ',
    summary:
      'Enable when pfSense WAN sits behind an upstream ISP router or FRITZ!Box Exposed Host. Keeps pfSense as the primary syslog analyzer, maps the DMZ subnet accurately, and keeps the FRITZ!Box collector in standby.',
  },
  wan_interfaces: {
    title: 'pfSense WAN Interfaces',
    summary:
      'Comma-separated interface names that Vector VRL treats as external WAN links so inbound spoofed/bogon packets are classified as Tier 3 WAN blocks instead of Tier 1 lateral alerts. Saving triggers a Vector reload.',
    example: 'wan,igb0,igc0,pppoe0',
  },
  interface_context: {
    title: 'Interface Context Mapping',
    summary:
      'Maps firewall interface names to human labels and subnet CIDRs using iface:Label:CIDR entries. Enriches AI prompts and detects packets arriving from unexpected out-of-subnet IPs.',
    example: 'igc0:WAN:192.168.178.0/24,igc1:LAN:192.168.1.0/24',
  },
  cloud_anonymization: {
    title: 'Anonymize Data (Cloud Models)',
    summary:
      'Masks private IPs, CIDRs, own WAN IP, hostnames, MACs, emails, and local usernames before calling cloud APIs, while keeping public attacker IPs and GeoIP/ASN intact. Automatically bypassed for local Ollama/LM Studio endpoints.',
  },
  privacy_audit_retention: {
    title: 'Privacy Audit Log & Retention',
    summary:
      'Stores metadata, masked entity counts, and sanitized cloud payloads (capped at 32 KB) for compliance inspection. Raw unmasked prompts sent to cloud models are never written to disk.',
  },
  llm_reasoning_effort: {
    title: 'LLM Reasoning Effort',
    summary:
      'Controls internal thinking budget on reasoning-capable models (such as MiniMax-M4 or OpenAI reasoning models). Leave empty or set low/medium on local or constrained setups to prevent token truncation.',
  },
  llm_structured_output: {
    title: 'Strict Structured Output (json_schema)',
    summary:
      'Instructs OpenAI-compatible and local models (LM Studio, Ollama, vLLM) to return schema-validated JSON matching the security report format, falling back automatically if an endpoint rejects json_schema.',
  },
  xsensebot_readonly: {
    title: 'Allow Read-Only Users in XSenseBot',
    summary:
      'Grants read-only accounts access to the interactive XSenseBot assistant (all tools remain strictly read-only).',
    caution:
      'Each chat turn triggers LLM queries and tool calls; enabling this on a paid cloud provider allows read-only users to consume API tokens.',
  },
  zero_token_thresholds: {
    title: 'Zero-Token Thresholds & Cooldown',
    summary:
      'Controls how many blocked WAN hits or distinct scanned ports an external IP must accumulate in one window before triggering AI analysis (during Onboarding or when correlated), plus how long repeat alerts for the same IP stay muted.',
  },
  watchdog_timers: {
    title: 'Watchdog Grace, Silence & Reminder Timers',
    summary:
      'Pipeline Grace ignores brief container restarts; Router/Agent Silence defines how long missing telemetry waits before alerting; Reminder Cooldown sets how often active alerts repeat until acknowledged or resolved.',
  },
  encrypted_backup: {
    title: 'Encrypted Backup & Restore (.xsb)',
    summary:
      'Exports an AES-256-GCM encrypted archive without copying the host .secret.key. Full includes reports, chat history, and audit logs; Config-only exports settings, rules, and user accounts for clean migrations.',
    caution:
      'Your passphrase is never stored on the server. If you lose the passphrase, the .xsb archive cannot be decrypted.',
  },
} as const satisfies Record<string, HelpTopic>

export type HelpTopicId = keyof typeof HELP_TOPICS
