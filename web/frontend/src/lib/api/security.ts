import { request } from './client'
import type { ServiceStatusItem } from './system'

export interface SuggestedRule {
  rule_type: 'flow' | 'endpoint' | 'fritzbox'
  rule_id: string
  summary: string
  sub_type?: string
  total_hits: number
  source?: 'telemetry' | 'ai_report' | string
  broad_warning?: string
  already_suppressed?: boolean
  rule: Record<string, unknown>
}

export interface RuleSuggestionsBundle {
  loki_ready: boolean
  hours: number
  router_source: string
  flows: SuggestedRule[]
  endpoint_rules: SuggestedRule[]
  fritzbox_rules: SuggestedRule[]
}

export interface SecurityReport {
  id: string
  created_at: string
  window_start: string | null
  window_end: string | null
  router_source: string
  severity: 'INFO' | 'WARNING' | 'CRITICAL' | string
  title: string
  executive_summary: string
  key_findings: string[]
  recommended_actions: string[]
  suspicious_ips: string[]
  trigger_reasons: string[]
  suggested_rules?: SuggestedRule[]
  llm_provider: string
  model_used: string
  input_tokens: number
  output_tokens: number
  anonymized?: boolean
  privacy_audit_id?: string
  is_read: boolean
}

export interface KnownFlowRule {
  id: string
  enabled: boolean
  src_ip?: string
  src_host?: string
  src_mac?: string
  src_ports?: string[]
  dst_ip?: string
  dst_host?: string
  dst_mac?: string
  ports: string[]
  proto?: string
  sub_types?: string[]
  description: string
  created_at?: string
  source?: 'file' | 'inline'
  editable?: boolean
}

export interface KnownEndpointRule {
  id: string
  enabled: boolean
  host: string
  category: string
  sub_type: string
  process_name: string
  binary_path: string
  persistence_path: string
  user: string
  description: string
  created_at?: string
}

export interface KnownFritzBoxRule {
  id: string
  enabled: boolean
  category: string
  sub_type: string
  mac: string
  hostname: string
  ip: string
  dst_ip: string
  port: string
  proto: string
  mapping_description: string
  raw_log_pattern: string
  time_window_utc: string
  description: string
  created_at?: string
}

export interface GlobalWhitelists {
  whitelist_internal_ips: string
  whitelist_external_ips: string
  whitelist_outbound_ports: string
  whitelist_flows: string
}

export interface RulesBundle {
  flows: KnownFlowRule[]
  endpoint_rules: KnownEndpointRule[]
  fritzbox_rules: KnownFritzBoxRule[]
  whitelists: GlobalWhitelists
  counts: {
    flows: number
    endpoint_rules: number
    fritzbox_rules: number
  }
}

export interface DiscoveredDevice {
  ip: string
  hostname: string
  mac: string
  interface: string
  source: string
  has_agent: boolean
  agent_os: string
  agent_status: string
  vendor?: string
  last_seen: string
}

export interface EndpointAgent {
  host: string
  host_os: string
  host_ips: string[]
  host_macs: string[]
  privacy_profile: string
  last_seen: string
  last_heartbeat: string
  event_count: number
  category_counts: Record<string, number>
  status: 'online' | 'stale' | 'offline' | string
}

export interface EnrollmentInfo {
  ingest_url: string
  suggested_host: string
  endpoint_audit_enabled: boolean
  allow_unauthenticated: boolean
  token_configured: boolean
  token_masked: string
  is_admin: boolean
}

export interface ExplorerEvent {
  id: string
  timestamp: string
  source: string
  tier_or_category: string
  sub_type: string
  severity: string
  action: string
  src_ip: string
  src_host: string
  src_mac: string
  dst_ip: string
  dst_host: string
  src_port: string
  dst_port: string
  proto: string
  interface: string
  host: string
  host_os: string
  process_name: string
  binary_path: string
  persistence_path: string
  user: string
  hit_count: number
  summary: string
  raw_log: string
  fields: Record<string, unknown>
}

export interface DashboardOverview {
  setup_completed: boolean
  router_source: 'pfsense' | 'fritzbox'
  pfsense_double_nat_dmz: boolean
  monitoring_mode: string
  llm_provider: string
  llm_model: string
  telegram_enabled: boolean
  email_enabled?: boolean
  config_version: number
  services: ServiceStatusItem[]
  loki_ready: boolean
  kpis: {
    total_events: number
    tier1_events: number
    tier2_events: number
    tier3_blocks: number
    fritzbox_events: number
    endpoint_events: number
    last_event_at: string | null
  }
  hourly_series: Array<{
    bucket: string
    timestamp: string
    tier1: number
    tier2: number
    tier3: number
    fritzbox: number
    endpoint: number
  }>
  unread_reports: number
  recent_reports: SecurityReport[]
}

export interface ManualTrigger {
  id: string
  requested_by: string
  requested_at: string
  status: 'pending' | 'running' | 'completed' | 'failed'
  started_at: string | null
  completed_at: string | null
  detail: string
}

export const securityApi = {
  getDashboardOverview: (hours = 24) =>
    request<DashboardOverview>(`/api/dashboard/overview?hours=${hours}`),
  triggerAnalysis: () =>
    request<{ trigger: ManualTrigger }>('/api/dashboard/run-analysis', { method: 'POST' }),
  getTriggerStatus: (id: string) =>
    request<{ trigger: ManualTrigger }>(`/api/dashboard/triggers/${id}`),

  listReports: (params: { severity?: string; unread_only?: boolean; limit?: number } = {}) => {
    const q = new URLSearchParams()
    if (params.severity) q.set('severity', params.severity)
    if (params.unread_only) q.set('unread_only', 'true')
    if (params.limit) q.set('limit', String(params.limit))
    return request<{
      reports: SecurityReport[]
      unread_count: number
      total_count: number
      email_configured?: boolean
      email_default_recipients?: string
    }>(`/api/reports?${q.toString()}`)
  },
  sendReportEmail: (reportId: string, recipients = '') =>
    request<{ ok: boolean; recipients: string[]; message: string }>(
      `/api/reports/${reportId}/email`,
      {
        method: 'POST',
        body: JSON.stringify({ recipients }),
      },
    ),
  setReportRead: (id: string, is_read: boolean) =>
    request<{ ok: boolean; unread_count: number }>(`/api/reports/${id}/read`, {
      method: 'PATCH',
      body: JSON.stringify({ is_read }),
    }),
  markAllReportsRead: () =>
    request<{ marked_count: number; unread_count: number }>('/api/reports/mark-all-read', {
      method: 'POST',
    }),
  suppressReportRule: (
    reportId: string,
    body: { rule_type: 'flow' | 'endpoint' | 'fritzbox'; rule: Record<string, unknown> },
  ) =>
    request<{ ok: boolean; rule_type: string; rule: Record<string, unknown> }>(
      `/api/reports/${reportId}/suppress`,
      { method: 'POST', body: JSON.stringify(body) },
    ),

  getRules: () => request<RulesBundle>('/api/rules'),
  getRuleSuggestions: (hours = 24, maxPerType = 10) =>
    request<RuleSuggestionsBundle>(
      `/api/rules/suggestions?hours=${hours}&max_per_type=${maxPerType}`,
    ),
  createFlowRule: (body: Record<string, unknown>) =>
    request<{ rule: KnownFlowRule }>('/api/rules/flows', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateFlowRule: (id: string, body: Record<string, unknown>) =>
    request<{ rule: KnownFlowRule }>(`/api/rules/flows/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  toggleFlowRule: (id: string, enabled: boolean) =>
    request<{ rule: KnownFlowRule }>(`/api/rules/flows/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteFlowRule: (id: string) =>
    request<{ ok: boolean }>(`/api/rules/flows/${id}`, { method: 'DELETE' }),

  createEndpointRule: (body: Record<string, unknown>) =>
    request<{ rule: KnownEndpointRule }>('/api/rules/endpoint', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateEndpointRule: (id: string, body: Record<string, unknown>) =>
    request<{ rule: KnownEndpointRule }>(`/api/rules/endpoint/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  toggleEndpointRule: (id: string, enabled: boolean) =>
    request<{ rule: KnownEndpointRule }>(`/api/rules/endpoint/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteEndpointRule: (id: string) =>
    request<{ ok: boolean }>(`/api/rules/endpoint/${id}`, { method: 'DELETE' }),

  createFritzBoxRule: (body: Record<string, unknown>) =>
    request<{ rule: KnownFritzBoxRule }>('/api/rules/fritzbox', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateFritzBoxRule: (id: string, body: Record<string, unknown>) =>
    request<{ rule: KnownFritzBoxRule }>(`/api/rules/fritzbox/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  toggleFritzBoxRule: (id: string, enabled: boolean) =>
    request<{ rule: KnownFritzBoxRule }>(`/api/rules/fritzbox/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteFritzBoxRule: (id: string) =>
    request<{ ok: boolean }>(`/api/rules/fritzbox/${id}`, { method: 'DELETE' }),
  getRulesExportUrl: (ruleType: 'all' | 'flow' | 'endpoint' | 'fritzbox' = 'all') =>
    `/api/rules/export?rule_type=${encodeURIComponent(ruleType)}`,
  importRulesJson: (body: {
    mode: 'merge' | 'replace'
    rule_type?: 'flow' | 'endpoint' | 'fritzbox'
    flows?: Array<Record<string, unknown>>
    endpoint_rules?: Array<Record<string, unknown>>
    fritzbox_rules?: Array<Record<string, unknown>>
    rules?: Array<Record<string, unknown>>
  }) =>
    request<{
      ok: boolean
      mode: 'merge' | 'replace'
      rules_version: number
      imported: {
        flows: number
        endpoint_rules: number
        fritzbox_rules: number
      }
    }>('/api/rules/import', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getDevices: (hours = 168) =>
    request<{
      loki_ready: boolean
      hours: number
      lease_file_present: boolean
      total: number
      devices: DiscoveredDevice[]
    }>(`/api/network/devices?hours=${hours}`),
  getAgents: (hours = 168) =>
    request<{
      loki_ready: boolean
      hours: number
      summary: { total: number; online: number; stale: number; offline: number }
      agents: EndpointAgent[]
    }>(`/api/network/agents?hours=${hours}`),
  getEnrollment: () => request<EnrollmentInfo>('/api/network/enrollment'),
  revealEnrollmentToken: () =>
    request<{ token: string; token_configured: boolean }>('/api/network/enrollment/reveal', {
      method: 'POST',
    }),
  rotateEnrollmentToken: () =>
    request<{
      ok: boolean
      token: string
      token_masked: string
      config_version: number
      vector_reloaded: boolean
    }>('/api/network/enrollment/rotate', {
      method: 'POST',
    }),
  queryEvents: (params: {
    source?: string
    tier?: string
    search?: string
    minutes?: number
    limit?: number
  }) => {
    const q = new URLSearchParams()
    if (params.source) q.set('source', params.source)
    if (params.tier) q.set('tier', params.tier)
    if (params.search) q.set('search', params.search)
    if (params.minutes) q.set('minutes', String(params.minutes))
    if (params.limit) q.set('limit', String(params.limit))
    return request<{
      loki_ready: boolean
      source: string
      tier: string
      minutes: number
      total: number
      events: ExplorerEvent[]
    }>(`/api/network/events?${q.toString()}`)
  },
}
