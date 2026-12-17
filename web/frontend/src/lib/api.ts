export interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'readonly'
  timezone: string
  theme: 'dark' | 'light' | 'system'
  is_active: boolean
  created_at: string
  updated_at: string
}

export interface ApiKeyInfo {
  id: string
  name: string
  prefix: string
  last_used_at: string | null
  created_at: string
  api_key?: string
}

export interface BootstrapStatus {
  needs_bootstrap: boolean
  setup_completed: boolean
  has_legacy_env: boolean
  https_enabled: boolean
}

export interface ServiceStatusItem {
  service: string
  status: string
  applied_config_version: number
  in_sync: boolean
  detail: string
  last_heartbeat: string | null
}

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

export interface PfSenseDiscoveredInterface {
  interface: string
  event_count: number
  distinct_hosts?: number
  directions: string[]
  actions: string[]
  sample_src_ips: string[]
  sample_dst_ips: string[]
  suggested_role: string
  suggested_cidr: string
  cidr_confidence?: 'dhcp' | 'high' | 'low' | 'none' | string
  already_configured?: boolean
  double_nat_suspected: boolean
}

export interface PfSenseDiscoveryResult {
  loki_ready: boolean
  events_seen: number
  gateway_ips: string[]
  docker_nat_host_ignored?: string
  wan_ip_candidates?: string[]
  interfaces: PfSenseDiscoveredInterface[]
  unconfigured_count?: number
  suggested_wan_interfaces: string[]
  suggested_interface_context: string
  double_nat_detected: boolean
  dmz_subnet_guess: string
  upstream_fritzbox?: {
    reachable: boolean
    host: string
    message?: string
  } | null
}

export interface LocalLlmEndpoint {
  provider: string
  label: string
  base_url: string
  reachable: boolean
  models: string[]
  error: string
}

export interface TlsCertificateInfo {
  exists: boolean
  subject?: string
  issuer?: string
  not_before?: string
  not_after?: string
  fingerprint_sha256?: string
  sans?: string[]
  is_self_signed?: boolean
  error?: string
}

export interface ChatToolInfo {
  name: string
  description: string
}

export interface ChatConfig {
  enabled: boolean
  allowed: boolean
  reason: string
  llm_configured: boolean
  llm_provider: string
  model: string
  is_custom_llm: boolean
  is_cloud_llm?: boolean
  anonymize_enabled?: boolean
  anonymize_active?: boolean
  router_source: 'pfsense' | 'fritzbox' | string
  tools: ChatToolInfo[]
  suggested_prompts: string[]
}

export interface ChatObjectRef {
  kind: 'device' | 'endpoint' | 'report' | string
  id: string
  label: string
  subtitle?: string
  meta?: Record<string, unknown>
}

export interface ChatToolCallTrace {
  call_id: string
  name: string
  arguments: Record<string, unknown>
  duration_ms: number
  ok: boolean
  summary: string
}

export interface ChatMessage {
  id: string
  session_id: string
  role: 'user' | 'assistant'
  content: string
  tool_calls: ChatToolCallTrace[]
  attached_objects: ChatObjectRef[]
  model_used: string
  privacy_status?: 'anonymized' | 'unmasked' | 'local' | ''
  anonymization_summary?: string
  privacy_audit_id?: string
  created_at: string
}

export interface PrivacyAuditItem {
  id: string
  timestamp: string
  source: 'analyzer' | 'xsensebot' | string
  actor: string
  llm_provider: string
  model_used: string
  endpoint_host: string
  is_cloud: boolean
  privacy_status: 'anonymized' | 'unmasked' | 'local' | string
  entity_counts: Record<string, number>
  total_masked_entities: number
  payload_sha256: string
  has_payload: boolean
  payload_truncated: boolean
  payload_note: string
  reference_id: string
}

export interface PrivacyAuditDetail extends PrivacyAuditItem {
  sanitized_payload: string
}

export interface PrivacyAuditSummary {
  total_calls: number
  cloud_calls: number
  cloud_anonymized: number
  cloud_unmasked: number
  local_calls: number
  cloud_anonymized_pct: number
  total_entities_masked: number
  by_source: Record<string, number>
  by_entity_category: Record<string, number>
  oldest_timestamp: string | null
  newest_timestamp: string | null
}

export interface PrivacyAuditListResponse {
  retention_days: number
  summary: PrivacyAuditSummary
  items: PrivacyAuditItem[]
}

export interface ChatSessionSummary {
  id: string
  user_id: string
  title: string
  created_at: string
  updated_at: string
  message_count: number
}

export interface ChatSessionDetail extends ChatSessionSummary {
  messages: ChatMessage[]
}

export type ChatStreamEvent =
  | { type: 'session'; session_id: string; session_title: string; user_message_id: string }
  | { type: 'delta'; text: string }
  | { type: 'tool_start'; call_id: string; name: string; arguments: Record<string, unknown> }
  | {
      type: 'tool_done'
      call_id: string
      name: string
      arguments: Record<string, unknown>
      duration_ms: number
      ok: boolean
      summary: string
    }
  | { type: 'done'; message: ChatMessage; session_title: string }
  | { type: 'error'; message: string }

export interface EncryptedBackupManifest {
  format_version: number
  mode: 'full' | 'config_only'
  created_at: string
  router_source: string
  config_version: number
  rules_version: number
  db_sha256: string
  archive_size_bytes?: number
  counts: {
    users: number
    api_keys: number
    settings: number
    suppression_rules: number
    state_blobs: number
    ai_reports: number
    chat_sessions: number
    privacy_audit: number
    audit_log: number
  }
}

export interface BackupInspectResponse {
  ok: boolean
  manifest: EncryptedBackupManifest
}

export interface BackupRestoreResponse {
  ok: boolean
  relogin_required: boolean
  vector_reloaded: boolean
  manifest: EncryptedBackupManifest
  config_version: number
  rules_version: number
  safety_snapshot: string
}

export interface WatchdogCheckStatus {
  key: string
  label: string
  target: string
  status: 'ok' | 'grace' | 'firing' | 'unarmed' | 'skipped' | string
  severity: 'INFO' | 'WARNING' | 'CRITICAL' | string
  detail: string
  last_seen_at?: string | null
  opened_at?: string | null
  incident_id?: string | null
}

export interface WatchdogIncident {
  id: string
  check_key: string
  target: string
  severity: 'INFO' | 'WARNING' | 'CRITICAL' | string
  status: 'firing' | 'resolved' | string
  title: string
  detail: string
  opened_at: string
  resolved_at: string | null
  downtime_seconds: number | null
  reminder_count: number
  acknowledged_at: string | null
  acknowledged_by: string
}

export interface WatchdogStatusResponse {
  enabled: boolean
  setup_completed: boolean
  last_checked_at: string | null
  checks: WatchdogCheckStatus[]
  active_incidents: WatchdogIncident[]
  incidents: WatchdogIncident[]
  watched_agents: string[]
  config: {
    router_silence_minutes: number
    pipeline_grace_minutes: number
    agent_silence_minutes: number
    reminder_cooldown_minutes: number
    send_recovery: boolean
  }
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const resp = await fetch(url, {
    ...init,
    headers,
    credentials: 'include',
  })
  const text = await resp.text()
  let data: Record<string, unknown> = {}
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>
    } catch {
      data = {}
    }
  }
  if (!resp.ok) {
    const detail = typeof data.detail === 'string' ? data.detail : resp.statusText || 'Request failed'
    throw new ApiError(resp.status, detail)
  }
  return data as T
}

export const api = {
  getBootstrapStatus: () => request<BootstrapStatus>('/api/bootstrap/status'),
  bootstrapAdmin: (body: {
    username: string
    password: string
    email: string
    timezone: string
    theme: 'dark' | 'light' | 'system'
  }) => request<{ user: User }>('/api/auth/bootstrap', { method: 'POST', body: JSON.stringify(body) }),
  login: (body: { username: string; password: string }) =>
    request<{ user: User }>('/api/auth/login', { method: 'POST', body: JSON.stringify(body) }),
  logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  getMe: () => request<{ user: User }>('/api/auth/me'),
  patchMe: (body: Partial<Pick<User, 'email' | 'timezone' | 'theme'>>) =>
    request<{ user: User }>('/api/auth/me', { method: 'PATCH', body: JSON.stringify(body) }),
  changePassword: (body: { current_password: string; new_password: string }) =>
    request<{ ok: boolean }>('/api/auth/me/password', { method: 'POST', body: JSON.stringify(body) }),
  listApiKeys: () => request<{ api_keys: ApiKeyInfo[] }>('/api/auth/api-keys'),
  createApiKey: (name: string) =>
    request<{ api_key: ApiKeyInfo }>('/api/auth/api-keys', { method: 'POST', body: JSON.stringify({ name }) }),
  revokeApiKey: (id: string) => request<{ ok: boolean }>(`/api/auth/api-keys/${id}`, { method: 'DELETE' }),

  listUsers: () => request<{ users: User[] }>('/api/users'),
  createUser: (body: {
    username: string
    password: string
    email: string
    role: 'admin' | 'readonly'
    timezone: string
    theme: 'dark' | 'light' | 'system'
  }) => request<{ user: User }>('/api/users', { method: 'POST', body: JSON.stringify(body) }),
  updateUser: (
    id: string,
    body: Partial<Pick<User, 'email' | 'role' | 'is_active' | 'timezone' | 'theme'>>,
  ) => request<{ user: User }>(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteUser: (id: string) => request<{ ok: boolean }>(`/api/users/${id}`, { method: 'DELETE' }),

  getSettings: () =>
    request<{ config_version: number; settings: Record<string, unknown> }>('/api/settings'),
  updateSettings: (settings: Record<string, unknown>) =>
    request<{ config_version: number; vector_reloaded: boolean; settings: Record<string, unknown> }>(
      '/api/settings',
      { method: 'PUT', body: JSON.stringify({ settings }) },
    ),
  completeWizard: (settings: Record<string, unknown>) =>
    request<{ ok: boolean; config_version: number; vector_reloaded: boolean; settings: Record<string, unknown> }>(
      '/api/wizard/complete',
      { method: 'POST', body: JSON.stringify({ settings }) },
    ),

  getSystemStatus: () =>
    request<{
      config_version: number
      setup_completed: boolean
      router_source: string
      pfsense_double_nat_dmz: boolean
      loki_ready: boolean
      services: ServiceStatusItem[]
      tls: TlsCertificateInfo
    }>('/api/system/status'),
  regenerateTls: () =>
    request<{ ok: boolean; message: string; tls: TlsCertificateInfo }>('/api/system/tls/regenerate', {
      method: 'POST',
    }),
  exportBackup: () => request<Record<string, unknown>>('/api/system/backup/export'),

  getLegacyEnvPreview: () =>
    request<{ available: boolean; source: string; preview: Record<string, unknown> }>(
      '/api/discovery/legacy-env',
    ),
  importLegacyEnv: () =>
    request<{ imported: boolean; imported_keys: string[]; settings: Record<string, unknown> }>(
      '/api/discovery/import-env',
      { method: 'POST' },
    ),
  probeLocalLlm: (custom_url = '') =>
    request<{ endpoints: LocalLlmEndpoint[] }>('/api/discovery/llm/local', {
      method: 'POST',
      body: JSON.stringify({ custom_url }),
    }),
  testLlm: (body: {
    provider: string
    base_url: string
    api_key: string
    model: string
    max_tokens?: number
  }) =>
    request<{ ok: boolean; message: string; models: string[]; warning: string }>(
      '/api/discovery/llm/test',
      { method: 'POST', body: JSON.stringify(body) },
    ),
  verifyTelegram: (bot_token: string) =>
    request<{ ok: boolean; bot_username?: string; message: string }>('/api/discovery/telegram/verify', {
      method: 'POST',
      body: JSON.stringify({ bot_token }),
    }),
  discoverTelegramChatId: (bot_token: string) =>
    request<{ ok: boolean; chat_id: string; chat_label?: string; message: string }>(
      '/api/discovery/telegram/chat-id',
      { method: 'POST', body: JSON.stringify({ bot_token }) },
    ),
  testTelegram: (bot_token: string, chat_id: string) =>
    request<{ ok: boolean; message: string }>('/api/discovery/telegram/test', {
      method: 'POST',
      body: JSON.stringify({ bot_token, chat_id }),
    }),
  testEmail: (body: {
    smtp_host: string
    smtp_port: number
    smtp_security: string
    smtp_username: string
    smtp_password: string
    smtp_verify_tls: boolean
    email_from: string
    email_to: string
    email_subject_prefix?: string
  }) =>
    request<{ ok: boolean; message: string }>('/api/discovery/email/test', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  discoverPfSenseSyslog: (body: {
    lookback_minutes?: number
    check_upstream_fritzbox?: boolean
    upstream_fritzbox_host?: string
  }) =>
    request<PfSenseDiscoveryResult>('/api/discovery/pfsense/syslog', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getDiscoveredPfSenseInterfaces: (hours = 24) =>
    request<PfSenseDiscoveryResult>(`/api/discovery/pfsense/interfaces?hours=${hours}`),
  probeFritzBox: (body: {
    host: string
    port: number
    use_tls: boolean
    username: string
    password: string
  }) =>
    request<{
      ok: boolean
      reachable: boolean
      authenticated: boolean
      router_model?: string
      firmware_version?: string
      upstream_mbps?: number
      downstream_mbps?: number
      host_count?: number
      message: string
    }>('/api/discovery/fritzbox/probe', { method: 'POST', body: JSON.stringify(body) }),
  runSmokeTest: (router_source: string) =>
    request<{ ok: boolean; message: string }>('/api/discovery/smoke-test', {
      method: 'POST',
      body: JSON.stringify({ router_source }),
    }),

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

  updateWhitelists: (body: Partial<GlobalWhitelists>) =>
    request<{
      ok: boolean
      config_version: number
      vector_reloaded: boolean
      whitelists: GlobalWhitelists
    }>('/api/rules/whitelists', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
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

  testChatLlm: (body: {
    provider: string
    base_url: string
    api_key: string
    model: string
    max_tokens: number
  }) =>
    request<{ ok: boolean; message: string; models?: string[]; warning?: string }>(
      '/api/discovery/chat-llm/test',
      { method: 'POST', body: JSON.stringify(body) },
    ),

  getChatConfig: () => request<ChatConfig>('/api/chat/config'),
  getChatObjects: (q = '') =>
    request<{ objects: ChatObjectRef[] }>(
      `/api/chat/objects${q ? `?q=${encodeURIComponent(q)}` : ''}`,
    ),
  listChatSessions: () => request<{ sessions: ChatSessionSummary[] }>('/api/chat/sessions'),
  createChatSession: (title = 'New chat') =>
    request<{ session: ChatSessionDetail }>('/api/chat/sessions', {
      method: 'POST',
      body: JSON.stringify({ title }),
    }),
  getChatSession: (sessionId: string) =>
    request<{ session: ChatSessionDetail }>(`/api/chat/sessions/${sessionId}`),
  deleteChatSession: (sessionId: string) =>
    request<{ ok: boolean }>(`/api/chat/sessions/${sessionId}`, { method: 'DELETE' }),
  streamChatMessage: async (
    sessionId: string,
    body: { content: string; attached_objects: ChatObjectRef[] },
    onEvent: (event: ChatStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<void> => {
    const resp = await fetch(`/api/chat/sessions/${sessionId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      credentials: 'include',
      body: JSON.stringify(body),
      signal,
    })

    if (!resp.ok) {
      const errData = await resp.json().catch(() => null)
      const detail =
        (errData && (errData.detail || errData.message)) ||
        `HTTP ${resp.status} ${resp.statusText}`
      throw new ApiError(resp.status, String(detail))
    }

    if (!resp.body) {
      throw new ApiError(500, 'Empty streaming response from chat server')
    }

    const reader = resp.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''

    const flushFrame = (frame: string) => {
      let eventType = 'message'
      const dataLines: string[] = []
      for (const rawLine of frame.split('\n')) {
        const line = rawLine.replace(/\r$/, '')
        if (line.startsWith('event:')) {
          eventType = line.slice(6).trim()
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim())
        }
      }
      if (dataLines.length === 0) return
      try {
        const parsed = JSON.parse(dataLines.join('\n')) as Record<string, unknown>
        onEvent({ type: eventType, ...parsed } as ChatStreamEvent)
      } catch {
        // Ignore malformed SSE keepalive/partial frames
      }
    }

    while (true) {
      const { value, done } = await reader.read()
      if (value) {
        buffer += decoder.decode(value, { stream: true })
        let boundary = buffer.indexOf('\n\n')
        while (boundary !== -1) {
          const frame = buffer.slice(0, boundary)
          buffer = buffer.slice(boundary + 2)
          if (frame.trim()) flushFrame(frame)
          boundary = buffer.indexOf('\n\n')
        }
      }
      if (done) break
    }
    if (buffer.trim()) {
      flushFrame(buffer)
    }
  },

  listPrivacyAudit: (params?: {
    limit?: number
    offset?: number
    source?: string
    privacy_status?: string
  }) => {
    const q = new URLSearchParams()
    if (params?.limit) q.set('limit', String(params.limit))
    if (params?.offset) q.set('offset', String(params.offset))
    if (params?.source) q.set('source', params.source)
    if (params?.privacy_status) q.set('privacy_status', params.privacy_status)
    const qs = q.toString()
    return request<PrivacyAuditListResponse>(`/api/privacy-audit${qs ? `?${qs}` : ''}`)
  },
  getPrivacyAuditDetail: (auditId: string) =>
    request<{ item: PrivacyAuditDetail }>(`/api/privacy-audit/${encodeURIComponent(auditId)}`),
  prunePrivacyAudit: () =>
    request<{ ok: boolean; retention_days: number; deleted: number }>('/api/privacy-audit/prune', {
      method: 'POST',
    }),
  getPrivacyAuditExportUrl: (params: {
    format: 'json' | 'csv'
    source?: string
    privacy_status?: string
  }) => {
    const q = new URLSearchParams({ format: params.format })
    if (params.source) q.set('source', params.source)
    if (params.privacy_status) q.set('privacy_status', params.privacy_status)
    return `/api/privacy-audit/export?${q.toString()}`
  },

  downloadEncryptedBackup: async (body: {
    passphrase: string
    mode: 'full' | 'config_only'
  }): Promise<{ blob: Blob; filename: string }> => {
    const resp = await fetch('/api/system/backup/encrypted/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify(body),
    })
    if (!resp.ok) {
      const errData = (await resp.json().catch(() => null)) as Record<string, unknown> | null
      const detail =
        (errData && (errData.detail || errData.message)) ||
        `HTTP ${resp.status} ${resp.statusText}`
      throw new ApiError(resp.status, String(detail))
    }
    const disposition = resp.headers.get('content-disposition') || ''
    const match = /filename="?([^";]+)"?/i.exec(disposition)
    const filename = match?.[1] || `xsensemon-backup-${body.mode}.xsb`
    const blob = await resp.blob()
    return { blob, filename }
  },

  inspectEncryptedBackup: (file: File, passphrase: string, bootstrap = false) => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('passphrase', passphrase)
    return request<BackupInspectResponse>(
      bootstrap ? '/api/bootstrap/backup/inspect' : '/api/system/backup/encrypted/inspect',
      { method: 'POST', body: fd },
    )
  },

  restoreEncryptedBackup: (file: File, passphrase: string, bootstrap = false) => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('passphrase', passphrase)
    return request<BackupRestoreResponse>(
      bootstrap ? '/api/bootstrap/backup/restore' : '/api/system/backup/encrypted/restore',
      { method: 'POST', body: fd },
    )
  },

  getWatchdogStatus: () => request<WatchdogStatusResponse>('/api/watchdog/status'),
  runWatchdogCheck: () =>
    request<WatchdogStatusResponse>('/api/watchdog/check', { method: 'POST' }),
  ackWatchdogIncident: (incidentId: string) =>
    request<{ ok: boolean; incident_id: string }>(
      `/api/watchdog/incidents/${encodeURIComponent(incidentId)}/ack`,
      { method: 'POST' },
    ),
  setWatchdogAgent: (host: string, watched: boolean) =>
    request<{ ok: boolean; host: string; watched: boolean; watched_agents: string[] }>(
      `/api/watchdog/agents/${encodeURIComponent(host)}`,
      {
        method: 'PUT',
        body: JSON.stringify({ watched }),
      },
    ),
}
