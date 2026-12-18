import { ApiError, request } from './client'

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

export const systemApi = {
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
