import { request } from './client'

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

export const discoveryApi = {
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
}
