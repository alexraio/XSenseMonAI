import { ApiError, request } from './client'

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

export const chatAndPrivacyApi = {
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
}
