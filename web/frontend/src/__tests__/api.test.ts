import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, api, type ChatStreamEvent } from '@/lib/api'

describe('api client', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('sends credentials=include on getSettings and returns parsed JSON', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          config_version: 3,
          settings: { router_source: 'pfsense' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    vi.stubGlobal('fetch', mockFetch)

    const res = await api.getSettings()
    expect(res.config_version).toBe(3)
    expect(res.settings.router_source).toBe('pfsense')

    expect(mockFetch).toHaveBeenCalledTimes(1)
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/settings')
    expect(init.credentials).toBe('include')
  })

  it('sets Content-Type application/json and wraps settings payload on updateSettings', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          config_version: 4,
          vector_reloaded: true,
          settings: { monitoring_mode: 'steady' },
        }),
        { status: 200 },
      ),
    )
    vi.stubGlobal('fetch', mockFetch)

    const res = await api.updateSettings({ monitoring_mode: 'steady' })
    expect(res.config_version).toBe(4)

    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/settings')
    expect(init.method).toBe('PUT')
    const headers = new Headers(init.headers)
    expect(headers.get('Content-Type')).toBe('application/json')
    expect(init.body).toBe(JSON.stringify({ settings: { monitoring_mode: 'steady' } }))
  })

  it('does not force Content-Type application/json for FormData uploads', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          ok: true,
          manifest: {
            format: 'xsb1',
            mode: 'full',
            created_at: '2026-12-18T10:00:00Z',
            app_version: '1.0',
            schema_version: 1,
            config_version: 2,
            rules_version: 1,
            db_sha256: 'abc',
            tables: {},
          },
          warnings: [],
        }),
        { status: 200 },
      ),
    )
    vi.stubGlobal('fetch', mockFetch)

    const file = new File(['dummy-xsb-bytes'], 'backup.xsb', { type: 'application/octet-stream' })
    await api.inspectEncryptedBackup(file, 'correct-horse-battery-staple')

    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/system/backup/encrypted/inspect')
    expect(init.body).toBeInstanceOf(FormData)
    const headers = new Headers(init.headers)
    expect(headers.has('Content-Type')).toBe(false)
  })

  it('throws ApiError with server detail or statusText fallback on non-OK response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: 'Invalid setting value' }), {
          status: 422,
          statusText: 'Unprocessable Entity',
        }),
      ),
    )

    await expect(api.getSettings()).rejects.toMatchObject({
      name: 'Error',
      status: 422,
      message: 'Invalid setting value',
    })

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response('<html>502 Bad Gateway</html>', {
          status: 502,
          statusText: 'Bad Gateway',
        }),
      ),
    )

    let caught: unknown
    try {
      await api.getSettings()
    } catch (err) {
      caught = err
    }
    expect(caught).toBeInstanceOf(ApiError)
    expect((caught as ApiError).status).toBe(502)
    expect((caught as ApiError).message).toBe('Bad Gateway')
  })

  it('parses SSE frames split across arbitrary chunks and skips malformed JSON in streamChatMessage', async () => {
    const encoder = new TextEncoder()
    const sseChunks = [
      'event: session\r\ndata: {"session_id":"s1","session_title":"Check",',
      '"user_message_id":"m1"}\n\nevent: delta\ndata: {"text":"Hel',
      'lo"}\n\n: keepalive\n\nevent: delta\ndata: {not-valid-json}\n\n',
      'event: delta\ndata: {"text":\ndata: " world"}\n\nevent: done\ndata: {"session_title":"Check","message":{"id":"m2","session_id":"s1","role":"assistant","content":"Hello world","tool_calls":[],"attached_objects":[],"model_used":"MiniMax-M2.5","created_at":"2026-12-18T12:00:00Z"}}',
    ]

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of sseChunks) {
          controller.enqueue(encoder.encode(chunk))
        }
        controller.close()
      },
    })

    const mockFetch = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    )
    vi.stubGlobal('fetch', mockFetch)

    const events: ChatStreamEvent[] = []
    await api.streamChatMessage(
      's1',
      { content: 'Analyze 203.0.113.5', attached_objects: [] },
      (ev) => events.push(ev),
    )

    expect(mockFetch).toHaveBeenCalledTimes(1)
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/chat/sessions/s1/messages')
    expect(init.credentials).toBe('include')

    expect(events).toHaveLength(4)
    expect(events[0]).toMatchObject({ type: 'session', session_id: 's1', user_message_id: 'm1' })
    expect(events[1]).toMatchObject({ type: 'delta', text: 'Hello' })
    expect(events[2]).toMatchObject({ type: 'delta', text: ' world' })
    expect(events[3]).toMatchObject({ type: 'done', session_title: 'Check' })
  })

  it('throws ApiError on HTTP error or empty body in streamChatMessage', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: 'Rate limit exceeded' }), {
          status: 429,
          statusText: 'Too Many Requests',
        }),
      ),
    )

    await expect(
      api.streamChatMessage('s1', { content: 'hi', attached_objects: [] }, () => undefined),
    ).rejects.toMatchObject({ status: 429, message: 'Rate limit exceeded' })

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce({
        ok: true,
        status: 200,
        statusText: 'OK',
        body: null,
      } as unknown as Response),
    )

    await expect(
      api.streamChatMessage('s1', { content: 'hi', attached_objects: [] }, () => undefined),
    ).rejects.toMatchObject({ status: 500, message: 'Empty streaming response from chat server' })
  })

  it('handles Content-Disposition filename, fallback filename, and errors in downloadEncryptedBackup', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response(new Blob(['encrypted-xsb']), {
          status: 200,
          headers: {
            'Content-Disposition': 'attachment; filename="custom.xsb"',
          },
        }),
      ),
    )

    const withHeader = await api.downloadEncryptedBackup({
      passphrase: 'correct-horse-battery-staple',
      mode: 'full',
    })
    expect(withHeader.filename).toBe('custom.xsb')
    expect(withHeader.blob.size).toBeGreaterThan(0)

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(new Response(new Blob(['cfg-xsb']), { status: 200 })),
    )

    const fallback = await api.downloadEncryptedBackup({
      passphrase: 'correct-horse-battery-staple',
      mode: 'config_only',
    })
    expect(fallback.filename).toBe('xsensemon-backup-config_only.xsb')

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: 'Passphrase too short' }), {
          status: 400,
          statusText: 'Bad Request',
        }),
      ),
    )

    await expect(
      api.downloadEncryptedBackup({ passphrase: 'short', mode: 'full' }),
    ).rejects.toMatchObject({ status: 400, message: 'Passphrase too short' })
  })

  it('builds query strings and FormData endpoints consistently across security, privacy, and backup helpers', async () => {
    const mockFetch = vi.fn().mockImplementation(() =>
      Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 })),
    )
    vi.stubGlobal('fetch', mockFetch)

    await api.listReports({ severity: 'CRITICAL', unread_only: true, limit: 25 })
    expect(mockFetch.mock.calls[0][0]).toBe(
      '/api/reports?severity=CRITICAL&unread_only=true&limit=25',
    )

    await api.queryEvents({
      source: 'pfsense',
      tier: 'tier1',
      search: '203.0.113.5',
      minutes: 60,
      limit: 50,
    })
    expect(mockFetch.mock.calls[1][0]).toBe(
      '/api/network/events?source=pfsense&tier=tier1&search=203.0.113.5&minutes=60&limit=50',
    )

    await api.listPrivacyAudit()
    expect(mockFetch.mock.calls[2][0]).toBe('/api/privacy-audit')

    await api.listPrivacyAudit({
      limit: 20,
      offset: 10,
      source: 'xsensebot',
      privacy_status: 'anonymized',
    })
    expect(mockFetch.mock.calls[3][0]).toBe(
      '/api/privacy-audit?limit=20&offset=10&source=xsensebot&privacy_status=anonymized',
    )

    expect(
      api.getPrivacyAuditExportUrl({
        format: 'csv',
        source: 'analyzer',
        privacy_status: 'anonymized',
      }),
    ).toBe('/api/privacy-audit/export?format=csv&source=analyzer&privacy_status=anonymized')

    expect(api.getRulesExportUrl('flow')).toBe('/api/rules/export?rule_type=flow')

    const file = new File(['xsb-bytes'], 'dr.xsb', { type: 'application/octet-stream' })
    await api.restoreEncryptedBackup(file, 'correct-horse-battery-staple', true)
    const [restoreUrl, restoreInit] = mockFetch.mock.calls[4] as [string, RequestInit]
    expect(restoreUrl).toBe('/api/bootstrap/backup/restore')
    expect(restoreInit.method).toBe('POST')
    expect(restoreInit.body).toBeInstanceOf(FormData)
  })
})
