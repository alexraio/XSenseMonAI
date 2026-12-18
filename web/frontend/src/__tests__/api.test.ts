import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, api } from '@/lib/api'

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
})
