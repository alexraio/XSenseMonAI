import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ToastProvider } from '@/components/ui/Primitives'
import { ThemeProvider } from '@/lib/theme'
import { SettingsPage } from '@/pages/SettingsPage'

const mocks = vi.hoisted(() => ({
  getSettings: vi.fn(),
  updateSettings: vi.fn(),
  getSystemStatus: vi.fn(),
  getDiscoveredPfSenseInterfaces: vi.fn(),
  listReports: vi.fn(),
  getWatchdogStatus: vi.fn(),
  listPrivacyAudit: vi.fn(),
  refreshAuth: vi.fn(),
}))

vi.mock('@/lib/auth', () => ({
  useAuth: () => ({
    loading: false,
    bootstrap: { needs_bootstrap: false, setup_completed: true, has_legacy_env: false },
    user: {
      id: 'u1',
      username: 'admin',
      email: 'admin@example.com',
      role: 'admin' as const,
      is_active: true,
      timezone: 'UTC',
      theme: 'dark' as const,
    },
    refresh: mocks.refreshAuth,
    setUser: vi.fn(),
    logout: vi.fn(),
  }),
}))

vi.mock('@/lib/api', () => ({
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
  api: {
    getSettings: mocks.getSettings,
    updateSettings: mocks.updateSettings,
    getSystemStatus: mocks.getSystemStatus,
    getDiscoveredPfSenseInterfaces: mocks.getDiscoveredPfSenseInterfaces,
    listReports: mocks.listReports,
    getWatchdogStatus: mocks.getWatchdogStatus,
    listPrivacyAudit: mocks.listPrivacyAudit,
  },
}))

function renderSettingsPage() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  })
  return render(
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/settings']}>
            <SettingsPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

const SAMPLE_SETTINGS: Record<string, unknown> = {
  router_source: 'pfsense',
  pfsense_double_nat_dmz: false,
  pfsense_dmz_subnet: '192.168.178.0/24',
  pfsense_wan_interfaces: 'wan,igb0',
  pfsense_interface_context: 'igb0:LAN:192.168.1.0/24',
  pfsense_gateway_ips: '192.168.1.1',
  llm_provider: 'anthropic',
  anthropic_base_url: 'https://api.minimax.io/anthropic',
  anthropic_model: 'MiniMax-M2.5',
  anthropic_api_key: '****1234',
  has_anthropic_api_key: true,
  llm_base_url: '',
  llm_model: '',
  llm_api_key: '',
  has_llm_api_key: false,
  llm_max_tokens: 2500,
  llm_reasoning_effort: '',
  ai_report_language: 'Italian',
  llm_anonymize_cloud_data: true,
  telegram_enabled: false,
  telegram_bot_token: '',
  has_telegram_bot_token: false,
  telegram_chat_id: '',
  email_enabled: false,
  smtp_host: '',
  smtp_port: 587,
  smtp_security: 'starttls',
  smtp_username: '',
  smtp_password: '',
  has_smtp_password: false,
  smtp_verify_tls: true,
  email_from: '',
  email_to: '',
  email_subject_prefix: '[XSenseMon]',
  email_min_severity: 'WARNING',
  email_enable_raw_fallback: true,
  monitoring_mode: 'auto',
  onboarding_duration_hours: 48,
  analysis_interval_minutes: 15,
  whitelist_outbound_ports: '53,80,443',
  whitelist_external_ips: '198.51.100.10',
  whitelist_internal_ips: '',
  privacy_audit_retention_days: 90,
}

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mocks.getSettings.mockResolvedValue({ config_version: 2, settings: { ...SAMPLE_SETTINGS } })
    mocks.updateSettings.mockImplementation(async (payload: Record<string, unknown>) => ({
      config_version: 3,
      vector_reloaded: true,
      settings: { ...SAMPLE_SETTINGS, ...payload },
    }))
    mocks.getSystemStatus.mockResolvedValue({
      config_version: 2,
      setup_completed: true,
      router_source: 'pfsense',
      pfsense_double_nat_dmz: false,
      loki_ready: true,
      services: [
        {
          service: 'analyzer',
          status: 'ok',
          applied_config_version: 2,
          in_sync: true,
          detail: 'Running',
          last_heartbeat: '2026-12-18T10:00:00Z',
        },
      ],
      tls: {
        exists: true,
        san_hosts: ['localhost'],
        expires_at: '2027-12-18T10:00:00Z',
        fingerprint_sha256: 'deadbeef',
      },
    })
    mocks.getDiscoveredPfSenseInterfaces.mockResolvedValue({
      loki_ready: true,
      hours: 24,
      interfaces: [],
    })
    mocks.listReports.mockResolvedValue({
      reports: [],
      unread_count: 0,
      email_configured: false,
      email_default_recipients: '',
    })
    mocks.getWatchdogStatus.mockResolvedValue({
      enabled: true,
      active_incidents: [],
      incidents: [],
      checks: [],
      watched_agents: [],
      config: {
        router_silence_minutes: 30,
        pipeline_grace_minutes: 10,
        agent_silence_minutes: 30,
        reminder_cooldown_minutes: 60,
        send_recovery: true,
      },
    })
    mocks.listPrivacyAudit.mockResolvedValue({
      items: [],
      total: 0,
      retention_days: 90,
      summary: { total: 0, anonymized: 0, unmasked: 0, local: 0, total_masked_entities: 0 },
    })
  })

  it('loads settings and strips has_* flags when saving', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    const saveButtons = screen.getAllByRole('button', { name: 'Save' })
    await user.click(saveButtons[0])

    await waitFor(() => expect(mocks.updateSettings).toHaveBeenCalledTimes(1))
    const sentPayload = mocks.updateSettings.mock.calls[0][0] as Record<string, unknown>
    expect(sentPayload.router_source).toBe('pfsense')
    expect(sentPayload.pfsense_wan_interfaces).toBe('wan,igb0')
    expect(Object.keys(sentPayload).some((k) => k.startsWith('has_'))).toBe(false)
  })

  it('switches sections cleanly across AI Engine, Notifications, and Detection', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')

    await user.click(screen.getAllByRole('button', { name: 'AI Engine' })[0])
    expect(await screen.findByText('AI Analysis Engine')).toBeInTheDocument()

    await user.click(screen.getAllByRole('button', { name: 'Notifications' })[0])
    expect(await screen.findByText(/Telegram Bot Token/i)).toBeInTheDocument()

    await user.click(screen.getAllByRole('button', { name: 'Detection & Lifecycle' })[0])
    expect(await screen.findByText('Detection Thresholds & Lifecycle')).toBeInTheDocument()
    expect(screen.getAllByText(/Whitelisted Outbound Ports/i).length).toBeGreaterThan(0)
  })

  it('submits trimmed secret update and clear_<key>=true when submitted blank', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'AI Engine' })[0])
    await screen.findByText('AI Analysis Engine')

    // Set a new secret value
    await user.click(screen.getByRole('button', { name: 'Change...' }))
    const secretInput = await screen.findByPlaceholderText('Enter new secret value')
    await user.type(secretInput, '  sk-test-token-value  ')
    const modalSaveButtons = screen.getAllByRole('button', { name: 'Save' })
    await user.click(modalSaveButtons[modalSaveButtons.length - 1])

    await waitFor(() => expect(mocks.updateSettings).toHaveBeenCalledTimes(1))
    expect(mocks.updateSettings).toHaveBeenNthCalledWith(1, {
      anthropic_api_key: 'sk-test-token-value',
    })

    // Clear the secret by saving blank
    await user.click(screen.getByRole('button', { name: 'Change...' }))
    await screen.findByPlaceholderText('Enter new secret value')
    const saveButtonsAfter = screen.getAllByRole('button', { name: 'Save' })
    await user.click(saveButtonsAfter[saveButtonsAfter.length - 1])

    await waitFor(() => expect(mocks.updateSettings).toHaveBeenCalledTimes(2))
    expect(mocks.updateSettings).toHaveBeenNthCalledWith(2, {
      clear_anthropic_api_key: true,
    })
  })
})
