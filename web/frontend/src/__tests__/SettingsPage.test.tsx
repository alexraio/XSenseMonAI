import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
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
  testLlm: vi.fn(),
  testChatLlm: vi.fn(),
  testTelegram: vi.fn(),
  discoverTelegramChatId: vi.fn(),
  testEmail: vi.fn(),
  getPrivacyAuditExportUrl: vi.fn(),
  prunePrivacyAudit: vi.fn(),
  runWatchdogCheck: vi.fn(),
  ackWatchdogIncident: vi.fn(),
  regenerateTls: vi.fn(),
  exportBackup: vi.fn(),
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
    testLlm: mocks.testLlm,
    testChatLlm: mocks.testChatLlm,
    testTelegram: mocks.testTelegram,
    discoverTelegramChatId: mocks.discoverTelegramChatId,
    testEmail: mocks.testEmail,
    getPrivacyAuditExportUrl: mocks.getPrivacyAuditExportUrl,
    prunePrivacyAudit: mocks.prunePrivacyAudit,
    runWatchdogCheck: mocks.runWatchdogCheck,
    ackWatchdogIncident: mocks.ackWatchdogIncident,
    regenerateTls: mocks.regenerateTls,
    exportBackup: mocks.exportBackup,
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
  chat_enabled: true,
  chat_allow_readonly: false,
  chat_use_custom_llm: false,
  chat_llm_provider: 'anthropic',
  chat_llm_base_url: '',
  chat_llm_model: '',
  chat_llm_api_key: '',
  has_chat_llm_api_key: false,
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
  watchdog_enabled: true,
  watchdog_router_silence_minutes: 30,
  watchdog_pipeline_grace_minutes: 5,
  watchdog_agent_silence_minutes: 30,
  watchdog_reminder_cooldown_minutes: 360,
  watchdog_send_recovery: true,
  web_https_enabled: true,
  web_public_host: '',
  endpoint_ingest_token: '',
  has_endpoint_ingest_token: false,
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
        subject: 'CN=xsensemon',
        not_after: '2027-12-18T10:00:00Z',
        sans: ['localhost'],
        fingerprint_sha256: 'deadbeef',
      },
    })
    mocks.getDiscoveredPfSenseInterfaces.mockResolvedValue({
      loki_ready: true,
      hours: 24,
      unconfigured_count: 0,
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
      summary: {
        total_calls: 0,
        cloud_calls: 0,
        cloud_anonymized: 0,
        cloud_unmasked: 0,
        local_calls: 0,
        cloud_anonymized_pct: 100,
        total_entities_masked: 0,
        by_source: {},
        by_entity_category: {},
        oldest_timestamp: null,
        newest_timestamp: null,
      },
    })
    mocks.testLlm.mockResolvedValue({ ok: true, message: 'LLM connected', models: [], warning: '' })
    mocks.testChatLlm.mockResolvedValue({ ok: true, message: 'Assistant LLM connected' })
    mocks.testTelegram.mockResolvedValue({ ok: true, message: 'Telegram test sent' })
    mocks.discoverTelegramChatId.mockResolvedValue({
      ok: true,
      chat_id: '123456789',
      message: 'Detected chat ID 123456789',
    })
    mocks.testEmail.mockResolvedValue({ ok: true, message: 'SMTP test email sent' })
    mocks.getPrivacyAuditExportUrl.mockImplementation(
      ({ format }: { format: 'json' | 'csv' }) => `/api/privacy-audit/export?format=${format}`,
    )
    mocks.prunePrivacyAudit.mockResolvedValue({ ok: true, retention_days: 90, deleted: 4 })
    mocks.runWatchdogCheck.mockResolvedValue({
      enabled: true,
      active_incidents: [],
      incidents: [],
      checks: [],
      watched_agents: [],
      config: {
        router_silence_minutes: 30,
        pipeline_grace_minutes: 5,
        agent_silence_minutes: 30,
        reminder_cooldown_minutes: 360,
        send_recovery: true,
      },
    })
    mocks.ackWatchdogIncident.mockResolvedValue({ ok: true, incident_id: 'inc-1' })
    mocks.regenerateTls.mockResolvedValue({
      ok: true,
      message: 'TLS certificate regenerated',
      tls: { exists: true, subject: 'CN=xsensemon', sans: ['localhost'] },
    })
    mocks.exportBackup.mockResolvedValue({ version: 1 })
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

  it('Router section approves discovered interfaces and switches to FRITZ!Box fields', async () => {
    const user = userEvent.setup()
    mocks.getDiscoveredPfSenseInterfaces.mockResolvedValue({
      loki_ready: true,
      hours: 24,
      unconfigured_count: 1,
      interfaces: [
        {
          interface: 'igb1',
          event_count: 42,
          distinct_hosts: 3,
          suggested_role: 'OPT1',
          suggested_cidr: '192.168.10.0/24',
          cidr_confidence: 'dhcp',
          already_configured: false,
        },
      ],
    })
    renderSettingsPage()

    const routerLabels = await screen.findAllByText(/Router & Network \(1 new\)/i)
    expect(routerLabels.length).toBeGreaterThan(0)
    await user.click(screen.getByRole('button', { name: 'Add' }))

    await waitFor(() => expect(mocks.updateSettings).toHaveBeenCalledTimes(1))
    expect(mocks.updateSettings).toHaveBeenCalledWith({
      pfsense_interface_context: 'igb0:LAN:192.168.1.0/24,igb1:OPT1:192.168.10.0/24',
    })

    const dmzRow = screen
      .getByText('Upstream FRITZ!Box / Router DMZ (Double-NAT)')
      .closest('.grid') as HTMLElement
    await user.click(within(dmzRow).getByRole('switch'))
    expect(await screen.findByText('DMZ / Upstream Subnet')).toBeInTheDocument()
  })

  it('Router section renders FRITZ!Box fields when router_source is fritzbox', async () => {
    mocks.getSettings.mockResolvedValue({
      config_version: 2,
      settings: { ...SAMPLE_SETTINGS, router_source: 'fritzbox', has_fritzbox_password: true, fritzbox_password: '****' },
    })
    renderSettingsPage()

    expect(await screen.findByText('FRITZ!Box Host')).toBeInTheDocument()
    expect(screen.getByText('FRITZ!Box Username')).toBeInTheDocument()
    expect(screen.getByText('Poll Interval (seconds)')).toBeInTheDocument()
  })

  it('AI Engine section tests Analyzer LLM, resets badge, and tests custom Assistant LLM', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'AI Engine' })[0])
    await screen.findByText('AI Analysis Engine')

    await user.click(screen.getByRole('button', { name: 'Test LLM Connection' }))
    expect(await screen.findByText('LLM connected')).toBeInTheDocument()
    expect(mocks.testLlm).toHaveBeenCalledWith({
      provider: 'anthropic',
      base_url: 'https://api.minimax.io/anthropic',
      api_key: '',
      model: 'MiniMax-M2.5',
      max_tokens: 2500,
    })

    await user.click(screen.getByRole('button', { name: 'Reset' }))
    expect(screen.queryByText('LLM connected')).not.toBeInTheDocument()

    const customLlmRow = screen
      .getByText('Use Separate LLM Provider for Assistant')
      .closest('.grid') as HTMLElement
    await user.click(within(customLlmRow).getByRole('switch'))
    await user.click(await screen.findByRole('button', { name: 'Test Assistant LLM' }))
    expect(await screen.findByText('Assistant LLM connected')).toBeInTheDocument()
    expect(mocks.testChatLlm).toHaveBeenCalledTimes(1)
  })

  it('Privacy Audit section hides footer Save/Reset and supports retention save and prune', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'Privacy Audit' })[0])
    expect(await screen.findByText('LLM Privacy & Compliance Audit')).toBeInTheDocument()
    await waitFor(() => expect(mocks.listPrivacyAudit).toHaveBeenCalledTimes(1))
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument()

    const retentionInput = screen.getByLabelText('Privacy Audit Retention Days')
    await user.clear(retentionInput)
    await user.type(retentionInput, '30')
    await user.click(screen.getByRole('button', { name: 'Save Retention' }))
    await waitFor(() =>
      expect(mocks.updateSettings).toHaveBeenCalledWith({ privacy_audit_retention_days: 30 }),
    )

    await user.click(screen.getByRole('button', { name: 'Prune Expired' }))
    await waitFor(() => expect(mocks.prunePrivacyAudit).toHaveBeenCalledTimes(1))
  })

  it('Notifications section applies SMTP presets, tests email, and auto-detects Telegram chat ID', async () => {
    const user = userEvent.setup()
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'Notifications' })[0])
    await screen.findByText('Telegram Bot')

    await user.click(screen.getByRole('button', { name: 'Gmail' }))
    expect(screen.getByText(/Requires a Google App Password/i)).toBeInTheDocument()
    expect(screen.getByPlaceholderText('smtp.example.com')).toHaveValue('smtp.gmail.com')

    await user.click(screen.getByRole('button', { name: 'Send Test Email' }))
    expect(await screen.findByText('SMTP test email sent')).toBeInTheDocument()
    expect(mocks.testEmail).toHaveBeenCalledWith(
      expect.objectContaining({
        smtp_host: 'smtp.gmail.com',
        smtp_port: 587,
        smtp_security: 'starttls',
      }),
    )

    await user.click(screen.getByRole('button', { name: 'Auto-Detect' }))
    expect(await screen.findByText('Detected chat ID 123456789')).toBeInTheDocument()
    expect(screen.getByDisplayValue('123456789')).toBeInTheDocument()
  })

  it('Detection section shows and clears legacy whitelist_internal_ips before saving', async () => {
    const user = userEvent.setup()
    mocks.getSettings.mockResolvedValue({
      config_version: 2,
      settings: { ...SAMPLE_SETTINGS, whitelist_internal_ips: '192.168.1.50' },
    })
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'Detection & Lifecycle' })[0])
    expect(await screen.findByText('Legacy Internal IP Whitelist')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.queryByText('Legacy Internal IP Whitelist')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(mocks.updateSettings).toHaveBeenCalledTimes(1))
    expect(mocks.updateSettings).toHaveBeenCalledWith(
      expect.objectContaining({ whitelist_internal_ips: '' }),
    )
  })

  it('System section loads Watchdog status, runs check, acknowledges incidents, and regenerates TLS', async () => {
    const user = userEvent.setup()
    mocks.getWatchdogStatus.mockResolvedValue({
      enabled: true,
      active_incidents: [
        {
          id: 'inc-1',
          check_key: 'router_silence',
          target: 'pfsense',
          severity: 'CRITICAL',
          status: 'firing',
          title: 'Router silent',
          detail: 'No logs for 35m',
          opened_at: '2026-12-18T10:00:00Z',
          resolved_at: null,
          downtime_seconds: null,
          acknowledged_at: null,
          acknowledged_by: null,
        },
      ],
      incidents: [
        {
          id: 'inc-1',
          check_key: 'router_silence',
          target: 'pfsense',
          severity: 'CRITICAL',
          status: 'firing',
          title: 'Router silent',
          detail: 'No logs for 35m',
          opened_at: '2026-12-18T10:00:00Z',
          resolved_at: null,
          downtime_seconds: null,
          acknowledged_at: null,
          acknowledged_by: null,
        },
      ],
      checks: [],
      watched_agents: ['nas-1'],
      config: {
        router_silence_minutes: 30,
        pipeline_grace_minutes: 5,
        agent_silence_minutes: 30,
        reminder_cooldown_minutes: 360,
        send_recovery: true,
      },
    })
    renderSettingsPage()

    await screen.findByText('Router & Network Topology')
    await user.click(screen.getAllByRole('button', { name: 'System & TLS' })[0])
    expect(await screen.findByText('System, Security & TLS')).toBeInTheDocument()
    expect(await screen.findByText('CN=xsensemon')).toBeInTheDocument()
    expect(await screen.findByText('No logs for 35m')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Ack' }))
    await waitFor(() => expect(mocks.ackWatchdogIncident).toHaveBeenCalledWith('inc-1'))

    await user.click(screen.getByRole('button', { name: 'Run Check Now' }))
    await waitFor(() => expect(mocks.runWatchdogCheck).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: 'Regenerate Cert' }))
    await waitFor(() => expect(mocks.regenerateTls).toHaveBeenCalledTimes(1))
  })
})
