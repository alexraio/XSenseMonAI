import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ToastProvider } from '@/components/ui/Primitives'
import { ThemeProvider } from '@/lib/theme'
import { WizardPage } from '@/pages/WizardPage'

const mocks = vi.hoisted(() => ({
  getSettings: vi.fn(),
  completeWizard: vi.fn(),
  getSystemStatus: vi.fn(),
  listReports: vi.fn(),
  importLegacyEnv: vi.fn(),
  discoverPfSenseSyslog: vi.fn(),
  probeFritzBox: vi.fn(),
  probeLocalLlm: vi.fn(),
  testLlm: vi.fn(),
  verifyTelegram: vi.fn(),
  discoverTelegramChatId: vi.fn(),
  testTelegram: vi.fn(),
  testEmail: vi.fn(),
  runSmokeTest: vi.fn(),
  refreshAuth: vi.fn(),
  bootstrapState: {
    needs_bootstrap: false,
    setup_completed: false,
    has_legacy_env: false,
    https_enabled: false,
  },
}))

vi.mock('@/lib/auth', () => ({
  useAuth: () => ({
    loading: false,
    bootstrap: mocks.bootstrapState,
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
    completeWizard: mocks.completeWizard,
    getSystemStatus: mocks.getSystemStatus,
    listReports: mocks.listReports,
    importLegacyEnv: mocks.importLegacyEnv,
    discoverPfSenseSyslog: mocks.discoverPfSenseSyslog,
    probeFritzBox: mocks.probeFritzBox,
    probeLocalLlm: mocks.probeLocalLlm,
    testLlm: mocks.testLlm,
    verifyTelegram: mocks.verifyTelegram,
    discoverTelegramChatId: mocks.discoverTelegramChatId,
    testTelegram: mocks.testTelegram,
    testEmail: mocks.testEmail,
    runSmokeTest: mocks.runSmokeTest,
  },
}))

function renderWizardPage() {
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
          <MemoryRouter initialEntries={['/wizard']}>
            <WizardPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

describe('WizardPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mocks.bootstrapState.needs_bootstrap = false
    mocks.bootstrapState.setup_completed = false
    mocks.bootstrapState.has_legacy_env = false
    mocks.bootstrapState.https_enabled = false
    mocks.getSettings.mockResolvedValue({
      config_version: 1,
      settings: {
        router_source: 'pfsense',
        pfsense_double_nat_dmz: false,
        pfsense_dmz_subnet: '192.168.178.0/24',
        pfsense_wan_interfaces: 'wan,igb0',
        pfsense_interface_context: 'igb0:LAN:192.168.1.0/24',
        pfsense_gateway_ips: '192.168.1.1',
        llm_provider: 'anthropic',
        anthropic_base_url: 'https://api.minimax.io/anthropic',
        anthropic_model: 'MiniMax-M2.5',
        llm_max_tokens: 3200,
        ai_report_language: 'English',
        llm_anonymize_cloud_data: true,
        telegram_enabled: false,
        email_enabled: false,
        smtp_port: 587,
        fritzbox_port: 49443,
      },
    })
    mocks.completeWizard.mockResolvedValue({
      ok: true,
      config_version: 2,
      vector_reloaded: true,
      settings: {},
    })
    mocks.getSystemStatus.mockResolvedValue({
      config_version: 2,
      setup_completed: true,
      router_source: 'pfsense',
      pfsense_double_nat_dmz: false,
      loki_ready: true,
      services: [],
      tls: {
        exists: true,
        san_hosts: ['localhost'],
        expires_at: '2027-12-18T10:00:00Z',
        fingerprint_sha256: 'deadbeef',
      },
    })
    mocks.listReports.mockResolvedValue({
      reports: [],
      unread_count: 0,
      email_configured: false,
      email_default_recipients: '',
    })
    mocks.refreshAuth.mockResolvedValue(undefined)
  })

  it('preloads settings, navigates steps 1 to 5, and applies coerced payload without empty secrets', async () => {
    const user = userEvent.setup()
    renderWizardPage()

    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))
    expect(screen.getByText('1. Host Identity & Access')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next: Router & Network/i }))
    expect(await screen.findByText('2. Primary Router & Topology')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next: AI Engine/i }))
    expect(await screen.findByText('3. AI Analysis Engine (LLM)')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next: Notifications/i }))
    expect(await screen.findByText('4. Notifications (Optional)')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Skip \(Web UI Only\)/i }))
    expect(await screen.findByText('5. Review, Hot-Reload & Verify')).toBeInTheDocument()
    expect(screen.getByText('English')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Apply & Activate Pipeline/i }))

    await waitFor(() => expect(mocks.completeWizard).toHaveBeenCalledTimes(1))
    const payload = mocks.completeWizard.mock.calls[0][0] as Record<string, unknown>
    expect(payload.router_source).toBe('pfsense')
    expect(payload.pfsense_double_nat_dmz).toBe(false)
    expect(payload.pfsense_dmz_subnet).toBe('')
    expect(payload.llm_max_tokens).toBe(3200)
    expect(payload.smtp_port).toBe(587)
    expect(payload.fritzbox_port).toBe(49443)
    expect(payload.ai_report_language).toBe('English')

    for (const secretKey of [
      'anthropic_api_key',
      'llm_api_key',
      'telegram_bot_token',
      'smtp_password',
      'fritzbox_password',
    ]) {
      expect(secretKey in payload).toBe(false)
    }
  })

  it('imports legacy .env settings in Step 1 and hydrates downstream steps', async () => {
    mocks.bootstrapState.has_legacy_env = true
    mocks.importLegacyEnv.mockResolvedValue({
      imported: true,
      imported_keys: ['router_source', 'ai_report_language', 'pfsense_interface_context'],
      settings: {
        router_source: 'pfsense',
        pfsense_double_nat_dmz: true,
        pfsense_dmz_subnet: '192.168.178.0/24',
        pfsense_interface_context: 'igc0:WAN:192.168.178.0/24,igc1:LAN:192.168.10.0/24',
        ai_report_language: 'German',
      },
    })

    const user = userEvent.setup()
    renderWizardPage()

    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))
    await user.click(screen.getByRole('button', { name: /Import \.env Settings/i }))

    expect(
      await screen.findByText('Imported 3 settings from existing .env.'),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Next: Router & Network/i }))
    expect(
      screen.getByDisplayValue('igc0:WAN:192.168.178.0/24,igc1:LAN:192.168.10.0/24'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Double-NAT DMZ active \(FRITZ!Box collector remains in Standby\)/i),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /5\s*Apply & Verify/i }))
    expect(await screen.findByText('German')).toBeInTheDocument()
  })

  it('runs pfSense syslog auto-discovery with Double-NAT DMZ and Docker NAT proxy warning in Step 2', async () => {
    mocks.discoverPfSenseSyslog.mockResolvedValue({
      loki_ready: true,
      events_seen: 42,
      gateway_ips: [],
      docker_nat_host_ignored: '192.168.65.1',
      wan_ip_candidates: ['192.168.178.2'],
      interfaces: [
        {
          interface: 'igc0',
          event_count: 30,
          directions: ['in'],
          actions: ['block'],
          sample_src_ips: ['198.51.100.12'],
          sample_dst_ips: ['192.168.178.2'],
          suggested_role: 'WAN',
          suggested_cidr: '192.168.178.0/24',
          double_nat_suspected: true,
        },
      ],
      suggested_wan_interfaces: ['igc0'],
      suggested_interface_context: 'igc0:WAN:192.168.178.0/24',
      double_nat_detected: true,
      dmz_subnet_guess: '192.168.178.0/24',
      upstream_fritzbox: {
        reachable: true,
        host: '192.168.178.1',
        message: 'Upstream FRITZ!Box reachable at 192.168.178.1 (standby preserved).',
      },
    })

    const user = userEvent.setup()
    renderWizardPage()
    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: /Next: Router & Network/i }))
    await user.click(screen.getByRole('button', { name: /Auto-Discover from Live Syslog/i }))

    await waitFor(() => expect(mocks.discoverPfSenseSyslog).toHaveBeenCalledTimes(1))
    expect(screen.getByText(/Docker Desktop NAT proxy/i)).toBeInTheDocument()
    expect(
      screen.getByText('Upstream FRITZ!Box reachable at 192.168.178.1 (standby preserved).'),
    ).toBeInTheDocument()
    expect(screen.getByText('Discovered Interfaces')).toBeInTheDocument()
    expect(screen.getByText('192.168.178.2')).toBeInTheDocument()
  })

  it('switches to FRITZ!Box standalone mode, toggles TLS port, and probes TR-064 in Step 2', async () => {
    mocks.probeFritzBox.mockResolvedValue({
      ok: true,
      reachable: true,
      authenticated: true,
      message: 'FRITZ!Box 7590 connected via TR-064',
    })

    const user = userEvent.setup()
    renderWizardPage()
    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: /Next: Router & Network/i }))
    await user.click(screen.getByRole('button', { name: /AVM FRITZ!Box \(Standalone\)/i }))

    expect(screen.getByText('TLS enabled (49443)')).toBeInTheDocument()
    await user.click(screen.getByRole('switch', { name: /Use TLS for FRITZ!Box TR-064/i }))
    expect(screen.getByText('Plain HTTP (49000)')).toBeInTheDocument()
    expect(screen.getByDisplayValue('49000')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Probe FRITZ!Box TR-064/i }))
    await waitFor(() =>
      expect(mocks.probeFritzBox).toHaveBeenCalledWith({
        host: '192.168.178.1',
        port: 49000,
        use_tls: false,
        username: 'pfsensemon',
        password: '',
      }),
    )
    expect(await screen.findByText('FRITZ!Box 7590 connected via TR-064')).toBeInTheDocument()
  })

  it('scans local LLMs, updates Cloud Anonymization badge, and tests LLM connection in Step 3', async () => {
    mocks.probeLocalLlm.mockResolvedValue({
      endpoints: [
        {
          provider: 'ollama',
          label: 'Ollama',
          base_url: 'http://host.docker.internal:11434/v1',
          reachable: true,
          models: ['qwen2.5:14b'],
          error: '',
        },
      ],
    })
    mocks.testLlm.mockResolvedValue({
      ok: true,
      message: 'Connected to qwen2.5:14b',
      models: ['qwen2.5:14b'],
      warning: 'Context window under 16k may truncate long batches.',
    })

    const user = userEvent.setup()
    renderWizardPage()
    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: /3\s*AI Engine/i }))
    expect(screen.getByText('Active (Cloud)')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Scan Local Ollama \/ LM Studio/i }))
    await waitFor(() => expect(mocks.probeLocalLlm).toHaveBeenCalledTimes(1))
    await user.click(await screen.findByRole('button', { name: /Use qwen2\.5:14b/i }))

    expect(screen.getByText('Bypassed (Local LLM)')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Test LLM Connection/i }))
    await waitFor(() =>
      expect(mocks.testLlm).toHaveBeenCalledWith({
        provider: 'ollama',
        base_url: 'http://host.docker.internal:11434/v1',
        api_key: '',
        model: 'qwen2.5:14b',
        max_tokens: 3200,
      }),
    )
    expect(await screen.findByText('Connected to qwen2.5:14b')).toBeInTheDocument()
    expect(
      screen.getByText('Context window under 16k may truncate long batches.'),
    ).toBeInTheDocument()
  })

  it('configures and tests Telegram and Email SMTP notifications in Step 4', async () => {
    mocks.verifyTelegram.mockResolvedValue({ ok: true, message: 'Bot @xsensemon_bot verified' })
    mocks.discoverTelegramChatId.mockResolvedValue({
      ok: true,
      chat_id: '123456789',
      message: 'Detected chat ID 123456789',
    })
    mocks.testTelegram.mockResolvedValue({ ok: true, message: 'Telegram test message sent' })
    mocks.testEmail.mockResolvedValue({ ok: true, message: 'SMTP test email delivered' })

    const user = userEvent.setup()
    renderWizardPage()
    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: /4\s*Notifications/i }))
    expect(screen.getByRole('button', { name: /Skip \(Web UI Only\)/i })).toBeInTheDocument()

    await user.click(screen.getByRole('switch', { name: /Enable Telegram Alerts/i }))
    await user.type(screen.getByPlaceholderText('123456789:AAF...'), '123456789:AAFTESTTOKEN')
    await user.click(screen.getByRole('button', { name: /Verify Bot/i }))
    expect(await screen.findByText('Bot @xsensemon_bot verified')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Auto-Detect/i }))
    expect(await screen.findByDisplayValue('123456789')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Send Test Message/i }))
    expect(await screen.findByText('Telegram test message sent')).toBeInTheDocument()

    await user.click(screen.getByRole('switch', { name: /Enable Email Alerts/i }))
    expect(screen.getByRole('button', { name: /Next: Review & Apply/i })).toBeInTheDocument()

    await user.type(screen.getByPlaceholderText('smtp.example.com'), 'mail.example.com')
    await user.type(screen.getAllByPlaceholderText('alerts@example.com')[1], 'noreply@example.com')
    await user.type(screen.getByPlaceholderText('admin@example.com'), 'secops@example.com')
    await user.click(screen.getByRole('button', { name: /Send Test Email/i }))

    await waitFor(() =>
      expect(mocks.testEmail).toHaveBeenCalledWith(
        expect.objectContaining({
          smtp_host: 'mail.example.com',
          smtp_port: 587,
          smtp_security: 'starttls',
          email_from: 'noreply@example.com',
          email_to: 'secops@example.com',
        }),
      ),
    )
    expect(await screen.findByText('SMTP test email delivered')).toBeInTheDocument()
  })

  it('runs smoke test and polls live service sync on Step 5', async () => {
    mocks.runSmokeTest.mockResolvedValue({
      ok: true,
      message: 'Synthetic syslog event observed in Loki',
    })
    mocks.getSystemStatus.mockResolvedValue({
      config_version: 2,
      setup_completed: true,
      router_source: 'pfsense',
      pfsense_double_nat_dmz: false,
      loki_ready: true,
      services: [
        {
          service: 'analyzer',
          status: 'running',
          applied_config_version: 2,
          in_sync: true,
          detail: 'Healthy',
          last_heartbeat: '2026-12-18T12:00:00Z',
        },
      ],
      tls: {
        exists: true,
        san_hosts: ['localhost'],
        expires_at: '2027-12-18T10:00:00Z',
        fingerprint_sha256: 'deadbeef',
      },
    })

    const user = userEvent.setup()
    renderWizardPage()
    await waitFor(() => expect(mocks.getSettings).toHaveBeenCalledTimes(1))

    await user.click(screen.getByRole('button', { name: /5\s*Apply & Verify/i }))
    await user.click(screen.getByRole('button', { name: /Run Pipeline Smoke Test/i }))
    await waitFor(() => expect(mocks.runSmokeTest).toHaveBeenCalledWith('pfsense'))
    expect(await screen.findByText('Synthetic syslog event observed in Loki')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Apply & Activate Pipeline/i }))
    expect(await screen.findByText('Live Service Sync (Target Config v2)')).toBeInTheDocument()
    expect(screen.getByText('analyzer')).toBeInTheDocument()
    expect(screen.getByText('v2')).toBeInTheDocument()
  })
})
