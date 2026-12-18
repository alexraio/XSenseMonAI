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
  refreshAuth: vi.fn(),
}))

vi.mock('@/lib/auth', () => ({
  useAuth: () => ({
    loading: false,
    bootstrap: { needs_bootstrap: false, setup_completed: false, has_legacy_env: false },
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
})
