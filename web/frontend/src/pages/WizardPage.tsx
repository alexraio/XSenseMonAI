import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Network,
  Radar,
  RefreshCw,
  Send,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AppShell } from '@/components/layout/AppShell'
import {
  Badge,
  Button,
  Card,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  StatusDot,
  Switch,
  useToast,
} from '@/components/ui/Primitives'
import {
  api,
  ApiError,
  type LocalLlmEndpoint,
  type PfSenseDiscoveryResult,
  type ServiceStatusItem,
} from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { getReportLanguageOptions, isCloudLlmEndpoint } from '@/lib/constants'

const STEPS = [
  { id: 1, label: 'Welcome & Host' },
  { id: 2, label: 'Router & Network' },
  { id: 3, label: 'AI Engine' },
  { id: 4, label: 'Notifications' },
  { id: 5, label: 'Apply & Verify' },
]

export function WizardPage() {
  const navigate = useNavigate()
  const { bootstrap, refresh } = useAuth()
  const { pushToast } = useToast()

  const [step, setStep] = useState(1)
  const [hostIp, setHostIp] = useState(() =>
    typeof window !== 'undefined' ? window.location.hostname || '192.168.1.10' : '192.168.1.10',
  )
  const [importingEnv, setImportingEnv] = useState(false)
  const [importedNotice, setImportedNotice] = useState('')

  // Step 2: Router
  const [routerSource, setRouterSource] = useState<'pfsense' | 'fritzbox'>('pfsense')
  const [doubleNatDmz, setDoubleNatDmz] = useState(false)
  const [dmzSubnet, setDmzSubnet] = useState('192.168.178.0/24')
  const [upstreamFritzHost, setUpstreamFritzHost] = useState('192.168.178.1')
  const [wanInterfaces, setWanInterfaces] = useState('wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0')
  const [interfaceContext, setInterfaceContext] = useState('')
  const [gatewayIps, setGatewayIps] = useState('')
  const [pfsenseDiscovery, setPfsenseDiscovery] = useState<PfSenseDiscoveryResult | null>(null)
  const [probingPfSense, setProbingPfSense] = useState(false)

  // Step 2: FRITZ!Box standalone
  const [fbHost, setFbHost] = useState('192.168.178.1')
  const [fbPort, setFbPort] = useState('49443')
  const [fbUseTls, setFbUseTls] = useState(true)
  const [fbUser, setFbUser] = useState('pfsensemon')
  const [fbPassword, setFbPassword] = useState('')
  const [fbRouterName, setFbRouterName] = useState('fritzbox')
  const [fbProbeResult, setFbProbeResult] = useState<{ ok: boolean; message: string } | null>(null)
  const [probingFb, setProbingFb] = useState(false)

  // Step 3: LLM
  const [llmProvider, setLlmProvider] = useState<'anthropic' | 'ollama' | 'openai' | 'openrouter'>('anthropic')
  const [anthropicBaseUrl, setAnthropicBaseUrl] = useState('https://api.minimax.io/anthropic')
  const [anthropicModel, setAnthropicModel] = useState('MiniMax-M2.5')
  const [anthropicApiKey, setAnthropicApiKey] = useState('')
  const [llmBaseUrl, setLlmBaseUrl] = useState('')
  const [llmModel, setLlmModel] = useState('')
  const [llmApiKey, setLlmApiKey] = useState('')
  const [llmMaxTokens, setLlmMaxTokens] = useState('2500')
  const [llmReasoningEffort, setLlmReasoningEffort] = useState('')
  const [aiLanguage, setAiLanguage] = useState('Italian')
  const [anonymizeCloudData, setAnonymizeCloudData] = useState(true)
  const [localEndpoints, setLocalEndpoints] = useState<LocalLlmEndpoint[]>([])
  const [scanningLocalLlm, setScanningLocalLlm] = useState(false)
  const [llmTestResult, setLlmTestResult] = useState<{
    ok: boolean
    message: string
    models: string[]
    warning: string
  } | null>(null)
  const [testingLlm, setTestingLlm] = useState(false)

  // Step 4: Notifications (Telegram & Email SMTP)
  const [telegramEnabled, setTelegramEnabled] = useState(false)
  const [telegramBotToken, setTelegramBotToken] = useState('')
  const [telegramChatId, setTelegramChatId] = useState('')
  const [tgStatus, setTgStatus] = useState<{ ok: boolean; message: string } | null>(null)
  const [tgBusy, setTgBusy] = useState(false)

  const [emailEnabled, setEmailEnabled] = useState(false)
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpPort, setSmtpPort] = useState('587')
  const [smtpSecurity, setSmtpSecurity] = useState<'starttls' | 'ssl' | 'none'>('starttls')
  const [smtpUsername, setSmtpUsername] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpVerifyTls, setSmtpVerifyTls] = useState(true)
  const [emailFrom, setEmailFrom] = useState('')
  const [emailTo, setEmailTo] = useState('')
  const [emailMinSeverity, setEmailMinSeverity] = useState<'INFO' | 'WARNING' | 'CRITICAL'>('WARNING')
  const [emailStatus, setEmailStatus] = useState<{ ok: boolean; message: string } | null>(null)
  const [emailBusy, setEmailBusy] = useState(false)

  // Step 5: Apply & Verify
  const [applying, setApplying] = useState(false)
  const [appliedVersion, setAppliedVersion] = useState<number | null>(null)
  const [services, setServices] = useState<ServiceStatusItem[]>([])
  const [smokeResult, setSmokeResult] = useState<{ ok: boolean; message: string } | null>(null)
  const [runningSmoke, setRunningSmoke] = useState(false)

  // Preload current settings if already partially populated
  useEffect(() => {
    void api
      .getSettings()
      .then((res) => {
        const s = res.settings
        if (s.router_source === 'fritzbox' || s.router_source === 'pfsense') {
          setRouterSource(s.router_source)
        }
        if (typeof s.pfsense_double_nat_dmz === 'boolean') setDoubleNatDmz(s.pfsense_double_nat_dmz)
        if (typeof s.pfsense_dmz_subnet === 'string' && s.pfsense_dmz_subnet) setDmzSubnet(s.pfsense_dmz_subnet)
        if (typeof s.pfsense_wan_interfaces === 'string' && s.pfsense_wan_interfaces) {
          setWanInterfaces(s.pfsense_wan_interfaces)
        }
        if (typeof s.pfsense_interface_context === 'string') setInterfaceContext(s.pfsense_interface_context)
        if (typeof s.pfsense_gateway_ips === 'string') setGatewayIps(s.pfsense_gateway_ips)
        if (
          s.llm_provider === 'anthropic' ||
          s.llm_provider === 'ollama' ||
          s.llm_provider === 'openai' ||
          s.llm_provider === 'openrouter'
        ) {
          setLlmProvider(s.llm_provider)
        }
        if (typeof s.anthropic_base_url === 'string' && s.anthropic_base_url) setAnthropicBaseUrl(s.anthropic_base_url)
        if (typeof s.anthropic_model === 'string' && s.anthropic_model) setAnthropicModel(s.anthropic_model)
        if (typeof s.llm_base_url === 'string') setLlmBaseUrl(s.llm_base_url)
        if (typeof s.llm_model === 'string') setLlmModel(s.llm_model)
        if (s.llm_max_tokens) setLlmMaxTokens(String(s.llm_max_tokens))
        if (typeof s.llm_reasoning_effort === 'string') setLlmReasoningEffort(s.llm_reasoning_effort)
        if (typeof s.ai_report_language === 'string' && s.ai_report_language) setAiLanguage(s.ai_report_language)
        if (typeof s.llm_anonymize_cloud_data === 'boolean') setAnonymizeCloudData(s.llm_anonymize_cloud_data)
        if (typeof s.telegram_enabled === 'boolean') setTelegramEnabled(s.telegram_enabled)
        if (typeof s.telegram_chat_id === 'string') setTelegramChatId(s.telegram_chat_id)
        if (typeof s.email_enabled === 'boolean') setEmailEnabled(s.email_enabled)
        if (typeof s.smtp_host === 'string') setSmtpHost(s.smtp_host)
        if (s.smtp_port) setSmtpPort(String(s.smtp_port))
        if (s.smtp_security === 'starttls' || s.smtp_security === 'ssl' || s.smtp_security === 'none') {
          setSmtpSecurity(s.smtp_security)
        }
        if (typeof s.smtp_username === 'string') setSmtpUsername(s.smtp_username)
        if (typeof s.smtp_verify_tls === 'boolean') setSmtpVerifyTls(s.smtp_verify_tls)
        if (typeof s.email_from === 'string') setEmailFrom(s.email_from)
        if (typeof s.email_to === 'string') setEmailTo(s.email_to)
        if (
          s.email_min_severity === 'INFO' ||
          s.email_min_severity === 'WARNING' ||
          s.email_min_severity === 'CRITICAL'
        ) {
          setEmailMinSeverity(s.email_min_severity)
        }
        if (typeof s.fritzbox_host === 'string' && s.fritzbox_host) setFbHost(s.fritzbox_host)
        if (s.fritzbox_port) setFbPort(String(s.fritzbox_port))
        if (typeof s.fritzbox_use_tls === 'boolean') setFbUseTls(s.fritzbox_use_tls)
        if (typeof s.fritzbox_user === 'string' && s.fritzbox_user) setFbUser(s.fritzbox_user)
        if (typeof s.fritzbox_router_name === 'string' && s.fritzbox_router_name) {
          setFbRouterName(s.fritzbox_router_name)
        }
      })
      .catch(() => undefined)
  }, [])

  // Poll service sync status after applying on Step 5
  useEffect(() => {
    if (appliedVersion === null) return
    const load = () => {
      void api
        .getSystemStatus()
        .then((res) => setServices(res.services))
        .catch(() => undefined)
    }
    load()
    const timer = window.setInterval(load, 2500)
    return () => window.clearInterval(timer)
  }, [appliedVersion])

  const handleImportLegacyEnv = async () => {
    setImportingEnv(true)
    try {
      const res = await api.importLegacyEnv()
      if (res.imported) {
        setImportedNotice(`Imported ${res.imported_keys.length} settings from existing .env.`)
        const s = res.settings
        if (s.router_source === 'fritzbox' || s.router_source === 'pfsense') {
          setRouterSource(s.router_source)
        }
        if (typeof s.pfsense_double_nat_dmz === 'boolean') setDoubleNatDmz(s.pfsense_double_nat_dmz)
        if (typeof s.pfsense_dmz_subnet === 'string' && s.pfsense_dmz_subnet) setDmzSubnet(s.pfsense_dmz_subnet)
        if (typeof s.pfsense_wan_interfaces === 'string') setWanInterfaces(s.pfsense_wan_interfaces)
        if (typeof s.pfsense_interface_context === 'string') setInterfaceContext(s.pfsense_interface_context)
        if (typeof s.pfsense_gateway_ips === 'string') setGatewayIps(s.pfsense_gateway_ips)
        if (
          s.llm_provider === 'anthropic' ||
          s.llm_provider === 'ollama' ||
          s.llm_provider === 'openai' ||
          s.llm_provider === 'openrouter'
        ) {
          setLlmProvider(s.llm_provider)
        }
        if (typeof s.anthropic_base_url === 'string') setAnthropicBaseUrl(s.anthropic_base_url)
        if (typeof s.anthropic_model === 'string') setAnthropicModel(s.anthropic_model)
        if (typeof s.llm_base_url === 'string') setLlmBaseUrl(s.llm_base_url)
        if (typeof s.llm_model === 'string') setLlmModel(s.llm_model)
        if (s.llm_max_tokens) setLlmMaxTokens(String(s.llm_max_tokens))
        if (typeof s.llm_reasoning_effort === 'string') setLlmReasoningEffort(s.llm_reasoning_effort)
        if (typeof s.ai_report_language === 'string' && s.ai_report_language) setAiLanguage(s.ai_report_language)
        if (typeof s.llm_anonymize_cloud_data === 'boolean') setAnonymizeCloudData(s.llm_anonymize_cloud_data)
        if (typeof s.telegram_enabled === 'boolean') setTelegramEnabled(s.telegram_enabled)
        if (typeof s.telegram_chat_id === 'string') setTelegramChatId(s.telegram_chat_id)
        if (typeof s.email_enabled === 'boolean') setEmailEnabled(s.email_enabled)
        if (typeof s.smtp_host === 'string') setSmtpHost(s.smtp_host)
        if (s.smtp_port) setSmtpPort(String(s.smtp_port))
        if (s.smtp_security === 'starttls' || s.smtp_security === 'ssl' || s.smtp_security === 'none') {
          setSmtpSecurity(s.smtp_security)
        }
        if (typeof s.smtp_username === 'string') setSmtpUsername(s.smtp_username)
        if (typeof s.smtp_verify_tls === 'boolean') setSmtpVerifyTls(s.smtp_verify_tls)
        if (typeof s.email_from === 'string') setEmailFrom(s.email_from)
        if (typeof s.email_to === 'string') setEmailTo(s.email_to)
        if (
          s.email_min_severity === 'INFO' ||
          s.email_min_severity === 'WARNING' ||
          s.email_min_severity === 'CRITICAL'
        ) {
          setEmailMinSeverity(s.email_min_severity)
        }
        pushToast('Existing .env settings imported securely.', 'ok')
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to import .env', 'error')
    } finally {
      setImportingEnv(false)
    }
  }

  const handlePfSenseDiscovery = async () => {
    setProbingPfSense(true)
    try {
      const res = await api.discoverPfSenseSyslog({
        lookback_minutes: 30,
        check_upstream_fritzbox: true,
        upstream_fritzbox_host: upstreamFritzHost.trim() || '192.168.178.1',
      })
      setPfsenseDiscovery(res)
      const cleanedGateway = gatewayIps.trim().startsWith('192.168.65.') ? '' : gatewayIps
      if (res.gateway_ips.length > 0 && !cleanedGateway) {
        setGatewayIps(res.gateway_ips.join(','))
      } else if (cleanedGateway !== gatewayIps) {
        setGatewayIps('')
      }
      if (res.suggested_wan_interfaces.length > 0) {
        const merged = Array.from(
          new Set([
            ...res.suggested_wan_interfaces,
            ...wanInterfaces.split(',').map((x) => x.trim()).filter(Boolean),
          ]),
        )
        setWanInterfaces(merged.join(','))
      }
      if (res.suggested_interface_context && !interfaceContext) {
        setInterfaceContext(res.suggested_interface_context)
      }
      if (res.double_nat_detected || res.upstream_fritzbox?.reachable) {
        setDoubleNatDmz(true)
        if (res.dmz_subnet_guess) setDmzSubnet(res.dmz_subnet_guess)
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Discovery probe failed', 'error')
    } finally {
      setProbingPfSense(false)
    }
  }

  const handleFritzBoxProbe = async () => {
    setProbingFb(true)
    setFbProbeResult(null)
    try {
      const res = await api.probeFritzBox({
        host: fbHost.trim() || '192.168.178.1',
        port: Number(fbPort) || 49443,
        use_tls: fbUseTls,
        username: fbUser.trim(),
        password: fbPassword,
      })
      setFbProbeResult({ ok: res.ok, message: res.message })
    } catch (err) {
      setFbProbeResult({
        ok: false,
        message: err instanceof ApiError ? err.message : 'FRITZ!Box probe failed',
      })
    } finally {
      setProbingFb(false)
    }
  }

  const handleScanLocalLlm = async () => {
    setScanningLocalLlm(true)
    try {
      const res = await api.probeLocalLlm()
      setLocalEndpoints(res.endpoints)
    } finally {
      setScanningLocalLlm(false)
    }
  }

  const handleTestLlm = async () => {
    setTestingLlm(true)
    setLlmTestResult(null)
    try {
      const res = await api.testLlm({
        provider: llmProvider,
        base_url: llmProvider === 'anthropic' ? anthropicBaseUrl : llmBaseUrl,
        api_key: llmProvider === 'anthropic' ? anthropicApiKey : llmApiKey,
        model: llmProvider === 'anthropic' ? anthropicModel : llmModel,
        max_tokens: Number(llmMaxTokens) || 2500,
      })
      setLlmTestResult(res)
    } catch (err) {
      setLlmTestResult({
        ok: false,
        message: err instanceof ApiError ? err.message : 'LLM test failed',
        models: [],
        warning: '',
      })
    } finally {
      setTestingLlm(false)
    }
  }

  const handleVerifyTelegram = async () => {
    setTgBusy(true)
    try {
      const res = await api.verifyTelegram(telegramBotToken)
      setTgStatus({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleDetectChatId = async () => {
    setTgBusy(true)
    try {
      const res = await api.discoverTelegramChatId(telegramBotToken)
      if (res.ok && res.chat_id) {
        setTelegramChatId(res.chat_id)
      }
      setTgStatus({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleTestTelegram = async () => {
    setTgBusy(true)
    try {
      const res = await api.testTelegram(telegramBotToken, telegramChatId)
      setTgStatus({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleTestEmail = async () => {
    setEmailBusy(true)
    setEmailStatus(null)
    try {
      const res = await api.testEmail({
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 587,
        smtp_security: smtpSecurity,
        smtp_username: smtpUsername.trim(),
        smtp_password: smtpPassword,
        smtp_verify_tls: smtpVerifyTls,
        email_from: emailFrom.trim(),
        email_to: emailTo.trim(),
      })
      setEmailStatus({ ok: res.ok, message: res.message })
    } catch (err) {
      setEmailStatus({
        ok: false,
        message: err instanceof ApiError ? err.message : 'SMTP test failed',
      })
    } finally {
      setEmailBusy(false)
    }
  }

  const handleCompleteWizard = async () => {
    setApplying(true)
    try {
      const payload: Record<string, unknown> = {
        web_public_host: hostIp.trim(),
        router_source: routerSource,
        pfsense_double_nat_dmz: routerSource === 'pfsense' ? doubleNatDmz : false,
        pfsense_dmz_subnet: routerSource === 'pfsense' && doubleNatDmz ? dmzSubnet.trim() : '',
        pfsense_wan_interfaces: wanInterfaces.trim(),
        pfsense_interface_context: interfaceContext.trim(),
        pfsense_gateway_ips: gatewayIps.trim(),
        fritzbox_host: fbHost.trim(),
        fritzbox_port: Number(fbPort) || (fbUseTls ? 49443 : 49000),
        fritzbox_use_tls: fbUseTls,
        fritzbox_user: fbUser.trim(),
        fritzbox_router_name: fbRouterName.trim() || 'fritzbox',
        llm_provider: llmProvider,
        anthropic_base_url: anthropicBaseUrl.trim(),
        anthropic_model: anthropicModel.trim(),
        llm_base_url: llmBaseUrl.trim(),
        llm_model: llmModel.trim(),
        llm_max_tokens: Number(llmMaxTokens) || 2500,
        llm_reasoning_effort: llmReasoningEffort,
        ai_report_language: aiLanguage.trim() || 'Italian',
        llm_anonymize_cloud_data: anonymizeCloudData,
        telegram_enabled: telegramEnabled,
        telegram_chat_id: telegramEnabled ? telegramChatId.trim() : '',
        email_enabled: emailEnabled,
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 587,
        smtp_security: smtpSecurity,
        smtp_username: smtpUsername.trim(),
        smtp_verify_tls: smtpVerifyTls,
        email_from: emailFrom.trim(),
        email_to: emailTo.trim(),
        email_min_severity: emailMinSeverity,
      }
      if (fbPassword.trim()) payload.fritzbox_password = fbPassword
      if (anthropicApiKey.trim()) payload.anthropic_api_key = anthropicApiKey.trim()
      if (llmApiKey.trim()) payload.llm_api_key = llmApiKey.trim()
      if (telegramBotToken.trim()) payload.telegram_bot_token = telegramBotToken.trim()
      if (smtpPassword.trim()) payload.smtp_password = smtpPassword

      const res = await api.completeWizard(payload)
      setAppliedVersion(res.config_version)
      await refresh()
      pushToast(`Configuration applied (v${res.config_version}). Services hot-reloading.`, 'ok')
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to apply configuration', 'error')
    } finally {
      setApplying(false)
    }
  }

  const handleSmokeTest = async () => {
    setRunningSmoke(true)
    setSmokeResult(null)
    try {
      const res = await api.runSmokeTest(routerSource)
      setSmokeResult(res)
    } catch (err) {
      setSmokeResult({
        ok: false,
        message: err instanceof ApiError ? err.message : 'Smoke test failed',
      })
    } finally {
      setRunningSmoke(false)
    }
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-4xl px-4 py-6 sm:px-6">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[17px] font-semibold">Guided Setup Wizard</h1>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Configure telemetry ingestion, Double-NAT topology, AI engine, and alerting with automatic hot-reload.
            </p>
          </div>
          {bootstrap?.setup_completed && (
            <Button size="sm" onClick={() => navigate('/dashboard')}>
              Return to Dashboard
            </Button>
          )}
        </div>

        {/* Stepper */}
        <div className="mb-6 grid grid-cols-5 gap-2">
          {STEPS.map((s) => {
            const active = s.id === step
            const done = s.id < step || appliedVersion !== null
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => setStep(s.id)}
                className={`flex items-center gap-2 rounded-[3px] border px-3 py-2 text-left text-[12px] transition-colors cursor-pointer ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)] font-medium'
                    : done
                      ? 'border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)]/50 text-[var(--text-muted)]'
                }`}
              >
                <span
                  className={`tabular-nums flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold ${
                    active
                      ? 'bg-[var(--accent)] text-white'
                      : done
                        ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok)]'
                        : 'bg-[var(--bg-surface-alt)] text-[var(--text-secondary)]'
                  }`}
                >
                  {s.id}
                </span>
                <span className="truncate hidden sm:inline">{s.label}</span>
              </button>
            )
          })}
        </div>

        {/* Legacy .env 1-click import banner */}
        {bootstrap?.has_legacy_env && (
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-[4px] border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-4 py-3">
            <div>
              <div className="text-[13px] font-medium">
                {importedNotice || 'Existing .env configuration detected on this host.'}
              </div>
              <div className="text-[12px] text-[var(--text-secondary)]">
                Import your existing keys, LLM provider, and network settings in one click.
              </div>
            </div>
            <Button
              size="sm"
              variant="primary"
              disabled={importingEnv}
              onClick={handleImportLegacyEnv}
            >
              {importingEnv ? 'Importing...' : 'Import .env Settings'}
            </Button>
          </div>
        )}

        {/* Step 1: Welcome & Host */}
        {step === 1 && (
          <Card className="p-5 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
              <Shield className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[15px] font-semibold">1. Host Identity &amp; Access</h2>
            </div>

            <KeyValueTable>
              <KeyValueRow
                label="Host LAN IP / Hostname"
                hint="Used in pfSense syslog forwarding instructions and HTTPS SAN certificates."
              >
                <Input
                  value={hostIp}
                  onChange={(e) => setHostIp(e.target.value)}
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Syslog Target (pfSense)">
                <code className="font-mono text-[12.5px]">
                  {hostIp || '192.168.1.10'}:5140 (UDP)
                </code>
              </KeyValueRow>
              <KeyValueRow label="Endpoint Agent Ingest">
                <code className="font-mono text-[12.5px]">
                  http://{hostIp || '192.168.1.10'}:5142/v1/events
                </code>
              </KeyValueRow>
            </KeyValueTable>

            <div className="flex justify-end pt-2">
              <Button variant="primary" onClick={() => setStep(2)}>
                Next: Router &amp; Network
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Card>
        )}

        {/* Step 2: Router & Network (incl. pfSense + Upstream FRITZ!Box DMZ) */}
        {step === 2 && (
          <Card className="p-5 space-y-5">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
              <Network className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[15px] font-semibold">2. Primary Router &amp; Topology</h2>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setRouterSource('pfsense')}
                className={`rounded-[4px] border p-4 text-left transition-colors cursor-pointer ${
                  routerSource === 'pfsense'
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] hover:border-[var(--border-strong)]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-semibold">pfSense / OPNsense</span>
                  {routerSource === 'pfsense' && <Badge tone="info">Selected</Badge>}
                </div>
                <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
                  3-Tier firewall syslog monitoring via UDP 5140. Supports direct WAN or Double-NAT behind an upstream ISP router / FRITZ!Box DMZ.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setRouterSource('fritzbox')}
                className={`rounded-[4px] border p-4 text-left transition-colors cursor-pointer ${
                  routerSource === 'fritzbox'
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] hover:border-[var(--border-strong)]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-semibold">AVM FRITZ!Box (Standalone)</span>
                  {routerSource === 'fritzbox' && <Badge tone="info">Selected</Badge>}
                </div>
                <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
                  Polls TR-064 telemetry directly from a FRITZ!Box when it is your only router (no pfSense firewall).
                </p>
              </button>
            </div>

            {routerSource === 'pfsense' ? (
              <div className="space-y-4">
                <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3.5 text-[12.5px]">
                  <div className="font-medium text-[var(--text-primary)]">
                    Configure pfSense Remote Syslog
                  </div>
                  <p className="mt-1 text-[var(--text-secondary)]">
                    In pfSense WebGUI go to <strong>Status &rarr; System Logs &rarr; Settings</strong>, enable Remote Logging, set Server to{' '}
                    <code className="font-mono text-[var(--text-primary)]">{hostIp}:5140</code>, and check Firewall Events + DHCP Events.
                  </p>
                </div>

                <KeyValueTable>
                  <KeyValueRow
                    label="Behind Upstream Router / FRITZ!Box DMZ"
                    helpTopic="double_nat_dmz"
                    hint="Enable when pfSense WAN has a private RFC1918 IP behind an upstream ISP router or FRITZ!Box Exposed Host."
                  >
                    <div className="flex items-center gap-3">
                      <Switch
                        checked={doubleNatDmz}
                        onCheckedChange={setDoubleNatDmz}
                        aria-label="Behind upstream router or FRITZ!Box in DMZ"
                      />
                      <span className="text-[12.5px] text-[var(--text-secondary)]">
                        {doubleNatDmz
                          ? 'Double-NAT DMZ active (FRITZ!Box collector remains in Standby)'
                          : 'Direct public WAN'}
                      </span>
                    </div>
                  </KeyValueRow>

                  {doubleNatDmz && (
                    <>
                      <KeyValueRow
                        label="DMZ / Upstream Subnet"
                        hint="Subnet between upstream FRITZ!Box and pfSense WAN (e.g. 192.168.178.0/24)."
                      >
                        <Input
                          value={dmzSubnet}
                          onChange={(e) => setDmzSubnet(e.target.value)}
                          placeholder="192.168.178.0/24"
                          className="max-w-xs font-mono"
                        />
                      </KeyValueRow>
                      <KeyValueRow label="Upstream FRITZ!Box IP (for probe)">
                        <Input
                          value={upstreamFritzHost}
                          onChange={(e) => setUpstreamFritzHost(e.target.value)}
                          placeholder="192.168.178.1"
                          className="max-w-xs font-mono"
                        />
                      </KeyValueRow>
                    </>
                  )}

                  <KeyValueRow
                    label="pfSense WAN Interfaces"
                    helpTopic="wan_interfaces"
                    hint="Comma-separated interface names (e.g. wan,igc0,igb0,pppoe0)."
                  >
                    <Input
                      value={wanInterfaces}
                      onChange={(e) => setWanInterfaces(e.target.value)}
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow
                    label="Interface Context (optional)"
                    helpTopic="interface_context"
                    hint="Format: iface:Label:CIDR (auto-filled by syslog discovery)."
                  >
                    <Input
                      value={interfaceContext}
                      onChange={(e) => setInterfaceContext(e.target.value)}
                      placeholder="igc0:WAN:192.168.178.0/24,igc1:LAN:192.168.10.0/24"
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="pfSense Gateway IPs (optional)">
                    <Input
                      value={gatewayIps}
                      onChange={(e) => setGatewayIps(e.target.value)}
                      placeholder="192.168.10.1"
                      className="font-mono"
                    />
                  </KeyValueRow>
                </KeyValueTable>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <Button onClick={handlePfSenseDiscovery} disabled={probingPfSense}>
                    <Radar className="h-3.5 w-3.5" />
                    {probingPfSense ? 'Scanning Loki Syslog...' : 'Auto-Discover from Live Syslog'}
                  </Button>
                  {pfsenseDiscovery && (
                    <span className="text-[12px] text-[var(--text-secondary)]">
                      Seen <strong className="tabular-nums">{pfsenseDiscovery.events_seen}</strong> events across{' '}
                      <strong>{pfsenseDiscovery.interfaces.length}</strong> interface(s)
                    </span>
                  )}
                </div>

                {pfsenseDiscovery?.docker_nat_host_ignored && pfsenseDiscovery.gateway_ips.length === 0 && (
                  <div className="rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface-alt)] px-3.5 py-2.5 text-[12px] text-[var(--text-secondary)]">
                    Syslog UDP peer IP <code className="font-mono text-[var(--text-primary)]">{pfsenseDiscovery.docker_nat_host_ignored}</code> is a Docker Desktop NAT proxy and was excluded from Gateway IPs. Leave Gateway IPs empty or enter pfSense&apos;s real LAN IP (e.g. <code className="font-mono">192.168.10.1</code>).
                  </div>
                )}

                {pfsenseDiscovery?.upstream_fritzbox?.reachable && (
                  <div className="rounded-[4px] border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-3.5 py-2.5 text-[12.5px]">
                    {pfsenseDiscovery.upstream_fritzbox.message}
                  </div>
                )}

                {pfsenseDiscovery && pfsenseDiscovery.interfaces.length > 0 && (
                  <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 text-[12px] space-y-2">
                    <div className="font-medium">Discovered Interfaces</div>
                    <div className="flex flex-wrap gap-2">
                      {pfsenseDiscovery.interfaces.map((iface) => (
                        <Badge
                          key={iface.interface}
                          tone={iface.double_nat_suspected ? 'warn' : 'info'}
                        >
                          <span className="font-mono">{iface.interface}</span>
                          <span>&rarr; {iface.suggested_role}</span>
                          {iface.suggested_cidr && <span className="font-mono">({iface.suggested_cidr})</span>}
                        </Badge>
                      ))}
                    </div>
                    {pfsenseDiscovery.wan_ip_candidates && pfsenseDiscovery.wan_ip_candidates.length > 0 && (
                      <div className="text-[11.5px] text-[var(--text-secondary)]">
                        Detected pfSense WAN / DMZ IP:{' '}
                        <code className="font-mono text-[var(--text-primary)]">
                          {pfsenseDiscovery.wan_ip_candidates.join(', ')}
                        </code>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-4">
                <KeyValueTable>
                  <KeyValueRow label="FRITZ!Box Host / IP">
                    <Input value={fbHost} onChange={(e) => setFbHost(e.target.value)} className="max-w-xs font-mono" />
                  </KeyValueRow>
                  <KeyValueRow label="TR-064 Port &amp; TLS">
                    <div className="flex items-center gap-3">
                      <Input
                        value={fbPort}
                        onChange={(e) => setFbPort(e.target.value)}
                        className="w-28 font-mono"
                      />
                      <Switch
                        checked={fbUseTls}
                        onCheckedChange={(v) => {
                          setFbUseTls(v)
                          setFbPort(v ? '49443' : '49000')
                        }}
                        aria-label="Use TLS for FRITZ!Box TR-064"
                      />
                      <span className="text-[12.5px] text-[var(--text-secondary)]">
                        {fbUseTls ? 'TLS enabled (49443)' : 'Plain HTTP (49000)'}
                      </span>
                    </div>
                  </KeyValueRow>
                  <KeyValueRow label="FRITZ!Box Username">
                    <Input value={fbUser} onChange={(e) => setFbUser(e.target.value)} className="max-w-xs" />
                  </KeyValueRow>
                  <KeyValueRow label="FRITZ!Box Password">
                    <Input
                      type="password"
                      value={fbPassword}
                      onChange={(e) => setFbPassword(e.target.value)}
                      placeholder="Leave blank if already configured"
                      className="max-w-xs"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Router Identifier">
                    <Input value={fbRouterName} onChange={(e) => setFbRouterName(e.target.value)} className="max-w-xs font-mono" />
                  </KeyValueRow>
                </KeyValueTable>

                <div className="flex items-center gap-3">
                  <Button onClick={handleFritzBoxProbe} disabled={probingFb}>
                    <Radar className="h-3.5 w-3.5" />
                    {probingFb ? 'Probing TR-064...' : 'Probe FRITZ!Box TR-064'}
                  </Button>
                  {fbProbeResult && (
                    <Badge tone={fbProbeResult.ok ? 'ok' : 'crit'}>{fbProbeResult.message}</Badge>
                  )}
                </div>
              </div>
            )}

            <div className="flex justify-between pt-2">
              <Button onClick={() => setStep(1)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <Button variant="primary" onClick={() => setStep(3)}>
                Next: AI Engine
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Card>
        )}

        {/* Step 3: AI Engine */}
        {step === 3 && (
          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
              <div className="flex items-center gap-2.5">
                <Cpu className="h-4 w-4 text-[var(--accent)]" />
                <h2 className="text-[15px] font-semibold">3. AI Analysis Engine (LLM)</h2>
              </div>
              <Button size="sm" onClick={handleScanLocalLlm} disabled={scanningLocalLlm}>
                <Sparkles className="h-3.5 w-3.5" />
                {scanningLocalLlm ? 'Scanning Localhost...' : 'Scan Local Ollama / LM Studio'}
              </Button>
            </div>

            {localEndpoints.length > 0 && (
              <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 space-y-2">
                <div className="text-[12px] font-medium">Local LLM Discovery Results</div>
                {localEndpoints.map((ep) => (
                  <div key={ep.base_url} className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                    <div className="flex items-center gap-2">
                      <StatusDot status={ep.reachable ? 'running' : 'offline'} />
                      <span className="font-medium">{ep.label}</span>
                      <code className="font-mono text-[11.5px] text-[var(--text-secondary)]">{ep.base_url}</code>
                    </div>
                    {ep.reachable ? (
                      <div className="flex flex-wrap gap-1.5">
                        {ep.models.slice(0, 5).map((m) => (
                          <Button
                            key={m}
                            size="sm"
                            onClick={() => {
                              setLlmProvider(ep.provider as 'ollama' | 'openai')
                              setLlmBaseUrl(ep.base_url)
                              setLlmModel(m)
                              pushToast(`Selected ${m} (${ep.label})`, 'info')
                            }}
                          >
                            Use {m}
                          </Button>
                        ))}
                      </div>
                    ) : (
                      <span className="text-[11.5px] text-[var(--text-muted)]">Not reachable</span>
                    )}
                  </div>
                ))}
              </div>
            )}

            <KeyValueTable>
              <KeyValueRow label="Provider">
                <Select
                  value={llmProvider}
                  onChange={(e) => {
                    const p = e.target.value as 'anthropic' | 'ollama' | 'openai' | 'openrouter'
                    setLlmProvider(p)
                    if (p === 'ollama' && !llmBaseUrl) setLlmBaseUrl('http://host.docker.internal:11434/v1')
                    if (p === 'openrouter') setLlmBaseUrl('https://openrouter.ai/api/v1')
                    if (p === 'openai' && !llmBaseUrl) setLlmBaseUrl('http://host.docker.internal:1234/v1')
                  }}
                  className="w-full max-w-sm"
                >
                  <option value="anthropic">MiniMax / Anthropic (/v1/messages)</option>
                  <option value="ollama">Ollama (Local OpenAI API)</option>
                  <option value="openai">LM Studio / vLLM / OpenAI</option>
                  <option value="openrouter">OpenRouter Gateway</option>
                </Select>
              </KeyValueRow>

              {llmProvider === 'anthropic' ? (
                <>
                  <KeyValueRow label="Base URL">
                    <Input
                      value={anthropicBaseUrl}
                      onChange={(e) => setAnthropicBaseUrl(e.target.value)}
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Model">
                    <Input
                      value={anthropicModel}
                      onChange={(e) => setAnthropicModel(e.target.value)}
                      placeholder="MiniMax-M2.5"
                      className="max-w-xs font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="API Key">
                    <Input
                      type="password"
                      value={anthropicApiKey}
                      onChange={(e) => setAnthropicApiKey(e.target.value)}
                      placeholder="Enter API key (or keep stored key)"
                      className="max-w-md font-mono"
                    />
                  </KeyValueRow>
                </>
              ) : (
                <>
                  <KeyValueRow label="Base URL">
                    <Input
                      value={llmBaseUrl}
                      onChange={(e) => setLlmBaseUrl(e.target.value)}
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Model">
                    <Input
                      value={llmModel}
                      onChange={(e) => setLlmModel(e.target.value)}
                      placeholder="qwen2.5:14b"
                      className="max-w-xs font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="API Key" hint="Optional for local Ollama / LM Studio.">
                    <Input
                      type="password"
                      value={llmApiKey}
                      onChange={(e) => setLlmApiKey(e.target.value)}
                      placeholder="Optional for local models"
                      className="max-w-md font-mono"
                    />
                  </KeyValueRow>
                </>
              )}

              <KeyValueRow label="Max Output Tokens" hint="Use 8192+ for reasoning models (MiniMax-M4, DeepSeek-R1).">
                <Input
                  type="number"
                  min={256}
                  value={llmMaxTokens}
                  onChange={(e) => setLlmMaxTokens(e.target.value)}
                  className="w-32 tabular-nums font-mono"
                />
              </KeyValueRow>

              <KeyValueRow
                label="Reasoning / Thinking Effort"
                hint="Optional for reasoning models (MiniMax-M3.1/M4, Claude, OpenAI/OpenRouter). Leave default if unsupported."
              >
                <Select
                  value={llmReasoningEffort}
                  onChange={(e) => setLlmReasoningEffort(e.target.value)}
                  className="w-52"
                >
                  <option value="">Default (omitted)</option>
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="xhigh">xhigh</option>
                  <option value="max">max</option>
                </Select>
              </KeyValueRow>

              <KeyValueRow label="AI Report Language" hint="Language used inside generated security reports.">
                <Select
                  value={aiLanguage}
                  onChange={(e) => setAiLanguage(e.target.value)}
                  className="w-52"
                >
                  {getReportLanguageOptions(aiLanguage).map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </Select>
              </KeyValueRow>

              <KeyValueRow
                label="Anonymize Data (Cloud Models)"
                helpTopic="cloud_anonymization"
                hint="Masks local IPs, CIDRs, own WAN IP, hostnames, MACs, WWNs, emails, and local usernames before sending data to cloud LLMs and restores real values locally."
              >
                {(() => {
                  const baseUrl = llmProvider === 'anthropic' ? anthropicBaseUrl : llmBaseUrl
                  const isCloud = isCloudLlmEndpoint(llmProvider, baseUrl)
                  return (
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Switch
                        aria-label="Anonymize Data (Cloud Models)"
                        checked={anonymizeCloudData}
                        onCheckedChange={setAnonymizeCloudData}
                      />
                      {!anonymizeCloudData ? (
                        <Badge tone="neutral">Disabled</Badge>
                      ) : isCloud ? (
                        <Badge tone="ok">
                          <ShieldCheck className="h-3 w-3" />
                          Active (Cloud)
                        </Badge>
                      ) : (
                        <Badge tone="neutral">Bypassed (Local LLM)</Badge>
                      )}
                    </div>
                  )
                })()}
              </KeyValueRow>
            </KeyValueTable>

            <div className="flex flex-wrap items-center gap-3">
              <Button onClick={handleTestLlm} disabled={testingLlm}>
                {testingLlm ? 'Testing Connection...' : 'Test LLM Connection'}
              </Button>
              {llmTestResult && (
                <Badge tone={llmTestResult.ok ? 'ok' : 'crit'}>{llmTestResult.message}</Badge>
              )}
            </div>
            {llmTestResult?.warning && (
              <div className="rounded-[4px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn)]">
                {llmTestResult.warning}
              </div>
            )}

            <div className="flex justify-between pt-2">
              <Button onClick={() => setStep(2)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <Button variant="primary" onClick={() => setStep(4)}>
                Next: Notifications
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Card>
        )}

        {/* Step 4: Notifications (Telegram Optional) */}
        {step === 4 && (
          <Card className="p-5 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
              <Send className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[15px] font-semibold">4. Notifications (Optional)</h2>
            </div>

            <KeyValueTable>
              <KeyValueRow
                label="Enable Telegram Alerts"
                hint="Optional. When disabled, security reports are stored in the Web UI and Loki."
              >
                <div className="flex items-center gap-3">
                  <Switch
                    checked={telegramEnabled}
                    onCheckedChange={setTelegramEnabled}
                    aria-label="Enable Telegram Alerts"
                  />
                  <span className="text-[12.5px] text-[var(--text-secondary)]">
                    {telegramEnabled ? 'Telegram active' : 'Web UI only (can enable anytime in Settings)'}
                  </span>
                </div>
              </KeyValueRow>

              {telegramEnabled && (
                <>
                  <KeyValueRow
                    label="Bot Token (@BotFather)"
                    action={
                      <Button size="sm" onClick={handleVerifyTelegram} disabled={tgBusy}>
                        Verify Bot
                      </Button>
                    }
                  >
                    <Input
                      type="password"
                      value={telegramBotToken}
                      onChange={(e) => setTelegramBotToken(e.target.value)}
                      placeholder="123456789:AAF..."
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow
                    label="Numeric Chat ID"
                    hint="Send /start to your bot in Telegram, then click Auto-Detect."
                    action={
                      <Button size="sm" onClick={handleDetectChatId} disabled={tgBusy}>
                        Auto-Detect
                      </Button>
                    }
                  >
                    <Input
                      value={telegramChatId}
                      onChange={(e) => setTelegramChatId(e.target.value)}
                      placeholder="e.g. 123456789"
                      className="max-w-xs font-mono"
                    />
                  </KeyValueRow>
                </>
              )}
            </KeyValueTable>

            {telegramEnabled && (
              <div className="flex flex-wrap items-center gap-3">
                <Button onClick={handleTestTelegram} disabled={tgBusy}>
                  Send Test Message
                </Button>
                {tgStatus && <Badge tone={tgStatus.ok ? 'ok' : 'warn'}>{tgStatus.message}</Badge>}
              </div>
            )}

            <div className="border-t border-[var(--border-subtle)] pt-4 space-y-4">
              <KeyValueTable>
                <KeyValueRow
                  label="Enable Email (SMTP) Alerts"
                  hint="Optional. Send severity-filtered security alerts and reports via SMTP."
                >
                  <div className="flex items-center gap-3">
                    <Switch
                      checked={emailEnabled}
                      onCheckedChange={setEmailEnabled}
                      aria-label="Enable Email Alerts"
                    />
                    <span className="text-[12.5px] text-[var(--text-secondary)]">
                      {emailEnabled ? 'Email alerts active' : 'Disabled (can enable anytime in Settings)'}
                    </span>
                  </div>
                </KeyValueRow>

                {emailEnabled && (
                  <>
                    <KeyValueRow label="SMTP Host">
                      <Input
                        value={smtpHost}
                        onChange={(e) => setSmtpHost(e.target.value)}
                        placeholder="smtp.example.com"
                        className="max-w-xs font-mono"
                      />
                    </KeyValueRow>
                    <KeyValueRow label="SMTP Port &amp; Security">
                      <div className="flex flex-wrap items-center gap-3">
                        <Input
                          type="number"
                          min={1}
                          max={65535}
                          value={smtpPort}
                          onChange={(e) => setSmtpPort(e.target.value)}
                          className="w-28 font-mono tabular-nums"
                        />
                        <Select
                          value={smtpSecurity}
                          onChange={(e) => {
                            const sec = e.target.value as 'starttls' | 'ssl' | 'none'
                            setSmtpSecurity(sec)
                            if (sec === 'ssl') setSmtpPort('465')
                            else if (sec === 'starttls') setSmtpPort('587')
                            else if (smtpPort === '465' || smtpPort === '587') setSmtpPort('25')
                          }}
                          className="w-44"
                        >
                          <option value="starttls">STARTTLS (587)</option>
                          <option value="ssl">SSL / TLS (465)</option>
                          <option value="none">Plain / LAN Relay (25)</option>
                        </Select>
                      </div>
                    </KeyValueRow>
                    {smtpSecurity !== 'none' && (
                      <KeyValueRow label="Verify TLS Certificate">
                        <Switch
                          checked={smtpVerifyTls}
                          onCheckedChange={setSmtpVerifyTls}
                          aria-label="Verify SMTP TLS Certificate"
                        />
                      </KeyValueRow>
                    )}
                    <KeyValueRow label="SMTP Username" hint="Optional for unauthenticated LAN relays.">
                      <Input
                        value={smtpUsername}
                        onChange={(e) => setSmtpUsername(e.target.value)}
                        placeholder="alerts@example.com"
                        className="max-w-xs font-mono"
                      />
                    </KeyValueRow>
                    <KeyValueRow label="SMTP Password" hint="Use an App Password for Gmail/iCloud/Outlook.">
                      <Input
                        type="password"
                        value={smtpPassword}
                        onChange={(e) => setSmtpPassword(e.target.value)}
                        placeholder="Leave blank if already configured"
                        className="max-w-xs font-mono"
                      />
                    </KeyValueRow>
                    <KeyValueRow label="Sender Address (From)">
                      <Input
                        type="email"
                        value={emailFrom}
                        onChange={(e) => setEmailFrom(e.target.value)}
                        placeholder="alerts@example.com"
                        className="max-w-xs font-mono"
                      />
                    </KeyValueRow>
                    <KeyValueRow label="Recipients (To)" hint="Comma-separated email addresses.">
                      <Input
                        value={emailTo}
                        onChange={(e) => setEmailTo(e.target.value)}
                        placeholder="admin@example.com"
                        className="font-mono"
                      />
                    </KeyValueRow>
                    <KeyValueRow label="Minimum Severity">
                      <Select
                        value={emailMinSeverity}
                        onChange={(e) =>
                          setEmailMinSeverity(e.target.value as 'INFO' | 'WARNING' | 'CRITICAL')
                        }
                        className="w-44"
                      >
                        <option value="INFO">INFO (All reports)</option>
                        <option value="WARNING">WARNING &amp; CRITICAL</option>
                        <option value="CRITICAL">CRITICAL only</option>
                      </Select>
                    </KeyValueRow>
                  </>
                )}
              </KeyValueTable>

              {emailEnabled && (
                <div className="flex flex-wrap items-center gap-3">
                  <Button onClick={handleTestEmail} disabled={emailBusy}>
                    {emailBusy ? 'Sending Test Email...' : 'Send Test Email'}
                  </Button>
                  {emailStatus && (
                    <Badge tone={emailStatus.ok ? 'ok' : 'warn'}>{emailStatus.message}</Badge>
                  )}
                </div>
              )}
            </div>

            <div className="flex justify-between pt-2">
              <Button onClick={() => setStep(3)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <div className="flex gap-2">
                {!telegramEnabled && !emailEnabled && (
                  <Button variant="primary" onClick={() => setStep(5)}>
                    Skip (Web UI Only)
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                )}
                {(telegramEnabled || emailEnabled) && (
                  <Button variant="primary" onClick={() => setStep(5)}>
                    Next: Review &amp; Apply
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </div>
          </Card>
        )}

        {/* Step 5: Apply & Verify */}
        {step === 5 && (
          <Card className="p-5 space-y-5">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
              <CheckCircle2 className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[15px] font-semibold">5. Review, Hot-Reload &amp; Verify</h2>
            </div>

            <KeyValueTable>
              <KeyValueRow label="Primary Router">
                <Badge tone="info">{routerSource.toUpperCase()}</Badge>
                {routerSource === 'pfsense' && doubleNatDmz && (
                  <Badge tone="warn" className="ml-2">
                    Double-NAT DMZ ({dmzSubnet})
                  </Badge>
                )}
              </KeyValueRow>
              <KeyValueRow label="Monitoring Lifecycle" helpTopic="monitoring_mode">
                <span className="text-[var(--text-secondary)]">
                  Auto (48h Onboarding &rarr; Steady-State)
                </span>
              </KeyValueRow>
              <KeyValueRow label="AI Engine">
                <span className="font-mono">
                  {llmProvider} / {llmProvider === 'anthropic' ? anthropicModel : llmModel}
                  {llmReasoningEffort ? ` (effort=${llmReasoningEffort})` : ''}
                </span>
              </KeyValueRow>
              <KeyValueRow label="Report Language">{aiLanguage}</KeyValueRow>
              <KeyValueRow label="Notifications">
                {!telegramEnabled && !emailEnabled
                  ? 'Web UI only'
                  : [
                      telegramEnabled ? `Telegram (${telegramChatId || 'configured'})` : '',
                      emailEnabled ? `Email (${emailTo || 'configured'}, >= ${emailMinSeverity})` : '',
                    ]
                      .filter(Boolean)
                      .join(' + ')}
              </KeyValueRow>
            </KeyValueTable>

            <div className="flex flex-wrap items-center gap-3">
              <Button variant="primary" onClick={handleCompleteWizard} disabled={applying}>
                <RefreshCw className={`h-3.5 w-3.5 ${applying ? 'animate-spin' : ''}`} />
                {applying ? 'Applying Configuration...' : 'Apply & Activate Pipeline'}
              </Button>
              <Button onClick={handleSmokeTest} disabled={runningSmoke}>
                {runningSmoke ? 'Running Smoke Test...' : 'Run Pipeline Smoke Test'}
              </Button>
              {smokeResult && (
                <Badge tone={smokeResult.ok ? 'ok' : 'crit'}>{smokeResult.message}</Badge>
              )}
            </div>

            {services.length > 0 && (
              <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3.5 space-y-2">
                <div className="text-[12.5px] font-semibold">
                  Live Service Sync (Target Config v{appliedVersion})
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {services.map((svc) => (
                    <div
                      key={svc.service}
                      className="flex items-center justify-between rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[12px]"
                    >
                      <div className="flex items-center gap-2">
                        <StatusDot status={svc.status} />
                        <span className="font-mono font-medium">{svc.service}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[var(--text-secondary)]">{svc.status}</span>
                        <Badge tone={svc.in_sync ? 'ok' : 'warn'}>v{svc.applied_config_version}</Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-between pt-2">
              <Button onClick={() => setStep(4)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <Button
                variant="primary"
                disabled={appliedVersion === null && !bootstrap?.setup_completed}
                onClick={() => navigate('/dashboard')}
              >
                Open Dashboard
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Card>
        )}
      </div>
    </AppShell>
  )
}
