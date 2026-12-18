export const WIZARD_STEPS = [
  { id: 1, label: 'Welcome & Host' },
  { id: 2, label: 'Router & Network' },
  { id: 3, label: 'AI Engine' },
  { id: 4, label: 'Notifications' },
  { id: 5, label: 'Apply & Verify' },
] as const

export interface WizardLlmTestResult {
  ok: boolean
  message: string
  models: string[]
  warning: string
}

export interface WizardStatusBadge {
  ok: boolean
  message: string
}

export interface WizardDraft {
  hostIp: string
  // Step 2: Router
  routerSource: 'pfsense' | 'fritzbox'
  doubleNatDmz: boolean
  dmzSubnet: string
  upstreamFritzHost: string
  wanInterfaces: string
  interfaceContext: string
  gatewayIps: string
  // Step 2: FRITZ!Box standalone
  fbHost: string
  fbPort: string
  fbUseTls: boolean
  fbUser: string
  fbPassword: string
  fbRouterName: string
  // Step 3: LLM
  llmProvider: 'anthropic' | 'ollama' | 'openai' | 'openrouter'
  anthropicBaseUrl: string
  anthropicModel: string
  anthropicApiKey: string
  llmBaseUrl: string
  llmModel: string
  llmApiKey: string
  llmMaxTokens: string
  llmReasoningEffort: string
  aiLanguage: string
  anonymizeCloudData: boolean
  // Step 4: Notifications
  telegramEnabled: boolean
  telegramBotToken: string
  telegramChatId: string
  emailEnabled: boolean
  smtpHost: string
  smtpPort: string
  smtpSecurity: 'starttls' | 'ssl' | 'none'
  smtpUsername: string
  smtpPassword: string
  smtpVerifyTls: boolean
  emailFrom: string
  emailTo: string
  emailMinSeverity: 'INFO' | 'WARNING' | 'CRITICAL'
}

export type WizardDraftPatch = (patch: Partial<WizardDraft>) => void

export function createDefaultWizardDraft(): WizardDraft {
  return {
    hostIp:
      typeof window !== 'undefined' ? window.location.hostname || '192.168.1.10' : '192.168.1.10',
    routerSource: 'pfsense',
    doubleNatDmz: false,
    dmzSubnet: '192.168.178.0/24',
    upstreamFritzHost: '192.168.178.1',
    wanInterfaces: 'wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0',
    interfaceContext: '',
    gatewayIps: '',
    fbHost: '192.168.178.1',
    fbPort: '49443',
    fbUseTls: true,
    fbUser: 'pfsensemon',
    fbPassword: '',
    fbRouterName: 'fritzbox',
    llmProvider: 'anthropic',
    anthropicBaseUrl: 'https://api.minimax.io/anthropic',
    anthropicModel: 'MiniMax-M2.5',
    anthropicApiKey: '',
    llmBaseUrl: '',
    llmModel: '',
    llmApiKey: '',
    llmMaxTokens: '2500',
    llmReasoningEffort: '',
    aiLanguage: 'Italian',
    anonymizeCloudData: true,
    telegramEnabled: false,
    telegramBotToken: '',
    telegramChatId: '',
    emailEnabled: false,
    smtpHost: '',
    smtpPort: '587',
    smtpSecurity: 'starttls',
    smtpUsername: '',
    smtpPassword: '',
    smtpVerifyTls: true,
    emailFrom: '',
    emailTo: '',
    emailMinSeverity: 'WARNING',
  }
}

export function applySettingsToWizardDraft(
  prev: WizardDraft,
  s: Record<string, unknown>,
  options: { includeFritzBox?: boolean; overwriteEmptyStrings?: boolean } = {},
): WizardDraft {
  const { includeFritzBox = true, overwriteEmptyStrings = false } = options
  const next: WizardDraft = { ...prev }

  if (s.router_source === 'fritzbox' || s.router_source === 'pfsense') {
    next.routerSource = s.router_source
  }
  if (typeof s.pfsense_double_nat_dmz === 'boolean') next.doubleNatDmz = s.pfsense_double_nat_dmz
  if (typeof s.pfsense_dmz_subnet === 'string' && s.pfsense_dmz_subnet) {
    next.dmzSubnet = s.pfsense_dmz_subnet
  }
  if (
    typeof s.pfsense_wan_interfaces === 'string' &&
    (overwriteEmptyStrings || s.pfsense_wan_interfaces)
  ) {
    next.wanInterfaces = s.pfsense_wan_interfaces
  }
  if (typeof s.pfsense_interface_context === 'string') {
    next.interfaceContext = s.pfsense_interface_context
  }
  if (typeof s.pfsense_gateway_ips === 'string') next.gatewayIps = s.pfsense_gateway_ips
  if (
    s.llm_provider === 'anthropic' ||
    s.llm_provider === 'ollama' ||
    s.llm_provider === 'openai' ||
    s.llm_provider === 'openrouter'
  ) {
    next.llmProvider = s.llm_provider
  }
  if (typeof s.anthropic_base_url === 'string' && (overwriteEmptyStrings || s.anthropic_base_url)) {
    next.anthropicBaseUrl = s.anthropic_base_url
  }
  if (typeof s.anthropic_model === 'string' && (overwriteEmptyStrings || s.anthropic_model)) {
    next.anthropicModel = s.anthropic_model
  }
  if (typeof s.llm_base_url === 'string') next.llmBaseUrl = s.llm_base_url
  if (typeof s.llm_model === 'string') next.llmModel = s.llm_model
  if (s.llm_max_tokens) next.llmMaxTokens = String(s.llm_max_tokens)
  if (typeof s.llm_reasoning_effort === 'string') {
    next.llmReasoningEffort = s.llm_reasoning_effort
  }
  if (typeof s.ai_report_language === 'string' && s.ai_report_language) {
    next.aiLanguage = s.ai_report_language
  }
  if (typeof s.llm_anonymize_cloud_data === 'boolean') {
    next.anonymizeCloudData = s.llm_anonymize_cloud_data
  }
  if (typeof s.telegram_enabled === 'boolean') next.telegramEnabled = s.telegram_enabled
  if (typeof s.telegram_chat_id === 'string') next.telegramChatId = s.telegram_chat_id
  if (typeof s.email_enabled === 'boolean') next.emailEnabled = s.email_enabled
  if (typeof s.smtp_host === 'string') next.smtpHost = s.smtp_host
  if (s.smtp_port) next.smtpPort = String(s.smtp_port)
  if (s.smtp_security === 'starttls' || s.smtp_security === 'ssl' || s.smtp_security === 'none') {
    next.smtpSecurity = s.smtp_security
  }
  if (typeof s.smtp_username === 'string') next.smtpUsername = s.smtp_username
  if (typeof s.smtp_verify_tls === 'boolean') next.smtpVerifyTls = s.smtp_verify_tls
  if (typeof s.email_from === 'string') next.emailFrom = s.email_from
  if (typeof s.email_to === 'string') next.emailTo = s.email_to
  if (
    s.email_min_severity === 'INFO' ||
    s.email_min_severity === 'WARNING' ||
    s.email_min_severity === 'CRITICAL'
  ) {
    next.emailMinSeverity = s.email_min_severity
  }

  if (includeFritzBox) {
    if (typeof s.fritzbox_host === 'string' && s.fritzbox_host) next.fbHost = s.fritzbox_host
    if (s.fritzbox_port) next.fbPort = String(s.fritzbox_port)
    if (typeof s.fritzbox_use_tls === 'boolean') next.fbUseTls = s.fritzbox_use_tls
    if (typeof s.fritzbox_user === 'string' && s.fritzbox_user) next.fbUser = s.fritzbox_user
    if (typeof s.fritzbox_router_name === 'string' && s.fritzbox_router_name) {
      next.fbRouterName = s.fritzbox_router_name
    }
  }

  return next
}

export function buildWizardCompletePayload(draft: WizardDraft): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    web_public_host: draft.hostIp.trim(),
    router_source: draft.routerSource,
    pfsense_double_nat_dmz: draft.routerSource === 'pfsense' ? draft.doubleNatDmz : false,
    pfsense_dmz_subnet:
      draft.routerSource === 'pfsense' && draft.doubleNatDmz ? draft.dmzSubnet.trim() : '',
    pfsense_wan_interfaces: draft.wanInterfaces.trim(),
    pfsense_interface_context: draft.interfaceContext.trim(),
    pfsense_gateway_ips: draft.gatewayIps.trim(),
    fritzbox_host: draft.fbHost.trim(),
    fritzbox_port: Number(draft.fbPort) || (draft.fbUseTls ? 49443 : 49000),
    fritzbox_use_tls: draft.fbUseTls,
    fritzbox_user: draft.fbUser.trim(),
    fritzbox_router_name: draft.fbRouterName.trim() || 'fritzbox',
    llm_provider: draft.llmProvider,
    anthropic_base_url: draft.anthropicBaseUrl.trim(),
    anthropic_model: draft.anthropicModel.trim(),
    llm_base_url: draft.llmBaseUrl.trim(),
    llm_model: draft.llmModel.trim(),
    llm_max_tokens: Number(draft.llmMaxTokens) || 2500,
    llm_reasoning_effort: draft.llmReasoningEffort,
    ai_report_language: draft.aiLanguage.trim() || 'Italian',
    llm_anonymize_cloud_data: draft.anonymizeCloudData,
    telegram_enabled: draft.telegramEnabled,
    telegram_chat_id: draft.telegramEnabled ? draft.telegramChatId.trim() : '',
    email_enabled: draft.emailEnabled,
    smtp_host: draft.smtpHost.trim(),
    smtp_port: Number(draft.smtpPort) || 587,
    smtp_security: draft.smtpSecurity,
    smtp_username: draft.smtpUsername.trim(),
    smtp_verify_tls: draft.smtpVerifyTls,
    email_from: draft.emailFrom.trim(),
    email_to: draft.emailTo.trim(),
    email_min_severity: draft.emailMinSeverity,
  }
  if (draft.fbPassword.trim()) payload.fritzbox_password = draft.fbPassword
  if (draft.anthropicApiKey.trim()) payload.anthropic_api_key = draft.anthropicApiKey.trim()
  if (draft.llmApiKey.trim()) payload.llm_api_key = draft.llmApiKey.trim()
  if (draft.telegramBotToken.trim()) payload.telegram_bot_token = draft.telegramBotToken.trim()
  if (draft.smtpPassword.trim()) payload.smtp_password = draft.smtpPassword
  return payload
}
