export interface LanguageOption {
  value: string
  label: string
}

export const REPORT_LANGUAGE_OPTIONS: readonly LanguageOption[] = [
  { value: 'English', label: 'English' },
  { value: 'Italian', label: 'Italian (Italiano)' },
  { value: 'French', label: 'French (Français)' },
  { value: 'German', label: 'German (Deutsch)' },
  { value: 'Spanish', label: 'Spanish (Español)' },
  { value: 'Portuguese', label: 'Portuguese (Português)' },
  { value: 'Dutch', label: 'Dutch (Nederlands)' },
  { value: 'Polish', label: 'Polish (Polski)' },
]

export function getReportLanguageOptions(currentValue?: string): LanguageOption[] {
  const trimmed = (currentValue || '').trim()
  if (!trimmed) {
    return [...REPORT_LANGUAGE_OPTIONS]
  }
  const normalized = trimmed.toLowerCase()
  const exists = REPORT_LANGUAGE_OPTIONS.some((opt) => opt.value.toLowerCase() === normalized)
  if (exists) {
    return [...REPORT_LANGUAGE_OPTIONS]
  }
  return [...REPORT_LANGUAGE_OPTIONS, { value: trimmed, label: trimmed }]
}

export interface SmtpPreset {
  id: string
  label: string
  host: string
  port: number
  security: 'starttls' | 'ssl' | 'none'
  hint: string
}

export const SMTP_PRESETS: readonly SmtpPreset[] = [
  {
    id: 'gmail',
    label: 'Gmail',
    host: 'smtp.gmail.com',
    port: 587,
    security: 'starttls',
    hint: 'Requires a Google App Password when 2-Step Verification is enabled.',
  },
  {
    id: 'icloud',
    label: 'iCloud Mail',
    host: 'smtp.mail.me.com',
    port: 587,
    security: 'starttls',
    hint: 'Use your Apple ID email and an app-specific password.',
  },
  {
    id: 'outlook',
    label: 'Outlook / M365',
    host: 'smtp.office365.com',
    port: 587,
    security: 'starttls',
    hint: 'Use your Microsoft account / M365 SMTP credentials (SMTP AUTH enabled).',
  },
  {
    id: 'fastmail',
    label: 'Fastmail',
    host: 'smtp.fastmail.com',
    port: 465,
    security: 'ssl',
    hint: 'Use a dedicated Fastmail app password with SMTP access.',
  },
  {
    id: 'lan',
    label: 'Local LAN Relay',
    host: '192.168.1.2',
    port: 25,
    security: 'none',
    hint: 'Unauthenticated internal Postfix/SMTP relay on your trusted LAN.',
  },
]

function isLocalIpv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4) return false
  const octets = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1))
  if (octets.some((n) => n < 0 || n > 255)) return false
  const [a, b] = octets
  if (a === 10 || a === 127 || a === 0) return true
  if (a === 192 && b === 168) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 169 && b === 254) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  return false
}

function isLocalIpv6(host: string): boolean {
  const low = host.toLowerCase()
  if (low === '::1' || low === '::') return true
  if (low.startsWith('fc') || low.startsWith('fd')) return true
  if (
    low.startsWith('fe8') ||
    low.startsWith('fe9') ||
    low.startsWith('fea') ||
    low.startsWith('feb')
  ) {
    return true
  }
  return false
}

export function isCloudLlmEndpoint(provider: string, baseUrl: string): boolean {
  const normProv = (provider || 'anthropic').trim().toLowerCase()
  const raw = (baseUrl || '').trim()
  if (!raw) {
    return normProv !== 'ollama'
  }
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`
  let host = ''
  try {
    host = new URL(withScheme).hostname.trim().toLowerCase()
  } catch {
    return true
  }
  if (!host) return true
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1)
  }
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '0.0.0.0' ||
    host === 'host.docker.internal'
  ) {
    return false
  }
  if (
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.home.arpa')
  ) {
    return false
  }
  if (isLocalIpv4(host) || isLocalIpv6(host)) {
    return false
  }
  return true
}

