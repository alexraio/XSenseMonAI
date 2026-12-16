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

