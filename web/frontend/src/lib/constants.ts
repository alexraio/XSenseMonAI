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
