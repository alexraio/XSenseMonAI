export type SectionId = 'router' | 'ai' | 'privacy' | 'notifications' | 'detection' | 'system'

export interface TestBadgeState {
  tone: 'ok' | 'warn' | 'crit'
  text: string
}

export interface SettingsFormAccess {
  setVal: (key: string, value: unknown) => void
  patchForm: (updater: (prev: Record<string, unknown>) => Record<string, unknown>) => void
  strVal: (key: string, fallback?: string) => string
  boolVal: (key: string, fallback?: boolean) => boolean
  numVal: (key: string, fallback?: number) => number
}

export type OpenSecretModalFn = (key: string, label: string) => void
