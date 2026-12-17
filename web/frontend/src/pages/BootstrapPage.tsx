import { Eye, EyeOff, RotateCcw, Shield } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { EncryptedBackupRestoreModal } from '@/components/backup/EncryptedBackupModals'
import { Button, Card, Input, Select, useToast } from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useTheme, type ThemePreference } from '@/lib/theme'

const COMMON_TIMEZONES = [
  'UTC',
  'Europe/Rome',
  'Europe/Berlin',
  'Europe/London',
  'America/New_York',
  'America/Los_Angeles',
  'Asia/Tokyo',
]

export function BootstrapPage() {
  const navigate = useNavigate()
  const { refresh } = useAuth()
  const { pushToast } = useToast()
  const { preference, setPreference } = useTheme()

  const detectedTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [email, setEmail] = useState('')
  const [timezone, setTimezone] = useState(detectedTz)
  const [theme, setTheme] = useState<ThemePreference>(preference)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [restoreOpen, setRestoreOpen] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await api.bootstrapAdmin({
        username: username.trim(),
        password,
        email: email.trim(),
        timezone,
        theme,
      })
      setPreference(theme)
      await refresh()
      navigate('/wizard')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create administrator account')
    } finally {
      setSubmitting(false)
    }
  }

  const tzOptions = COMMON_TIMEZONES.includes(detectedTz)
    ? COMMON_TIMEZONES
    : [detectedTz, ...COMMON_TIMEZONES]

  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] px-4 py-10">
      <Card className="w-full max-w-md p-6">
        <div className="mb-5 flex items-center gap-3 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-[3px] bg-[var(--accent-soft)] text-[var(--accent)]">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-[16px] font-semibold tracking-wide uppercase">XSenseMon</h1>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Initial Administrator Bootstrap
            </p>
          </div>
        </div>

        <p className="mb-4 text-[13px] text-[var(--text-secondary)]">
          Create the local administrator account to unlock the guided setup wizard and control plane.
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="boot-username" className="mb-1 block text-[12.5px] font-medium">
              Username
            </label>
            <Input
              id="boot-username"
              name="username"
              type="text"
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              enterKeyHint="next"
              required
              minLength={2}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>

          <div>
            <label htmlFor="boot-password" className="mb-1 block text-[12.5px] font-medium">
              Password
            </label>
            <div className="relative">
              <Input
                id="boot-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                enterKeyHint="next"
                required
                minLength={8}
                placeholder="Minimum 8 characters"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="pr-9"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2 top-1.5 rounded p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="boot-email" className="mb-1 block text-[12.5px] font-medium">
              Email (optional)
            </label>
            <Input
              id="boot-email"
              name="email"
              type="email"
              autoComplete="email"
              spellCheck={false}
              placeholder="admin@example.local"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="boot-timezone" className="mb-1 block text-[12.5px] font-medium">
                Timezone
              </label>
              <Select
                id="boot-timezone"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="w-full"
              >
                {tzOptions.map((tz) => (
                  <option key={tz} value={tz}>
                    {tz}
                  </option>
                ))}
              </Select>
            </div>

            <div>
              <label htmlFor="boot-theme" className="mb-1 block text-[12.5px] font-medium">
                Interface Theme
              </label>
              <Select
                id="boot-theme"
                value={theme}
                onChange={(e) => {
                  const val = e.target.value as ThemePreference
                  setTheme(val)
                  setPreference(val)
                }}
                className="w-full"
              >
                <option value="dark">Dark</option>
                <option value="light">Light</option>
                <option value="system">System</option>
              </Select>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-[3px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12.5px] text-[var(--status-crit)]"
            >
              {error}
            </div>
          )}

          <Button type="submit" variant="primary" disabled={submitting} className="w-full">
            {submitting ? 'Creating account...' : 'Create Administrator & Continue'}
          </Button>
        </form>

        <div className="mt-5 border-t border-[var(--border-subtle)] pt-4">
          <p className="mb-2.5 text-center text-[12px] text-[var(--text-secondary)]">
            Migrating from another host or recovering from a backup?
          </p>
          <Button
            type="button"
            className="w-full"
            onClick={() => setRestoreOpen(true)}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Restore from Encrypted Backup (.xsb)
          </Button>
        </div>
      </Card>

      <EncryptedBackupRestoreModal
        open={restoreOpen}
        onOpenChange={setRestoreOpen}
        context="bootstrap"
        onRestored={(res) => {
          void (async () => {
            await refresh()
            pushToast(
              `Restored encrypted ${res.manifest.mode === 'full' ? 'full' : 'config-only'} backup. Sign in with your restored account.`,
              'ok',
            )
            navigate('/login')
          })()
        }}
      />
    </div>
  )
}
