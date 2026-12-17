import { Eye, EyeOff, Moon, Shield, Sun } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Button, Card, Input } from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useTheme } from '@/lib/theme'

export function LoginPage() {
  const navigate = useNavigate()
  const { refresh, bootstrap } = useAuth()
  const { resolved, toggleQuick } = useTheme()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await api.login({ username: username.trim(), password })
      await refresh()
      navigate(bootstrap?.setup_completed ? '/dashboard' : '/wizard')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign in failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[var(--bg-canvas)] px-4">
      <div className="mb-3 flex w-full max-w-sm justify-end">
        <button
          type="button"
          onClick={toggleQuick}
          className="inline-flex items-center gap-1.5 rounded-[3px] px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface)] cursor-pointer"
        >
          {resolved === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          <span>{resolved === 'dark' ? 'Switch to Light' : 'Switch to Dark'}</span>
        </button>
      </div>

      <Card className="w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-3 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-[3px] bg-[var(--accent-soft)] text-[var(--accent)]">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-[16px] font-semibold tracking-wider uppercase">XSenseMon</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Network &amp; Endpoint Security Control Plane
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="login-username" className="mb-1 block text-[12.5px] font-medium">
              Username
            </label>
            <Input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              enterKeyHint="next"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>

          <div>
            <label htmlFor="login-password" className="mb-1 block text-[12.5px] font-medium">
              Password
            </label>
            <div className="relative">
              <Input
                id="login-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                enterKeyHint="done"
                required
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

          {error && (
            <div
              role="alert"
              className="rounded-[3px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12.5px] text-[var(--status-crit)]"
            >
              {error}
            </div>
          )}

          <Button type="submit" variant="primary" disabled={submitting} className="w-full">
            {submitting ? 'Signing in...' : 'Sign In'}
          </Button>
        </form>
      </Card>
    </div>
  )
}
