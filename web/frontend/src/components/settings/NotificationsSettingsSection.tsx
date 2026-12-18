import { Mail } from 'lucide-react'
import { useEffect, useState } from 'react'
import {
  Badge,
  Button,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  Switch,
} from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'
import { SMTP_PRESETS } from '@/lib/constants'
import {
  type OpenSecretModalFn,
  type SettingsFormAccess,
  type TestBadgeState,
} from '@/components/settings/types'

interface NotificationsSettingsSectionProps {
  formAccess: SettingsFormAccess
  onOpenSecretModal: OpenSecretModalFn
  resetCounter: number
}

export function NotificationsSettingsSection({
  formAccess,
  onOpenSecretModal,
  resetCounter,
}: NotificationsSettingsSectionProps) {
  const { setVal, patchForm, strVal, boolVal, numVal } = formAccess
  const [telegramTestOutput, setTelegramTestOutput] = useState<TestBadgeState | null>(null)
  const [emailTestOutput, setEmailTestOutput] = useState<TestBadgeState | null>(null)
  const [testingEmail, setTestingEmail] = useState(false)
  const [smtpPresetHint, setSmtpPresetHint] = useState('')

  useEffect(() => {
    setTelegramTestOutput(null)
  }, [resetCounter])

  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-[15px] font-semibold">Telegram Bot</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Real-time mobile security alerts via Telegram Bot API.
            </p>
          </div>
          {boolVal('telegram_enabled') && (
            <Button
              size="sm"
              onClick={async () => {
                const res = await api.testTelegram('', strVal('telegram_chat_id'))
                setTelegramTestOutput({ tone: res.ok ? 'ok' : 'crit', text: res.message })
              }}
            >
              Send Test Message
            </Button>
          )}
        </div>

        {telegramTestOutput && (
          <Badge tone={telegramTestOutput.tone}>{telegramTestOutput.text}</Badge>
        )}

        <KeyValueTable>
          <KeyValueRow
            label="Enable Telegram Delivery"
            hint="When all channels are disabled, reports are saved in the Web UI and Loki only."
          >
            <Switch
              checked={boolVal('telegram_enabled')}
              onCheckedChange={(v) => setVal('telegram_enabled', v)}
            />
          </KeyValueRow>
          <KeyValueRow
            label="Telegram Bot Token"
            action={
              <Button
                size="sm"
                onClick={() => onOpenSecretModal('telegram_bot_token', 'Telegram Bot Token')}
              >
                Change...
              </Button>
            }
          >
            <span className="font-mono text-[var(--text-secondary)]">
              {boolVal('has_telegram_bot_token') ? strVal('telegram_bot_token') : 'Not set'}
            </span>
          </KeyValueRow>
          <KeyValueRow
            label="Telegram Chat ID"
            action={
              <Button
                size="sm"
                onClick={async () => {
                  const res = await api.discoverTelegramChatId('')
                  if (res.ok && res.chat_id) setVal('telegram_chat_id', res.chat_id)
                  setTelegramTestOutput({ tone: res.ok ? 'ok' : 'warn', text: res.message })
                }}
              >
                Auto-Detect
              </Button>
            }
          >
            <Input
              value={strVal('telegram_chat_id')}
              onChange={(e) => setVal('telegram_chat_id', e.target.value)}
              className="max-w-xs font-mono"
            />
          </KeyValueRow>
          <KeyValueRow label="Raw Fallback Alert on AI Failure">
            <Switch
              checked={boolVal('telegram_enable_raw_fallback', true)}
              onCheckedChange={(v) => setVal('telegram_enable_raw_fallback', v)}
            />
          </KeyValueRow>
        </KeyValueTable>
      </div>

      <div className="space-y-4 border-t border-[var(--border-subtle)] pt-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-[15px] font-semibold">
              <Mail className="h-4 w-4 text-[var(--accent)]" />
              <span>Email (SMTP)</span>
            </h2>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Automatic severity-filtered email alerts and on-demand report forwarding via SMTP.
            </p>
          </div>
          <Button
            size="sm"
            disabled={testingEmail}
            onClick={async () => {
              setTestingEmail(true)
              setEmailTestOutput(null)
              try {
                const res = await api.testEmail({
                  smtp_host: strVal('smtp_host'),
                  smtp_port: numVal('smtp_port', 587),
                  smtp_security: strVal('smtp_security', 'starttls'),
                  smtp_username: strVal('smtp_username'),
                  smtp_password: '',
                  smtp_verify_tls: boolVal('smtp_verify_tls', true),
                  email_from: strVal('email_from'),
                  email_to: strVal('email_to'),
                  email_subject_prefix: strVal('email_subject_prefix'),
                })
                setEmailTestOutput({ tone: res.ok ? 'ok' : 'crit', text: res.message })
              } catch (err) {
                setEmailTestOutput({
                  tone: 'crit',
                  text: err instanceof ApiError ? err.message : 'SMTP test failed',
                })
              } finally {
                setTestingEmail(false)
              }
            }}
          >
            <Mail className="h-3.5 w-3.5" />
            {testingEmail ? 'Sending Test...' : 'Send Test Email'}
          </Button>
        </div>

        {emailTestOutput && (
          <Badge tone={emailTestOutput.tone}>{emailTestOutput.text}</Badge>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-[var(--text-secondary)]">Quick Presets:</span>
          {SMTP_PRESETS.map((preset) => (
            <Button
              key={preset.id}
              size="sm"
              onClick={() => {
                patchForm((prev) => ({
                  ...prev,
                  smtp_host: preset.host,
                  smtp_port: preset.port,
                  smtp_security: preset.security,
                  smtp_verify_tls: preset.security !== 'none',
                }))
                setSmtpPresetHint(preset.hint)
              }}
            >
              {preset.label}
            </Button>
          ))}
        </div>
        {smtpPresetHint && (
          <p className="text-[12px] text-[var(--text-secondary)]">{smtpPresetHint}</p>
        )}

        <KeyValueTable>
          <KeyValueRow
            label="Enable Automatic Email Alerts"
            hint="On-demand 'Send via Email' in Reports works anytime SMTP host & sender are configured."
          >
            <Switch
              checked={boolVal('email_enabled')}
              onCheckedChange={(v) => setVal('email_enabled', v)}
            />
          </KeyValueRow>
          <KeyValueRow
            label="Minimum Email Severity"
            hint="Suppresses lower-severity automatic emails to avoid inbox noise."
          >
            <Select
              aria-label="Minimum Email Severity"
              value={strVal('email_min_severity', 'WARNING')}
              onChange={(e) => setVal('email_min_severity', e.target.value)}
              className="w-44"
            >
              <option value="INFO">INFO (All reports)</option>
              <option value="WARNING">WARNING &amp; CRITICAL</option>
              <option value="CRITICAL">CRITICAL only</option>
            </Select>
          </KeyValueRow>
          <KeyValueRow label="SMTP Host">
            <Input
              value={strVal('smtp_host')}
              onChange={(e) => setVal('smtp_host', e.target.value)}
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
                value={numVal('smtp_port', 587)}
                onChange={(e) => setVal('smtp_port', Number(e.target.value))}
                className="w-28 font-mono tabular-nums"
              />
              <Select
                aria-label="SMTP Security"
                value={strVal('smtp_security', 'starttls')}
                onChange={(e) => {
                  const sec = e.target.value
                  patchForm((prev) => ({
                    ...prev,
                    smtp_security: sec,
                    smtp_port:
                      sec === 'ssl'
                        ? 465
                        : sec === 'starttls'
                          ? 587
                          : prev.smtp_port === 465 || prev.smtp_port === 587
                            ? 25
                            : prev.smtp_port,
                  }))
                }}
                className="w-44"
              >
                <option value="starttls">STARTTLS (587)</option>
                <option value="ssl">SSL / TLS (465)</option>
                <option value="none">Plain / LAN Relay (25)</option>
              </Select>
            </div>
          </KeyValueRow>
          {strVal('smtp_security', 'starttls') !== 'none' && (
            <KeyValueRow
              label="Verify TLS Certificate"
              hint="Disable only for self-signed internal LAN relays."
            >
              <Switch
                checked={boolVal('smtp_verify_tls', true)}
                onCheckedChange={(v) => setVal('smtp_verify_tls', v)}
              />
            </KeyValueRow>
          )}
          <KeyValueRow label="SMTP Username" hint="Leave empty for unauthenticated LAN relays.">
            <Input
              value={strVal('smtp_username')}
              onChange={(e) => setVal('smtp_username', e.target.value)}
              placeholder="alerts@example.com"
              className="max-w-xs font-mono"
            />
          </KeyValueRow>
          <KeyValueRow
            label="SMTP Password / App Password"
            action={
              <Button
                size="sm"
                onClick={() => onOpenSecretModal('smtp_password', 'SMTP Password')}
              >
                Change...
              </Button>
            }
          >
            <span className="font-mono text-[var(--text-secondary)]">
              {boolVal('has_smtp_password') ? strVal('smtp_password') : 'Not set'}
            </span>
          </KeyValueRow>
          <KeyValueRow label="Sender Address (From)" hint="Defaults to SMTP Username if empty.">
            <Input
              type="email"
              value={strVal('email_from')}
              onChange={(e) => setVal('email_from', e.target.value)}
              placeholder="alerts@example.com"
              className="max-w-xs font-mono"
            />
          </KeyValueRow>
          <KeyValueRow
            label="Recipients (To)"
            hint="Comma-separated email addresses."
          >
            <Input
              value={strVal('email_to')}
              onChange={(e) => setVal('email_to', e.target.value)}
              placeholder="admin@example.com, soc@example.com"
              className="font-mono"
            />
          </KeyValueRow>
          <KeyValueRow label="Subject Prefix (optional)">
            <Input
              value={strVal('email_subject_prefix')}
              onChange={(e) => setVal('email_subject_prefix', e.target.value)}
              placeholder="[HomeLab]"
              className="max-w-xs font-mono"
            />
          </KeyValueRow>
          <KeyValueRow label="Raw Fallback Alert on AI Failure">
            <Switch
              checked={boolVal('email_enable_raw_fallback', true)}
              onCheckedChange={(v) => setVal('email_enable_raw_fallback', v)}
            />
          </KeyValueRow>
        </KeyValueTable>
      </div>
    </div>
  )
}
