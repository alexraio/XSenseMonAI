import { ArrowLeft, ArrowRight, Send } from 'lucide-react'
import { useState } from 'react'
import {
  Badge,
  Button,
  Card,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  Switch,
} from '@/components/ui/Primitives'
import type {
  WizardDraft,
  WizardDraftPatch,
  WizardStatusBadge,
} from '@/components/wizard/wizardState'
import { api, ApiError } from '@/lib/api'

interface NotificationsStepProps {
  draft: WizardDraft
  patchDraft: WizardDraftPatch
  tgStatus: WizardStatusBadge | null
  onTgStatusChange: (status: WizardStatusBadge | null) => void
  emailStatus: WizardStatusBadge | null
  onEmailStatusChange: (status: WizardStatusBadge | null) => void
  onBack: () => void
  onNext: () => void
}

export function NotificationsStep({
  draft,
  patchDraft,
  tgStatus,
  onTgStatusChange,
  emailStatus,
  onEmailStatusChange,
  onBack,
  onNext,
}: NotificationsStepProps) {
  const [tgBusy, setTgBusy] = useState(false)
  const [emailBusy, setEmailBusy] = useState(false)

  const handleVerifyTelegram = async () => {
    setTgBusy(true)
    try {
      const res = await api.verifyTelegram(draft.telegramBotToken)
      onTgStatusChange({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleDetectChatId = async () => {
    setTgBusy(true)
    try {
      const res = await api.discoverTelegramChatId(draft.telegramBotToken)
      if (res.ok && res.chat_id) {
        patchDraft({ telegramChatId: res.chat_id })
      }
      onTgStatusChange({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleTestTelegram = async () => {
    setTgBusy(true)
    try {
      const res = await api.testTelegram(draft.telegramBotToken, draft.telegramChatId)
      onTgStatusChange({ ok: res.ok, message: res.message })
    } finally {
      setTgBusy(false)
    }
  }

  const handleTestEmail = async () => {
    setEmailBusy(true)
    onEmailStatusChange(null)
    try {
      const res = await api.testEmail({
        smtp_host: draft.smtpHost.trim(),
        smtp_port: Number(draft.smtpPort) || 587,
        smtp_security: draft.smtpSecurity,
        smtp_username: draft.smtpUsername.trim(),
        smtp_password: draft.smtpPassword,
        smtp_verify_tls: draft.smtpVerifyTls,
        email_from: draft.emailFrom.trim(),
        email_to: draft.emailTo.trim(),
      })
      onEmailStatusChange({ ok: res.ok, message: res.message })
    } catch (err) {
      onEmailStatusChange({
        ok: false,
        message: err instanceof ApiError ? err.message : 'SMTP test failed',
      })
    } finally {
      setEmailBusy(false)
    }
  }

  return (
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
              checked={draft.telegramEnabled}
              onCheckedChange={(v) => patchDraft({ telegramEnabled: v })}
              aria-label="Enable Telegram Alerts"
            />
            <span className="text-[12.5px] text-[var(--text-secondary)]">
              {draft.telegramEnabled ? 'Telegram active' : 'Web UI only (can enable anytime in Settings)'}
            </span>
          </div>
        </KeyValueRow>

        {draft.telegramEnabled && (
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
                value={draft.telegramBotToken}
                onChange={(e) => patchDraft({ telegramBotToken: e.target.value })}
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
                value={draft.telegramChatId}
                onChange={(e) => patchDraft({ telegramChatId: e.target.value })}
                placeholder="e.g. 123456789"
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
          </>
        )}
      </KeyValueTable>

      {draft.telegramEnabled && (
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
                checked={draft.emailEnabled}
                onCheckedChange={(v) => patchDraft({ emailEnabled: v })}
                aria-label="Enable Email Alerts"
              />
              <span className="text-[12.5px] text-[var(--text-secondary)]">
                {draft.emailEnabled ? 'Email alerts active' : 'Disabled (can enable anytime in Settings)'}
              </span>
            </div>
          </KeyValueRow>

          {draft.emailEnabled && (
            <>
              <KeyValueRow label="SMTP Host">
                <Input
                  value={draft.smtpHost}
                  onChange={(e) => patchDraft({ smtpHost: e.target.value })}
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
                    value={draft.smtpPort}
                    onChange={(e) => patchDraft({ smtpPort: e.target.value })}
                    className="w-28 font-mono tabular-nums"
                  />
                  <Select
                    value={draft.smtpSecurity}
                    onChange={(e) => {
                      const sec = e.target.value as 'starttls' | 'ssl' | 'none'
                      const updates: Partial<WizardDraft> = { smtpSecurity: sec }
                      if (sec === 'ssl') updates.smtpPort = '465'
                      else if (sec === 'starttls') updates.smtpPort = '587'
                      else if (draft.smtpPort === '465' || draft.smtpPort === '587') {
                        updates.smtpPort = '25'
                      }
                      patchDraft(updates)
                    }}
                    className="w-44"
                  >
                    <option value="starttls">STARTTLS (587)</option>
                    <option value="ssl">SSL / TLS (465)</option>
                    <option value="none">Plain / LAN Relay (25)</option>
                  </Select>
                </div>
              </KeyValueRow>
              {draft.smtpSecurity !== 'none' && (
                <KeyValueRow label="Verify TLS Certificate">
                  <Switch
                    checked={draft.smtpVerifyTls}
                    onCheckedChange={(v) => patchDraft({ smtpVerifyTls: v })}
                    aria-label="Verify SMTP TLS Certificate"
                  />
                </KeyValueRow>
              )}
              <KeyValueRow label="SMTP Username" hint="Optional for unauthenticated LAN relays.">
                <Input
                  value={draft.smtpUsername}
                  onChange={(e) => patchDraft({ smtpUsername: e.target.value })}
                  placeholder="alerts@example.com"
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="SMTP Password" hint="Use an App Password for Gmail/iCloud/Outlook.">
                <Input
                  type="password"
                  value={draft.smtpPassword}
                  onChange={(e) => patchDraft({ smtpPassword: e.target.value })}
                  placeholder="Leave blank if already configured"
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Sender Address (From)">
                <Input
                  type="email"
                  value={draft.emailFrom}
                  onChange={(e) => patchDraft({ emailFrom: e.target.value })}
                  placeholder="alerts@example.com"
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Recipients (To)" hint="Comma-separated email addresses.">
                <Input
                  value={draft.emailTo}
                  onChange={(e) => patchDraft({ emailTo: e.target.value })}
                  placeholder="admin@example.com"
                  className="font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Minimum Severity">
                <Select
                  value={draft.emailMinSeverity}
                  onChange={(e) =>
                    patchDraft({
                      emailMinSeverity: e.target.value as 'INFO' | 'WARNING' | 'CRITICAL',
                    })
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

        {draft.emailEnabled && (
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
        <Button onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Button>
        <div className="flex gap-2">
          {!draft.telegramEnabled && !draft.emailEnabled && (
            <Button variant="primary" onClick={onNext}>
              Skip (Web UI Only)
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )}
          {(draft.telegramEnabled || draft.emailEnabled) && (
            <Button variant="primary" onClick={onNext}>
              Next: Review &amp; Apply
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )}
        </div>
      </div>
    </Card>
  )
}
