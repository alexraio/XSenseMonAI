import { ArrowLeft, ArrowRight, CheckCircle2, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import {
  Badge,
  Button,
  Card,
  KeyValueRow,
  KeyValueTable,
  StatusDot,
} from '@/components/ui/Primitives'
import type { WizardDraft, WizardStatusBadge } from '@/components/wizard/wizardState'
import { api, ApiError, type ServiceStatusItem } from '@/lib/api'

interface ReviewApplyStepProps {
  draft: WizardDraft
  applying: boolean
  appliedVersion: number | null
  services: ServiceStatusItem[]
  smokeResult: WizardStatusBadge | null
  onSmokeResultChange: (result: WizardStatusBadge | null) => void
  setupCompleted: boolean
  onApply: () => void
  onBack: () => void
  onOpenDashboard: () => void
}

export function ReviewApplyStep({
  draft,
  applying,
  appliedVersion,
  services,
  smokeResult,
  onSmokeResultChange,
  setupCompleted,
  onApply,
  onBack,
  onOpenDashboard,
}: ReviewApplyStepProps) {
  const [runningSmoke, setRunningSmoke] = useState(false)

  const handleSmokeTest = async () => {
    setRunningSmoke(true)
    onSmokeResultChange(null)
    try {
      const res = await api.runSmokeTest(draft.routerSource)
      onSmokeResultChange(res)
    } catch (err) {
      onSmokeResultChange({
        ok: false,
        message: err instanceof ApiError ? err.message : 'Smoke test failed',
      })
    } finally {
      setRunningSmoke(false)
    }
  }

  return (
    <Card className="p-5 space-y-5">
      <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
        <CheckCircle2 className="h-4 w-4 text-[var(--accent)]" />
        <h2 className="text-[15px] font-semibold">5. Review, Hot-Reload &amp; Verify</h2>
      </div>

      <KeyValueTable>
        <KeyValueRow label="Primary Router">
          <Badge tone="info">{draft.routerSource.toUpperCase()}</Badge>
          {draft.routerSource === 'pfsense' && draft.doubleNatDmz && (
            <Badge tone="warn" className="ml-2">
              Double-NAT DMZ ({draft.dmzSubnet})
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
            {draft.llmProvider} /{' '}
            {draft.llmProvider === 'anthropic' ? draft.anthropicModel : draft.llmModel}
            {draft.llmReasoningEffort ? ` (effort=${draft.llmReasoningEffort})` : ''}
          </span>
        </KeyValueRow>
        <KeyValueRow label="Report Language">{draft.aiLanguage}</KeyValueRow>
        <KeyValueRow label="Notifications">
          {!draft.telegramEnabled && !draft.emailEnabled
            ? 'Web UI only'
            : [
                draft.telegramEnabled
                  ? `Telegram (${draft.telegramChatId || 'configured'})`
                  : '',
                draft.emailEnabled
                  ? `Email (${draft.emailTo || 'configured'}, >= ${draft.emailMinSeverity})`
                  : '',
              ]
                .filter(Boolean)
                .join(' + ')}
        </KeyValueRow>
      </KeyValueTable>

      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" onClick={onApply} disabled={applying}>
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
        <Button onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Button>
        <Button
          variant="primary"
          disabled={appliedVersion === null && !setupCompleted}
          onClick={onOpenDashboard}
        >
          Open Dashboard
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </Card>
  )
}
