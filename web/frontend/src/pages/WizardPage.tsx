import { ArrowRight, Shield } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AppShell } from '@/components/layout/AppShell'
import {
  Button,
  Card,
  Input,
  KeyValueRow,
  KeyValueTable,
  useToast,
} from '@/components/ui/Primitives'
import { AiEngineStep } from '@/components/wizard/AiEngineStep'
import { NotificationsStep } from '@/components/wizard/NotificationsStep'
import { ReviewApplyStep } from '@/components/wizard/ReviewApplyStep'
import { RouterNetworkStep } from '@/components/wizard/RouterNetworkStep'
import {
  applySettingsToWizardDraft,
  buildWizardCompletePayload,
  createDefaultWizardDraft,
  WIZARD_STEPS,
  type WizardDraft,
  type WizardDraftPatch,
  type WizardLlmTestResult,
  type WizardStatusBadge,
} from '@/components/wizard/wizardState'
import {
  api,
  ApiError,
  type LocalLlmEndpoint,
  type PfSenseDiscoveryResult,
  type ServiceStatusItem,
} from '@/lib/api'
import { useAuth } from '@/lib/auth'

export function WizardPage() {
  const navigate = useNavigate()
  const { bootstrap, refresh } = useAuth()
  const { pushToast } = useToast()

  const [step, setStep] = useState(1)
  const [draft, setDraft] = useState<WizardDraft>(createDefaultWizardDraft)
  const patchDraft: WizardDraftPatch = (patch) => setDraft((prev) => ({ ...prev, ...patch }))

  const [importingEnv, setImportingEnv] = useState(false)
  const [importedNotice, setImportedNotice] = useState('')

  // Step 2: Discovery & probe statuses
  const [pfsenseDiscovery, setPfsenseDiscovery] = useState<PfSenseDiscoveryResult | null>(null)
  const [fbProbeResult, setFbProbeResult] = useState<WizardStatusBadge | null>(null)

  // Step 3: LLM discovery & test
  const [localEndpoints, setLocalEndpoints] = useState<LocalLlmEndpoint[]>([])
  const [llmTestResult, setLlmTestResult] = useState<WizardLlmTestResult | null>(null)

  // Step 4: Notification tests
  const [tgStatus, setTgStatus] = useState<WizardStatusBadge | null>(null)
  const [emailStatus, setEmailStatus] = useState<WizardStatusBadge | null>(null)

  // Step 5: Apply & Verify
  const [applying, setApplying] = useState(false)
  const [appliedVersion, setAppliedVersion] = useState<number | null>(null)
  const [services, setServices] = useState<ServiceStatusItem[]>([])
  const [smokeResult, setSmokeResult] = useState<WizardStatusBadge | null>(null)

  // Preload current settings if already partially populated
  useEffect(() => {
    void api
      .getSettings()
      .then((res) => {
        setDraft((prev) =>
          applySettingsToWizardDraft(prev, res.settings, {
            includeFritzBox: true,
            overwriteEmptyStrings: false,
          }),
        )
      })
      .catch(() => undefined)
  }, [])

  // Poll service sync status after applying on Step 5
  useEffect(() => {
    if (appliedVersion === null) return
    const load = () => {
      void api
        .getSystemStatus()
        .then((res) => setServices(res.services))
        .catch(() => undefined)
    }
    load()
    const timer = window.setInterval(load, 2500)
    return () => window.clearInterval(timer)
  }, [appliedVersion])

  const handleImportLegacyEnv = async () => {
    setImportingEnv(true)
    try {
      const res = await api.importLegacyEnv()
      if (res.imported) {
        setImportedNotice(`Imported ${res.imported_keys.length} settings from existing .env.`)
        setDraft((prev) =>
          applySettingsToWizardDraft(prev, res.settings, {
            includeFritzBox: false,
            overwriteEmptyStrings: true,
          }),
        )
        pushToast('Existing .env settings imported securely.', 'ok')
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to import .env', 'error')
    } finally {
      setImportingEnv(false)
    }
  }

  const handleCompleteWizard = async () => {
    setApplying(true)
    try {
      const payload = buildWizardCompletePayload(draft)
      const res = await api.completeWizard(payload)
      setAppliedVersion(res.config_version)
      await refresh()
      pushToast(`Configuration applied (v${res.config_version}). Services hot-reloading.`, 'ok')
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to apply configuration', 'error')
    } finally {
      setApplying(false)
    }
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-4xl px-4 py-6 sm:px-6">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[17px] font-semibold">Guided Setup Wizard</h1>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Configure telemetry ingestion, Double-NAT topology, AI engine, and alerting with automatic hot-reload.
            </p>
          </div>
          {bootstrap?.setup_completed && (
            <Button size="sm" onClick={() => navigate('/dashboard')}>
              Return to Dashboard
            </Button>
          )}
        </div>

        {/* Stepper */}
        <div className="mb-6 grid grid-cols-5 gap-2">
          {WIZARD_STEPS.map((s) => {
            const active = s.id === step
            const done = s.id < step || appliedVersion !== null
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => setStep(s.id)}
                className={`flex items-center gap-2 rounded-[3px] border px-3 py-2 text-left text-[12px] transition-colors cursor-pointer ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)] font-medium'
                    : done
                      ? 'border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)]/50 text-[var(--text-muted)]'
                }`}
              >
                <span
                  className={`tabular-nums flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold ${
                    active
                      ? 'bg-[var(--accent)] text-white'
                      : done
                        ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok)]'
                        : 'bg-[var(--bg-surface-alt)] text-[var(--text-secondary)]'
                  }`}
                >
                  {s.id}
                </span>
                <span className="truncate hidden sm:inline">{s.label}</span>
              </button>
            )
          })}
        </div>

        {/* Legacy .env 1-click import banner */}
        {bootstrap?.has_legacy_env && (
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-[4px] border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-4 py-3">
            <div>
              <div className="text-[13px] font-medium">
                {importedNotice || 'Existing .env configuration detected on this host.'}
              </div>
              <div className="text-[12px] text-[var(--text-secondary)]">
                Import your existing keys, LLM provider, and network settings in one click.
              </div>
            </div>
            <Button
              size="sm"
              variant="primary"
              disabled={importingEnv}
              onClick={handleImportLegacyEnv}
            >
              {importingEnv ? 'Importing...' : 'Import .env Settings'}
            </Button>
          </div>
        )}

        {/* Step 1: Welcome & Host */}
        {step === 1 && (
          <Card className="p-5 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
              <Shield className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[15px] font-semibold">1. Host Identity &amp; Access</h2>
            </div>

            <KeyValueTable>
              <KeyValueRow
                label="Host LAN IP / Hostname"
                hint="Used in pfSense syslog forwarding instructions and HTTPS SAN certificates."
              >
                <Input
                  value={draft.hostIp}
                  onChange={(e) => patchDraft({ hostIp: e.target.value })}
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Syslog Target (pfSense)">
                <code className="font-mono text-[12.5px]">
                  {draft.hostIp || '192.168.1.10'}:5140 (UDP)
                </code>
              </KeyValueRow>
              <KeyValueRow label="Endpoint Agent Ingest">
                <code className="font-mono text-[12.5px]">
                  http://{draft.hostIp || '192.168.1.10'}:5142/v1/events
                </code>
              </KeyValueRow>
            </KeyValueTable>

            <div className="flex justify-end pt-2">
              <Button variant="primary" onClick={() => setStep(2)}>
                Next: Router &amp; Network
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Card>
        )}

        {/* Step 2: Router & Network (incl. pfSense + Upstream FRITZ!Box DMZ) */}
        {step === 2 && (
          <RouterNetworkStep
            draft={draft}
            patchDraft={patchDraft}
            pfsenseDiscovery={pfsenseDiscovery}
            onPfSenseDiscoveryChange={setPfsenseDiscovery}
            fbProbeResult={fbProbeResult}
            onFbProbeResultChange={setFbProbeResult}
            onBack={() => setStep(1)}
            onNext={() => setStep(3)}
          />
        )}

        {/* Step 3: AI Engine */}
        {step === 3 && (
          <AiEngineStep
            draft={draft}
            patchDraft={patchDraft}
            localEndpoints={localEndpoints}
            onLocalEndpointsChange={setLocalEndpoints}
            llmTestResult={llmTestResult}
            onLlmTestResultChange={setLlmTestResult}
            onBack={() => setStep(2)}
            onNext={() => setStep(4)}
          />
        )}

        {/* Step 4: Notifications (Telegram & Email SMTP) */}
        {step === 4 && (
          <NotificationsStep
            draft={draft}
            patchDraft={patchDraft}
            tgStatus={tgStatus}
            onTgStatusChange={setTgStatus}
            emailStatus={emailStatus}
            onEmailStatusChange={setEmailStatus}
            onBack={() => setStep(3)}
            onNext={() => setStep(5)}
          />
        )}

        {/* Step 5: Apply & Verify */}
        {step === 5 && (
          <ReviewApplyStep
            draft={draft}
            applying={applying}
            appliedVersion={appliedVersion}
            services={services}
            smokeResult={smokeResult}
            onSmokeResultChange={setSmokeResult}
            setupCompleted={Boolean(bootstrap?.setup_completed)}
            onApply={handleCompleteWizard}
            onBack={() => setStep(4)}
            onOpenDashboard={() => navigate('/dashboard')}
          />
        )}
      </div>
    </AppShell>
  )
}
