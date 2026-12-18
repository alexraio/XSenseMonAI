import { ArrowLeft, ArrowRight, Cpu, ShieldCheck, Sparkles } from 'lucide-react'
import { useState } from 'react'
import {
  Badge,
  Button,
  Card,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  StatusDot,
  Switch,
  useToast,
} from '@/components/ui/Primitives'
import type {
  WizardDraft,
  WizardDraftPatch,
  WizardLlmTestResult,
} from '@/components/wizard/wizardState'
import { api, ApiError, type LocalLlmEndpoint } from '@/lib/api'
import { getReportLanguageOptions, isCloudLlmEndpoint } from '@/lib/constants'

interface AiEngineStepProps {
  draft: WizardDraft
  patchDraft: WizardDraftPatch
  localEndpoints: LocalLlmEndpoint[]
  onLocalEndpointsChange: (endpoints: LocalLlmEndpoint[]) => void
  llmTestResult: WizardLlmTestResult | null
  onLlmTestResultChange: (result: WizardLlmTestResult | null) => void
  onBack: () => void
  onNext: () => void
}

export function AiEngineStep({
  draft,
  patchDraft,
  localEndpoints,
  onLocalEndpointsChange,
  llmTestResult,
  onLlmTestResultChange,
  onBack,
  onNext,
}: AiEngineStepProps) {
  const { pushToast } = useToast()
  const [scanningLocalLlm, setScanningLocalLlm] = useState(false)
  const [testingLlm, setTestingLlm] = useState(false)

  const handleScanLocalLlm = async () => {
    setScanningLocalLlm(true)
    try {
      const res = await api.probeLocalLlm()
      onLocalEndpointsChange(res.endpoints)
    } finally {
      setScanningLocalLlm(false)
    }
  }

  const handleTestLlm = async () => {
    setTestingLlm(true)
    onLlmTestResultChange(null)
    try {
      const res = await api.testLlm({
        provider: draft.llmProvider,
        base_url: draft.llmProvider === 'anthropic' ? draft.anthropicBaseUrl : draft.llmBaseUrl,
        api_key: draft.llmProvider === 'anthropic' ? draft.anthropicApiKey : draft.llmApiKey,
        model: draft.llmProvider === 'anthropic' ? draft.anthropicModel : draft.llmModel,
        max_tokens: Number(draft.llmMaxTokens) || 2500,
      })
      onLlmTestResultChange(res)
    } catch (err) {
      onLlmTestResultChange({
        ok: false,
        message: err instanceof ApiError ? err.message : 'LLM test failed',
        models: [],
        warning: '',
      })
    } finally {
      setTestingLlm(false)
    }
  }

  const activeBaseUrl =
    draft.llmProvider === 'anthropic' ? draft.anthropicBaseUrl : draft.llmBaseUrl
  const isCloud = isCloudLlmEndpoint(draft.llmProvider, activeBaseUrl)

  return (
    <Card className="p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
        <div className="flex items-center gap-2.5">
          <Cpu className="h-4 w-4 text-[var(--accent)]" />
          <h2 className="text-[15px] font-semibold">3. AI Analysis Engine (LLM)</h2>
        </div>
        <Button size="sm" onClick={handleScanLocalLlm} disabled={scanningLocalLlm}>
          <Sparkles className="h-3.5 w-3.5" />
          {scanningLocalLlm ? 'Scanning Localhost...' : 'Scan Local Ollama / LM Studio'}
        </Button>
      </div>

      {localEndpoints.length > 0 && (
        <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 space-y-2">
          <div className="text-[12px] font-medium">Local LLM Discovery Results</div>
          {localEndpoints.map((ep) => (
            <div key={ep.base_url} className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
              <div className="flex items-center gap-2">
                <StatusDot status={ep.reachable ? 'running' : 'offline'} />
                <span className="font-medium">{ep.label}</span>
                <code className="font-mono text-[11.5px] text-[var(--text-secondary)]">{ep.base_url}</code>
              </div>
              {ep.reachable ? (
                <div className="flex flex-wrap gap-1.5">
                  {ep.models.slice(0, 5).map((m) => (
                    <Button
                      key={m}
                      size="sm"
                      onClick={() => {
                        patchDraft({
                          llmProvider: ep.provider as 'ollama' | 'openai',
                          llmBaseUrl: ep.base_url,
                          llmModel: m,
                        })
                        pushToast(`Selected ${m} (${ep.label})`, 'info')
                      }}
                    >
                      Use {m}
                    </Button>
                  ))}
                </div>
              ) : (
                <span className="text-[11.5px] text-[var(--text-muted)]">Not reachable</span>
              )}
            </div>
          ))}
        </div>
      )}

      <KeyValueTable>
        <KeyValueRow label="Provider">
          <Select
            value={draft.llmProvider}
            onChange={(e) => {
              const p = e.target.value as 'anthropic' | 'ollama' | 'openai' | 'openrouter'
              const updates: Partial<WizardDraft> = { llmProvider: p }
              if (p === 'ollama' && !draft.llmBaseUrl) {
                updates.llmBaseUrl = 'http://host.docker.internal:11434/v1'
              }
              if (p === 'openrouter') updates.llmBaseUrl = 'https://openrouter.ai/api/v1'
              if (p === 'openai' && !draft.llmBaseUrl) {
                updates.llmBaseUrl = 'http://host.docker.internal:1234/v1'
              }
              patchDraft(updates)
            }}
            className="w-full max-w-sm"
          >
            <option value="anthropic">MiniMax / Anthropic (/v1/messages)</option>
            <option value="ollama">Ollama (Local OpenAI API)</option>
            <option value="openai">LM Studio / vLLM / OpenAI</option>
            <option value="openrouter">OpenRouter Gateway</option>
          </Select>
        </KeyValueRow>

        {draft.llmProvider === 'anthropic' ? (
          <>
            <KeyValueRow label="Base URL">
              <Input
                value={draft.anthropicBaseUrl}
                onChange={(e) => patchDraft({ anthropicBaseUrl: e.target.value })}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="Model">
              <Input
                value={draft.anthropicModel}
                onChange={(e) => patchDraft({ anthropicModel: e.target.value })}
                placeholder="MiniMax-M2.5"
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="API Key">
              <Input
                type="password"
                value={draft.anthropicApiKey}
                onChange={(e) => patchDraft({ anthropicApiKey: e.target.value })}
                placeholder="Enter API key (or keep stored key)"
                className="max-w-md font-mono"
              />
            </KeyValueRow>
          </>
        ) : (
          <>
            <KeyValueRow label="Base URL">
              <Input
                value={draft.llmBaseUrl}
                onChange={(e) => patchDraft({ llmBaseUrl: e.target.value })}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="Model">
              <Input
                value={draft.llmModel}
                onChange={(e) => patchDraft({ llmModel: e.target.value })}
                placeholder="qwen2.5:14b"
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="API Key" hint="Optional for local Ollama / LM Studio.">
              <Input
                type="password"
                value={draft.llmApiKey}
                onChange={(e) => patchDraft({ llmApiKey: e.target.value })}
                placeholder="Optional for local models"
                className="max-w-md font-mono"
              />
            </KeyValueRow>
          </>
        )}

        <KeyValueRow label="Max Output Tokens" hint="Use 8192+ for reasoning models (MiniMax-M4, DeepSeek-R1).">
          <Input
            type="number"
            min={256}
            value={draft.llmMaxTokens}
            onChange={(e) => patchDraft({ llmMaxTokens: e.target.value })}
            className="w-32 tabular-nums font-mono"
          />
        </KeyValueRow>

        <KeyValueRow
          label="Reasoning / Thinking Effort"
          hint="Optional for reasoning models (MiniMax-M3.1/M4, Claude, OpenAI/OpenRouter). Leave default if unsupported."
        >
          <Select
            value={draft.llmReasoningEffort}
            onChange={(e) => patchDraft({ llmReasoningEffort: e.target.value })}
            className="w-52"
          >
            <option value="">Default (omitted)</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="xhigh">xhigh</option>
            <option value="max">max</option>
          </Select>
        </KeyValueRow>

        <KeyValueRow label="AI Report Language" hint="Language used inside generated security reports.">
          <Select
            value={draft.aiLanguage}
            onChange={(e) => patchDraft({ aiLanguage: e.target.value })}
            className="w-52"
          >
            {getReportLanguageOptions(draft.aiLanguage).map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Select>
        </KeyValueRow>

        <KeyValueRow
          label="Anonymize Data (Cloud Models)"
          helpTopic="cloud_anonymization"
          hint="Masks local IPs, CIDRs, own WAN IP, hostnames, MACs, WWNs, emails, and local usernames before sending data to cloud LLMs and restores real values locally."
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <Switch
              aria-label="Anonymize Data (Cloud Models)"
              checked={draft.anonymizeCloudData}
              onCheckedChange={(v) => patchDraft({ anonymizeCloudData: v })}
            />
            {!draft.anonymizeCloudData ? (
              <Badge tone="neutral">Disabled</Badge>
            ) : isCloud ? (
              <Badge tone="ok">
                <ShieldCheck className="h-3 w-3" />
                Active (Cloud)
              </Badge>
            ) : (
              <Badge tone="neutral">Bypassed (Local LLM)</Badge>
            )}
          </div>
        </KeyValueRow>
      </KeyValueTable>

      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={handleTestLlm} disabled={testingLlm}>
          {testingLlm ? 'Testing Connection...' : 'Test LLM Connection'}
        </Button>
        {llmTestResult && (
          <Badge tone={llmTestResult.ok ? 'ok' : 'crit'}>{llmTestResult.message}</Badge>
        )}
      </div>
      {llmTestResult?.warning && (
        <div className="rounded-[4px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn)]">
          {llmTestResult.warning}
        </div>
      )}

      <div className="flex justify-between pt-2">
        <Button onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Button>
        <Button variant="primary" onClick={onNext}>
          Next: Notifications
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </Card>
  )
}
