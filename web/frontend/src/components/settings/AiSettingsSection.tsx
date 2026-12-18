import { ShieldCheck } from 'lucide-react'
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
import { api } from '@/lib/api'
import { getReportLanguageOptions, isCloudLlmEndpoint } from '@/lib/constants'
import {
  type OpenSecretModalFn,
  type SettingsFormAccess,
  type TestBadgeState,
} from '@/components/settings/types'

interface AiSettingsSectionProps {
  formAccess: SettingsFormAccess
  onOpenSecretModal: OpenSecretModalFn
  resetCounter: number
}

export function AiSettingsSection({
  formAccess,
  onOpenSecretModal,
  resetCounter,
}: AiSettingsSectionProps) {
  const { setVal, strVal, boolVal, numVal } = formAccess
  const [testOutput, setTestOutput] = useState<TestBadgeState | null>(null)
  const [chatTestOutput, setChatTestOutput] = useState<TestBadgeState | null>(null)

  useEffect(() => {
    setTestOutput(null)
    setChatTestOutput(null)
  }, [resetCounter])

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-[15px] font-semibold">AI Analysis Engine</h1>
        <Button
          size="sm"
          onClick={async () => {
            const prov = strVal('llm_provider', 'anthropic')
            const res = await api.testLlm({
              provider: prov,
              base_url: prov === 'anthropic' ? strVal('anthropic_base_url') : strVal('llm_base_url'),
              api_key: '',
              model: prov === 'anthropic' ? strVal('anthropic_model') : strVal('llm_model'),
              max_tokens: numVal('llm_max_tokens', 2500),
            })
            setTestOutput({ tone: res.ok ? 'ok' : 'crit', text: res.message })
          }}
        >
          Test LLM Connection
        </Button>
      </div>

      {testOutput && <Badge tone={testOutput.tone}>{testOutput.text}</Badge>}

      <KeyValueTable>
        <KeyValueRow label="LLM Provider">
          <Select
            value={strVal('llm_provider', 'anthropic')}
            onChange={(e) => setVal('llm_provider', e.target.value)}
            className="w-60"
          >
            <option value="anthropic">MiniMax / Anthropic</option>
            <option value="ollama">Ollama (Local)</option>
            <option value="openai">LM Studio / vLLM / OpenAI</option>
            <option value="openrouter">OpenRouter</option>
          </Select>
        </KeyValueRow>

        {strVal('llm_provider', 'anthropic') === 'anthropic' ? (
          <>
            <KeyValueRow label="Anthropic Base URL">
              <Input
                value={strVal('anthropic_base_url')}
                onChange={(e) => setVal('anthropic_base_url', e.target.value)}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="Anthropic Model">
              <Input
                value={strVal('anthropic_model')}
                onChange={(e) => setVal('anthropic_model', e.target.value)}
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow
              label="Anthropic / MiniMax API Key"
              action={
                <Button
                  size="sm"
                  onClick={() => onOpenSecretModal('anthropic_api_key', 'Anthropic / MiniMax API Key')}
                >
                  Change...
                </Button>
              }
            >
              <span className="font-mono text-[var(--text-secondary)]">
                {boolVal('has_anthropic_api_key') ? strVal('anthropic_api_key') : 'Not set'}
              </span>
            </KeyValueRow>
          </>
        ) : (
          <>
            <KeyValueRow label="LLM Base URL">
              <Input
                value={strVal('llm_base_url')}
                onChange={(e) => setVal('llm_base_url', e.target.value)}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="LLM Model">
              <Input
                value={strVal('llm_model')}
                onChange={(e) => setVal('llm_model', e.target.value)}
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow
              label="LLM API Key"
              action={
                <Button size="sm" onClick={() => onOpenSecretModal('llm_api_key', 'LLM API Key')}>
                  Change...
                </Button>
              }
            >
              <span className="font-mono text-[var(--text-secondary)]">
                {boolVal('has_llm_api_key') ? strVal('llm_api_key') : 'Not set'}
              </span>
            </KeyValueRow>
          </>
        )}

        <KeyValueRow label="Reasoning Effort" helpTopic="llm_reasoning_effort">
          <Select
            value={strVal('llm_reasoning_effort')}
            onChange={(e) => setVal('llm_reasoning_effort', e.target.value)}
            className="w-44"
          >
            <option value="">Default (omitted)</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="xhigh">xhigh</option>
            <option value="max">max</option>
          </Select>
        </KeyValueRow>
        <KeyValueRow label="Max Output Tokens">
          <Input
            type="number"
            min={256}
            value={numVal('llm_max_tokens', 2500)}
            onChange={(e) => setVal('llm_max_tokens', Number(e.target.value))}
            className="w-32 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow label="HTTP Timeout (seconds)">
          <Input
            type="number"
            min={5}
            value={numVal('llm_timeout_seconds', 90)}
            onChange={(e) => setVal('llm_timeout_seconds', Number(e.target.value))}
            className="w-32 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow
          label="Structured Output (JSON Schema)"
          helpTopic="llm_structured_output"
        >
          <Switch
            checked={boolVal('llm_structured_output', true)}
            onCheckedChange={(v) => setVal('llm_structured_output', v)}
          />
        </KeyValueRow>
        <KeyValueRow label="Report Language">
          <Select
            aria-label="Report Language"
            value={strVal('ai_report_language', 'Italian')}
            onChange={(e) => setVal('ai_report_language', e.target.value)}
            className="w-52"
          >
            {getReportLanguageOptions(strVal('ai_report_language', 'Italian')).map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Select>
        </KeyValueRow>
        <KeyValueRow label="GeoIP &amp; ASN Enrichment">
          <Switch
            checked={boolVal('enable_geoip', true)}
            onCheckedChange={(v) => setVal('enable_geoip', v)}
          />
        </KeyValueRow>
        <KeyValueRow
          label="Anonymize Data (Cloud Models)"
          helpTopic="cloud_anonymization"
          hint="Replaces local IPs, CIDRs, own WAN IP, hostnames, MACs, WWNs, emails, and local usernames with stand-ins (LAN-IP-1, HOST-1, MAC-1...) before sending data to cloud LLMs, and restores real values locally. Automatically bypassed for local LLMs."
        >
          {(() => {
            const anonEnabled = boolVal('llm_anonymize_cloud_data', true)
            const prov = strVal('llm_provider', 'anthropic')
            const baseUrl =
              prov === 'anthropic'
                ? strVal('anthropic_base_url', 'https://api.minimax.io/anthropic')
                : strVal('llm_base_url')
            const isCloud = isCloudLlmEndpoint(prov, baseUrl)
            return (
              <div className="flex flex-wrap items-center gap-2.5">
                <Switch
                  aria-label="Anonymize Data (Cloud Models)"
                  checked={anonEnabled}
                  onCheckedChange={(v) => setVal('llm_anonymize_cloud_data', v)}
                />
                {!anonEnabled ? (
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
            )
          })()}
        </KeyValueRow>
      </KeyValueTable>

      <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-[14px] font-semibold">AI Assistant (XSenseBot)</h2>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Read-only interactive SOC chatbot widget for querying logs, devices, rules,
              and reports.
            </p>
          </div>
          {boolVal('chat_use_custom_llm') && (
            <Button
              size="sm"
              onClick={async () => {
                const prov = strVal('chat_llm_provider', 'anthropic')
                const res = await api.testChatLlm({
                  provider: prov,
                  base_url: strVal('chat_llm_base_url'),
                  api_key: '',
                  model: strVal('chat_llm_model'),
                  max_tokens: numVal('llm_max_tokens', 2500),
                })
                setChatTestOutput({ tone: res.ok ? 'ok' : 'crit', text: res.message })
              }}
            >
              Test Assistant LLM
            </Button>
          )}
        </div>

        {chatTestOutput && <Badge tone={chatTestOutput.tone}>{chatTestOutput.text}</Badge>}

        <KeyValueTable>
          <KeyValueRow
            label="Enable AI Assistant"
            hint="Shows the floating XSenseBot widget in the bottom-right corner."
          >
            <Switch
              checked={boolVal('chat_enabled', true)}
              onCheckedChange={(v) => setVal('chat_enabled', v)}
            />
          </KeyValueRow>
          <KeyValueRow
            label="Allow Read-Only Users"
            helpTopic="xsensebot_readonly"
            hint="Off = Administrators only. Enable carefully with cloud APIs, as interactive queries consume tokens."
          >
            <Switch
              checked={boolVal('chat_allow_readonly', false)}
              onCheckedChange={(v) => setVal('chat_allow_readonly', v)}
            />
          </KeyValueRow>
          <KeyValueRow
            label="Use Separate LLM Provider for Assistant"
            hint="Off = inherit the Analyzer LLM provider and model above. Enable to mix local/cloud models."
          >
            <Switch
              checked={boolVal('chat_use_custom_llm', false)}
              onCheckedChange={(v) => setVal('chat_use_custom_llm', v)}
            />
          </KeyValueRow>

          {boolVal('chat_use_custom_llm') && (
            <>
              <KeyValueRow label="Assistant LLM Provider">
                <Select
                  value={strVal('chat_llm_provider', 'anthropic')}
                  onChange={(e) => setVal('chat_llm_provider', e.target.value)}
                  className="w-60"
                >
                  <option value="anthropic">MiniMax / Anthropic</option>
                  <option value="ollama">Ollama (Local)</option>
                  <option value="openai">LM Studio / vLLM / OpenAI</option>
                  <option value="openrouter">OpenRouter</option>
                </Select>
              </KeyValueRow>
              <KeyValueRow
                label="Assistant Base URL"
                hint="Optional for standard endpoints (defaults to provider standard URL)."
              >
                <Input
                  value={strVal('chat_llm_base_url')}
                  onChange={(e) => setVal('chat_llm_base_url', e.target.value)}
                  placeholder={
                    strVal('chat_llm_provider', 'anthropic') === 'anthropic'
                      ? 'https://api.minimax.io/anthropic'
                      : strVal('chat_llm_provider') === 'ollama'
                        ? 'http://host.docker.internal:11434/v1'
                        : strVal('chat_llm_provider') === 'openai'
                          ? 'http://host.docker.internal:1234/v1'
                          : 'https://openrouter.ai/api/v1'
                  }
                  className="font-mono"
                />
              </KeyValueRow>
              <KeyValueRow label="Assistant Model">
                <Input
                  value={strVal('chat_llm_model')}
                  onChange={(e) => setVal('chat_llm_model', e.target.value)}
                  placeholder="e.g. MiniMax-M2.5 or qwen2.5:14b"
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
              <KeyValueRow
                label="Assistant API Key"
                action={
                  <Button
                    size="sm"
                    onClick={() => onOpenSecretModal('chat_llm_api_key', 'Assistant LLM API Key')}
                  >
                    Change...
                  </Button>
                }
              >
                <span className="font-mono text-[var(--text-secondary)]">
                  {boolVal('has_chat_llm_api_key') ? strVal('chat_llm_api_key') : 'Not set'}
                </span>
              </KeyValueRow>
              <KeyValueRow
                label="Cloud Anonymization Status"
                hint="Follows the global 'Anonymize Data (Cloud Models)' toggle above for this Assistant endpoint."
              >
                {(() => {
                  const anonEnabled = boolVal('llm_anonymize_cloud_data', true)
                  const chatProv = strVal('chat_llm_provider', 'anthropic')
                  const chatBase = strVal('chat_llm_base_url')
                  const isChatCloud = isCloudLlmEndpoint(chatProv, chatBase)
                  if (!anonEnabled) {
                    return <Badge tone="neutral">Disabled globally</Badge>
                  }
                  if (isChatCloud) {
                    return (
                      <Badge tone="ok">
                        <ShieldCheck className="h-3 w-3" />
                        Active (Cloud)
                      </Badge>
                    )
                  }
                  return <Badge tone="neutral">Bypassed (Local LLM)</Badge>
                })()}
              </KeyValueRow>
            </>
          )}
        </KeyValueTable>
      </div>
    </div>
  )
}
