import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Bell,
  Cpu,
  Download,
  Network,
  Plus,
  Radar,
  RefreshCw,
  Server,
  ShieldCheck,
  Sliders,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AppShell } from '@/components/layout/AppShell'
import {
  Badge,
  Button,
  DataTableWrapper,
  Input,
  KeyValueRow,
  KeyValueTable,
  ModalDialog,
  Select,
  StatusDot,
  Switch,
  TabsBar,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError, type PfSenseDiscoveredInterface } from '@/lib/api'

type SectionId = 'router' | 'ai' | 'notifications' | 'detection' | 'system'

export function SettingsPage() {
  const navigate = useNavigate()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [section, setSection] = useState<SectionId>('router')
  const [form, setForm] = useState<Record<string, unknown>>({})
  const [secretModal, setSecretModal] = useState<{
    key: string
    label: string
    value: string
  } | null>(null)
  const [testOutput, setTestOutput] = useState<{ tone: 'ok' | 'warn' | 'crit'; text: string } | null>(
    null,
  )
  const [discoveryHours, setDiscoveryHours] = useState(24)
  const [ifaceDrafts, setIfaceDrafts] = useState<Record<string, { label: string; cidr: string }>>({})

  const { data: settingsData, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: api.getSettings,
  })

  const { data: statusData, refetch: refetchStatus } = useQuery({
    queryKey: ['system-status'],
    queryFn: api.getSystemStatus,
    refetchInterval: 5000,
  })

  const routerIsPfSense = String(form.router_source ?? 'pfsense') === 'pfsense'
  const {
    data: discoveredIfaces,
    isFetching: isScanningIfaces,
    refetch: refetchDiscoveredIfaces,
  } = useQuery({
    queryKey: ['discovered-pfsense-interfaces', discoveryHours],
    queryFn: () => api.getDiscoveredPfSenseInterfaces(discoveryHours),
    enabled: routerIsPfSense,
    refetchInterval: 30000,
  })

  useEffect(() => {
    if (!discoveredIfaces?.interfaces) return
    setIfaceDrafts((prev) => {
      const next = { ...prev }
      for (const item of discoveredIfaces.interfaces) {
        if (!next[item.interface]) {
          next[item.interface] = {
            label: item.suggested_role,
            cidr: item.suggested_cidr || '',
          }
        }
      }
      return next
    })
  }, [discoveredIfaces])

  useEffect(() => {
    if (settingsData?.settings) {
      setForm(settingsData.settings)
    }
  }, [settingsData])

  const saveMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.updateSettings(payload),
    onSuccess: (res) => {
      setForm(res.settings)
      void queryClient.invalidateQueries({ queryKey: ['settings'] })
      void queryClient.invalidateQueries({ queryKey: ['system-status'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
      void queryClient.invalidateQueries({ queryKey: ['discovered-pfsense-interfaces'] })
      pushToast(
        `Settings saved (config v${res.config_version}). Services hot-reloaded automatically.`,
        'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save settings', 'error')
    },
  })

  const setVal = (key: string, value: unknown) => {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  const strVal = (key: string, fallback = '') => String(form[key] ?? fallback)
  const boolVal = (key: string, fallback = false) =>
    typeof form[key] === 'boolean' ? (form[key] as boolean) : fallback
  const numVal = (key: string, fallback = 0) => Number(form[key] ?? fallback)

  const handleSaveCurrent = () => {
    const cleanPayload: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(form)) {
      if (k.startsWith('has_')) continue
      cleanPayload[k] = v
    }
    saveMutation.mutate(cleanPayload)
  }

  const handleReset = () => {
    if (settingsData?.settings) {
      setForm(settingsData.settings)
      setTestOutput(null)
    }
  }

  const handleSaveSecret = () => {
    if (!secretModal) return
    const payload =
      secretModal.value.trim() === ''
        ? { [`clear_${secretModal.key}`]: true }
        : { [secretModal.key]: secretModal.value.trim() }
    saveMutation.mutate(payload, {
      onSuccess: () => setSecretModal(null),
    })
  }

  const handleExportBackup = async () => {
    const backup = await api.exportBackup()
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `xsensemon-backup-v${statusData?.config_version ?? 1}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleApproveDiscoveredInterface = (item: PfSenseDiscoveredInterface) => {
    const draft = ifaceDrafts[item.interface] || {
      label: item.suggested_role,
      cidr: item.suggested_cidr || '',
    }
    const cleanLabel = draft.label.trim().replace(/[,;:]/g, '_') || item.suggested_role
    const cleanCidr = draft.cidr.trim()
    const newEntry = cleanCidr
      ? `${item.interface}:${cleanLabel}:${cleanCidr}`
      : `${item.interface}:${cleanLabel}`

    const currentCtx = strVal('pfsense_interface_context')
    const entries = currentCtx
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    const alreadyPresent = entries.some(
      (e) => e.split(':')[0]?.trim().toLowerCase() === item.interface.toLowerCase(),
    )
    if (alreadyPresent) return

    const updatedCtx = [...entries, newEntry].join(',')
    setVal('pfsense_interface_context', updatedCtx)
    saveMutation.mutate({ pfsense_interface_context: updatedCtx })
  }

  const unconfiguredCount = discoveredIfaces?.unconfigured_count ?? 0
  const routerTabLabel =
    unconfiguredCount > 0 ? `Router & Network (${unconfiguredCount} new)` : 'Router & Network'

  const sidebarItems = [
    { id: 'router', label: routerTabLabel, icon: <Network className="h-3.5 w-3.5" /> },
    { id: 'ai', label: 'AI Engine', icon: <Cpu className="h-3.5 w-3.5" /> },
    { id: 'notifications', label: 'Notifications', icon: <Bell className="h-3.5 w-3.5" /> },
    { id: 'detection', label: 'Detection & Lifecycle', icon: <Sliders className="h-3.5 w-3.5" /> },
    { id: 'system', label: 'System & TLS', icon: <Server className="h-3.5 w-3.5" /> },
  ]

  const tabs = sidebarItems.map((i) => ({ id: i.id, label: i.label }))

  return (
    <AppShell
      sidebarTitle="Settings"
      sidebarItems={sidebarItems}
      activeSidebarId={section}
      onSelectSidebar={(id) => {
        setSection(id as SectionId)
        setTestOutput(null)
      }}
    >
      <TabsBar
        tabs={tabs}
        activeId={section}
        onSelect={(id) => {
          setSection(id as SectionId)
          setTestOutput(null)
        }}
      />

      <div className="max-w-4xl space-y-4 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info" className="font-mono">
              Config v{statusData?.config_version ?? settingsData?.config_version ?? 1}
            </Badge>
            {(statusData?.services || []).map((svc) => (
              <Badge key={svc.service} tone={svc.in_sync ? 'ok' : 'warn'}>
                <StatusDot status={svc.status} />
                <span className="font-mono">{svc.service}</span>
                <span>v{svc.applied_config_version}</span>
              </Badge>
            ))}
          </div>
          <Button size="sm" onClick={() => navigate('/wizard')}>
            Re-run Setup Wizard
          </Button>
        </div>

        {isLoading ? (
          <div className="py-12 text-center text-[var(--text-muted)]">Loading settings...</div>
        ) : (
          <>
            {section === 'router' && (
              <div className="space-y-4">
                <h1 className="text-[15px] font-semibold">Router &amp; Network Topology</h1>
                <KeyValueTable>
                  <KeyValueRow label="Primary Router Source">
                    <Select
                      value={strVal('router_source', 'pfsense')}
                      onChange={(e) => setVal('router_source', e.target.value)}
                      className="w-full max-w-xs"
                    >
                      <option value="pfsense">pfSense / OPNsense (Syslog)</option>
                      <option value="fritzbox">AVM FRITZ!Box (TR-064 Standalone)</option>
                    </Select>
                  </KeyValueRow>

                  {strVal('router_source', 'pfsense') === 'pfsense' ? (
                    <>
                      <KeyValueRow
                        label="Upstream FRITZ!Box / Router DMZ (Double-NAT)"
                        hint="Enable when pfSense WAN sits behind an upstream ISP router/FRITZ!Box. Keeps FRITZ!Box collector in Standby."
                      >
                        <Switch
                          checked={boolVal('pfsense_double_nat_dmz')}
                          onCheckedChange={(v) => setVal('pfsense_double_nat_dmz', v)}
                        />
                      </KeyValueRow>
                      {boolVal('pfsense_double_nat_dmz') && (
                        <KeyValueRow label="DMZ / Upstream Subnet">
                          <Input
                            value={strVal('pfsense_dmz_subnet')}
                            onChange={(e) => setVal('pfsense_dmz_subnet', e.target.value)}
                            placeholder="192.168.178.0/24"
                            className="max-w-xs font-mono"
                          />
                        </KeyValueRow>
                      )}
                      <KeyValueRow
                        label="pfSense WAN Interfaces"
                        hint="Changes trigger automatic Vector --watch-config reload."
                      >
                        <Input
                          value={strVal('pfsense_wan_interfaces')}
                          onChange={(e) => setVal('pfsense_wan_interfaces', e.target.value)}
                          className="font-mono"
                        />
                      </KeyValueRow>
                      <KeyValueRow label="Interface Context (iface:Label:CIDR)">
                        <Input
                          value={strVal('pfsense_interface_context')}
                          onChange={(e) => setVal('pfsense_interface_context', e.target.value)}
                          className="font-mono"
                        />
                      </KeyValueRow>
                      <KeyValueRow label="pfSense Gateway IPs">
                        <Input
                          value={strVal('pfsense_gateway_ips')}
                          onChange={(e) => setVal('pfsense_gateway_ips', e.target.value)}
                          className="font-mono"
                        />
                      </KeyValueRow>
                    </>
                  ) : (
                    <>
                      <KeyValueRow label="FRITZ!Box Host">
                        <Input
                          value={strVal('fritzbox_host', '192.168.178.1')}
                          onChange={(e) => setVal('fritzbox_host', e.target.value)}
                          className="max-w-xs font-mono"
                        />
                      </KeyValueRow>
                      <KeyValueRow label="TR-064 Port &amp; TLS">
                        <div className="flex items-center gap-3">
                          <Input
                            type="number"
                            value={numVal('fritzbox_port', 49443)}
                            onChange={(e) => setVal('fritzbox_port', Number(e.target.value))}
                            className="w-28 font-mono"
                          />
                          <Switch
                            checked={boolVal('fritzbox_use_tls', true)}
                            onCheckedChange={(v) => setVal('fritzbox_use_tls', v)}
                          />
                          <span className="text-[12.5px] text-[var(--text-secondary)]">TLS</span>
                        </div>
                      </KeyValueRow>
                      <KeyValueRow label="FRITZ!Box Username">
                        <Input
                          value={strVal('fritzbox_user', 'pfsensemon')}
                          onChange={(e) => setVal('fritzbox_user', e.target.value)}
                          className="max-w-xs"
                        />
                      </KeyValueRow>
                      <KeyValueRow
                        label="FRITZ!Box Password"
                        action={
                          <Button
                            size="sm"
                            onClick={() =>
                              setSecretModal({
                                key: 'fritzbox_password',
                                label: 'FRITZ!Box Password',
                                value: '',
                              })
                            }
                          >
                            Change...
                          </Button>
                        }
                      >
                        <span className="font-mono text-[var(--text-secondary)]">
                          {boolVal('has_fritzbox_password') ? strVal('fritzbox_password') : 'Not set'}
                        </span>
                      </KeyValueRow>
                      <KeyValueRow label="Poll Interval (seconds)">
                        <Input
                          type="number"
                          min={15}
                          value={numVal('fritzbox_poll_interval_seconds', 60)}
                          onChange={(e) => setVal('fritzbox_poll_interval_seconds', Number(e.target.value))}
                          className="w-28 font-mono tabular-nums"
                        />
                      </KeyValueRow>
                    </>
                  )}
                </KeyValueTable>

                {strVal('router_source', 'pfsense') === 'pfsense' && (
                  <div className="space-y-2.5 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                          <Radar className="h-4 w-4 text-[var(--accent)]" />
                          <span>Discovered Interfaces (Read-Only)</span>
                          {unconfiguredCount > 0 && (
                            <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                          )}
                        </h2>
                        <p className="text-[12px] text-[var(--text-secondary)]">
                          Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                          {[24, 168].map((h) => (
                            <button
                              key={h}
                              type="button"
                              onClick={() => setDiscoveryHours(h)}
                              className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                                discoveryHours === h
                                  ? 'bg-[var(--accent)] text-white font-medium'
                                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              {h === 24 ? '24h' : '7d'}
                            </button>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void refetchDiscoveredIfaces()}
                          disabled={isScanningIfaces}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                          Scan Now
                        </Button>
                      </div>
                    </div>

                    <DataTableWrapper label="Discovered pfSense interfaces">
                      <table>
                        <thead>
                          <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                            <th className="px-3 py-2 font-medium">Interface</th>
                            <th className="px-3 py-2 font-medium">Events / Hosts</th>
                            <th className="px-3 py-2 font-medium">Confidence</th>
                            <th className="px-3 py-2 font-medium">Label</th>
                            <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                            <th className="px-3 py-2 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                          {(discoveredIfaces?.interfaces || []).map((item) => {
                            const draft = ifaceDrafts[item.interface] || {
                              label: item.suggested_role,
                              cidr: item.suggested_cidr || '',
                            }
                            const conf = item.cidr_confidence || 'none'
                            const confBadge =
                              conf === 'dhcp' ? (
                                <Badge tone="ok">DHCP</Badge>
                              ) : conf === 'high' ? (
                                <Badge tone="info">Observed</Badge>
                              ) : conf === 'low' ? (
                                <Badge tone="warn">Verify CIDR</Badge>
                              ) : (
                                <Badge tone="neutral">No CIDR</Badge>
                              )
                            return (
                              <tr key={item.interface}>
                                <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                                  {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                                </td>
                                <td className="px-3 py-2">{confBadge}</td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                                  ) : (
                                    <Input
                                      aria-label={`Label for ${item.interface}`}
                                      value={draft.label}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, label: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-28"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                                      {item.suggested_cidr || '—'}
                                    </span>
                                  ) : (
                                    <Input
                                      aria-label={`CIDR for ${item.interface}`}
                                      placeholder="e.g. 192.168.10.0/24"
                                      value={draft.cidr}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, cidr: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-40 font-mono"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  {item.already_configured ? (
                                    <Badge tone="ok">Configured</Badge>
                                  ) : (
                                    <Button
                                      size="sm"
                                      variant="primary"
                                      disabled={saveMutation.isPending}
                                      onClick={() => handleApproveDiscoveredInterface(item)}
                                    >
                                      <Plus className="h-3.5 w-3.5" />
                                      Add
                                    </Button>
                                  )}
                                </td>
                              </tr>
                            )
                          })}
                          {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                                {discoveredIfaces?.loki_ready === false
                                  ? 'Loki is not ready yet.'
                                  : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </DataTableWrapper>
                  </div>
                )}
              </div>
            )}

            {section === 'ai' && (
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
                            onClick={() =>
                              setSecretModal({
                                key: 'anthropic_api_key',
                                label: 'Anthropic / MiniMax API Key',
                                value: '',
                              })
                            }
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
                          <Button
                            size="sm"
                            onClick={() =>
                              setSecretModal({
                                key: 'llm_api_key',
                                label: 'LLM API Key',
                                value: '',
                              })
                            }
                          >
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

                  <KeyValueRow label="Reasoning Effort">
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
                  <KeyValueRow label="Structured Output (JSON Schema)">
                    <Switch
                      checked={boolVal('llm_structured_output', true)}
                      onCheckedChange={(v) => setVal('llm_structured_output', v)}
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Report Language">
                    <Input
                      value={strVal('ai_report_language', 'Italian')}
                      onChange={(e) => setVal('ai_report_language', e.target.value)}
                      className="w-48"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="GeoIP &amp; ASN Enrichment">
                    <Switch
                      checked={boolVal('enable_geoip', true)}
                      onCheckedChange={(v) => setVal('enable_geoip', v)}
                    />
                  </KeyValueRow>
                </KeyValueTable>

                {strVal('router_source', 'pfsense') === 'pfsense' && (
                  <div className="space-y-2.5 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                          <Radar className="h-4 w-4 text-[var(--accent)]" />
                          <span>Discovered Interfaces (Read-Only)</span>
                          {unconfiguredCount > 0 && (
                            <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                          )}
                        </h2>
                        <p className="text-[12px] text-[var(--text-secondary)]">
                          Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                          {[24, 168].map((h) => (
                            <button
                              key={h}
                              type="button"
                              onClick={() => setDiscoveryHours(h)}
                              className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                                discoveryHours === h
                                  ? 'bg-[var(--accent)] text-white font-medium'
                                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              {h === 24 ? '24h' : '7d'}
                            </button>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void refetchDiscoveredIfaces()}
                          disabled={isScanningIfaces}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                          Scan Now
                        </Button>
                      </div>
                    </div>

                    <DataTableWrapper label="Discovered pfSense interfaces">
                      <table>
                        <thead>
                          <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                            <th className="px-3 py-2 font-medium">Interface</th>
                            <th className="px-3 py-2 font-medium">Events / Hosts</th>
                            <th className="px-3 py-2 font-medium">Confidence</th>
                            <th className="px-3 py-2 font-medium">Label</th>
                            <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                            <th className="px-3 py-2 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                          {(discoveredIfaces?.interfaces || []).map((item) => {
                            const draft = ifaceDrafts[item.interface] || {
                              label: item.suggested_role,
                              cidr: item.suggested_cidr || '',
                            }
                            const conf = item.cidr_confidence || 'none'
                            const confBadge =
                              conf === 'dhcp' ? (
                                <Badge tone="ok">DHCP</Badge>
                              ) : conf === 'high' ? (
                                <Badge tone="info">Observed</Badge>
                              ) : conf === 'low' ? (
                                <Badge tone="warn">Verify CIDR</Badge>
                              ) : (
                                <Badge tone="neutral">No CIDR</Badge>
                              )
                            return (
                              <tr key={item.interface}>
                                <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                                  {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                                </td>
                                <td className="px-3 py-2">{confBadge}</td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                                  ) : (
                                    <Input
                                      aria-label={`Label for ${item.interface}`}
                                      value={draft.label}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, label: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-28"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                                      {item.suggested_cidr || '—'}
                                    </span>
                                  ) : (
                                    <Input
                                      aria-label={`CIDR for ${item.interface}`}
                                      placeholder="e.g. 192.168.10.0/24"
                                      value={draft.cidr}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, cidr: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-40 font-mono"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  {item.already_configured ? (
                                    <Badge tone="ok">Configured</Badge>
                                  ) : (
                                    <Button
                                      size="sm"
                                      variant="primary"
                                      disabled={saveMutation.isPending}
                                      onClick={() => handleApproveDiscoveredInterface(item)}
                                    >
                                      <Plus className="h-3.5 w-3.5" />
                                      Add
                                    </Button>
                                  )}
                                </td>
                              </tr>
                            )
                          })}
                          {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                                {discoveredIfaces?.loki_ready === false
                                  ? 'Loki is not ready yet.'
                                  : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </DataTableWrapper>
                  </div>
                )}
              </div>
            )}

            {section === 'notifications' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h1 className="text-[15px] font-semibold">Alert Notifications</h1>
                  {boolVal('telegram_enabled') && (
                    <Button
                      size="sm"
                      onClick={async () => {
                        const res = await api.testTelegram('', strVal('telegram_chat_id'))
                        setTestOutput({ tone: res.ok ? 'ok' : 'crit', text: res.message })
                      }}
                    >
                      Send Test Message
                    </Button>
                  )}
                </div>

                {testOutput && <Badge tone={testOutput.tone}>{testOutput.text}</Badge>}

                <KeyValueTable>
                  <KeyValueRow
                    label="Enable Telegram Delivery"
                    hint="When disabled, reports are saved in the Web UI and Loki only."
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
                        onClick={() =>
                          setSecretModal({
                            key: 'telegram_bot_token',
                            label: 'Telegram Bot Token',
                            value: '',
                          })
                        }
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
                          setTestOutput({ tone: res.ok ? 'ok' : 'warn', text: res.message })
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

                {strVal('router_source', 'pfsense') === 'pfsense' && (
                  <div className="space-y-2.5 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                          <Radar className="h-4 w-4 text-[var(--accent)]" />
                          <span>Discovered Interfaces (Read-Only)</span>
                          {unconfiguredCount > 0 && (
                            <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                          )}
                        </h2>
                        <p className="text-[12px] text-[var(--text-secondary)]">
                          Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                          {[24, 168].map((h) => (
                            <button
                              key={h}
                              type="button"
                              onClick={() => setDiscoveryHours(h)}
                              className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                                discoveryHours === h
                                  ? 'bg-[var(--accent)] text-white font-medium'
                                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              {h === 24 ? '24h' : '7d'}
                            </button>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void refetchDiscoveredIfaces()}
                          disabled={isScanningIfaces}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                          Scan Now
                        </Button>
                      </div>
                    </div>

                    <DataTableWrapper label="Discovered pfSense interfaces">
                      <table>
                        <thead>
                          <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                            <th className="px-3 py-2 font-medium">Interface</th>
                            <th className="px-3 py-2 font-medium">Events / Hosts</th>
                            <th className="px-3 py-2 font-medium">Confidence</th>
                            <th className="px-3 py-2 font-medium">Label</th>
                            <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                            <th className="px-3 py-2 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                          {(discoveredIfaces?.interfaces || []).map((item) => {
                            const draft = ifaceDrafts[item.interface] || {
                              label: item.suggested_role,
                              cidr: item.suggested_cidr || '',
                            }
                            const conf = item.cidr_confidence || 'none'
                            const confBadge =
                              conf === 'dhcp' ? (
                                <Badge tone="ok">DHCP</Badge>
                              ) : conf === 'high' ? (
                                <Badge tone="info">Observed</Badge>
                              ) : conf === 'low' ? (
                                <Badge tone="warn">Verify CIDR</Badge>
                              ) : (
                                <Badge tone="neutral">No CIDR</Badge>
                              )
                            return (
                              <tr key={item.interface}>
                                <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                                  {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                                </td>
                                <td className="px-3 py-2">{confBadge}</td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                                  ) : (
                                    <Input
                                      aria-label={`Label for ${item.interface}`}
                                      value={draft.label}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, label: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-28"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                                      {item.suggested_cidr || '—'}
                                    </span>
                                  ) : (
                                    <Input
                                      aria-label={`CIDR for ${item.interface}`}
                                      placeholder="e.g. 192.168.10.0/24"
                                      value={draft.cidr}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, cidr: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-40 font-mono"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  {item.already_configured ? (
                                    <Badge tone="ok">Configured</Badge>
                                  ) : (
                                    <Button
                                      size="sm"
                                      variant="primary"
                                      disabled={saveMutation.isPending}
                                      onClick={() => handleApproveDiscoveredInterface(item)}
                                    >
                                      <Plus className="h-3.5 w-3.5" />
                                      Add
                                    </Button>
                                  )}
                                </td>
                              </tr>
                            )
                          })}
                          {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                                {discoveredIfaces?.loki_ready === false
                                  ? 'Loki is not ready yet.'
                                  : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </DataTableWrapper>
                  </div>
                )}
              </div>
            )}

            {section === 'detection' && (
              <div className="space-y-4">
                <h1 className="text-[15px] font-semibold">Detection Thresholds &amp; Lifecycle</h1>
                <KeyValueTable>
                  <KeyValueRow label="Monitoring Lifecycle Mode">
                    <Select
                      value={strVal('monitoring_mode', 'auto')}
                      onChange={(e) => setVal('monitoring_mode', e.target.value)}
                      className="w-52"
                    >
                      <option value="auto">auto (Onboarding &rarr; Steady)</option>
                      <option value="onboarding">onboarding (Full Tier 3)</option>
                      <option value="steady">steady (Quiet Mode)</option>
                    </Select>
                  </KeyValueRow>
                  <KeyValueRow label="Analysis Interval (minutes)">
                    <Input
                      type="number"
                      min={1}
                      value={numVal('analysis_interval_minutes', 15)}
                      onChange={(e) => setVal('analysis_interval_minutes', Number(e.target.value))}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Onboarding Duration (hours)">
                    <Input
                      type="number"
                      min={0}
                      value={numVal('onboarding_duration_hours', 48)}
                      onChange={(e) => setVal('onboarding_duration_hours', Number(e.target.value))}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="WAN Block Hit Threshold">
                    <Input
                      type="number"
                      min={1}
                      value={numVal('wan_block_hit_threshold', 50)}
                      onChange={(e) => setVal('wan_block_hit_threshold', Number(e.target.value))}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="WAN Port Scan Threshold">
                    <Input
                      type="number"
                      min={1}
                      value={numVal('wan_port_scan_threshold', 8)}
                      onChange={(e) => setVal('wan_port_scan_threshold', Number(e.target.value))}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Alert Dedup Cooldown (minutes)">
                    <Input
                      type="number"
                      min={0}
                      value={numVal('alert_dedup_ttl_minutes', 120)}
                      onChange={(e) => setVal('alert_dedup_ttl_minutes', Number(e.target.value))}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                  <KeyValueRow
                    label="Whitelisted Outbound Ports"
                    hint="Comma-separated. Triggers Vector --watch-config reload."
                  >
                    <Input
                      value={strVal('whitelist_outbound_ports')}
                      onChange={(e) => setVal('whitelist_outbound_ports', e.target.value)}
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Endpoint Audit Correlation">
                    <Switch
                      checked={boolVal('enable_endpoint_audit', true)}
                      onCheckedChange={(v) => setVal('enable_endpoint_audit', v)}
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Reverse DNS (PTR) Fallback">
                    <Switch
                      checked={boolVal('enable_ptr_fallback', true)}
                      onCheckedChange={(v) => setVal('enable_ptr_fallback', v)}
                    />
                  </KeyValueRow>
                </KeyValueTable>

                {strVal('router_source', 'pfsense') === 'pfsense' && (
                  <div className="space-y-2.5 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                          <Radar className="h-4 w-4 text-[var(--accent)]" />
                          <span>Discovered Interfaces (Read-Only)</span>
                          {unconfiguredCount > 0 && (
                            <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                          )}
                        </h2>
                        <p className="text-[12px] text-[var(--text-secondary)]">
                          Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                          {[24, 168].map((h) => (
                            <button
                              key={h}
                              type="button"
                              onClick={() => setDiscoveryHours(h)}
                              className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                                discoveryHours === h
                                  ? 'bg-[var(--accent)] text-white font-medium'
                                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              {h === 24 ? '24h' : '7d'}
                            </button>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void refetchDiscoveredIfaces()}
                          disabled={isScanningIfaces}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                          Scan Now
                        </Button>
                      </div>
                    </div>

                    <DataTableWrapper label="Discovered pfSense interfaces">
                      <table>
                        <thead>
                          <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                            <th className="px-3 py-2 font-medium">Interface</th>
                            <th className="px-3 py-2 font-medium">Events / Hosts</th>
                            <th className="px-3 py-2 font-medium">Confidence</th>
                            <th className="px-3 py-2 font-medium">Label</th>
                            <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                            <th className="px-3 py-2 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                          {(discoveredIfaces?.interfaces || []).map((item) => {
                            const draft = ifaceDrafts[item.interface] || {
                              label: item.suggested_role,
                              cidr: item.suggested_cidr || '',
                            }
                            const conf = item.cidr_confidence || 'none'
                            const confBadge =
                              conf === 'dhcp' ? (
                                <Badge tone="ok">DHCP</Badge>
                              ) : conf === 'high' ? (
                                <Badge tone="info">Observed</Badge>
                              ) : conf === 'low' ? (
                                <Badge tone="warn">Verify CIDR</Badge>
                              ) : (
                                <Badge tone="neutral">No CIDR</Badge>
                              )
                            return (
                              <tr key={item.interface}>
                                <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                                  {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                                </td>
                                <td className="px-3 py-2">{confBadge}</td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                                  ) : (
                                    <Input
                                      aria-label={`Label for ${item.interface}`}
                                      value={draft.label}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, label: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-28"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                                      {item.suggested_cidr || '—'}
                                    </span>
                                  ) : (
                                    <Input
                                      aria-label={`CIDR for ${item.interface}`}
                                      placeholder="e.g. 192.168.10.0/24"
                                      value={draft.cidr}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, cidr: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-40 font-mono"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  {item.already_configured ? (
                                    <Badge tone="ok">Configured</Badge>
                                  ) : (
                                    <Button
                                      size="sm"
                                      variant="primary"
                                      disabled={saveMutation.isPending}
                                      onClick={() => handleApproveDiscoveredInterface(item)}
                                    >
                                      <Plus className="h-3.5 w-3.5" />
                                      Add
                                    </Button>
                                  )}
                                </td>
                              </tr>
                            )
                          })}
                          {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                                {discoveredIfaces?.loki_ready === false
                                  ? 'Loki is not ready yet.'
                                  : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </DataTableWrapper>
                  </div>
                )}
              </div>
            )}

            {section === 'system' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h1 className="text-[15px] font-semibold">System, Security &amp; TLS</h1>
                  <div className="flex gap-2">
                    <Button size="sm" onClick={() => void refetchStatus()}>
                      <RefreshCw className="h-3.5 w-3.5" />
                      Refresh Status
                    </Button>
                    <Button size="sm" onClick={handleExportBackup}>
                      <Download className="h-3.5 w-3.5" />
                      Export Backup JSON
                    </Button>
                  </div>
                </div>

                <KeyValueTable>
                  <KeyValueRow
                    label="HTTPS Self-Signed Listener (:8443)"
                    hint="Requires container restart only when toggling listener binding."
                  >
                    <Switch
                      checked={boolVal('web_https_enabled', true)}
                      onCheckedChange={(v) => setVal('web_https_enabled', v)}
                    />
                  </KeyValueRow>
                  <KeyValueRow label="Public Host / SAN IP">
                    <Input
                      value={strVal('web_public_host')}
                      onChange={(e) => setVal('web_public_host', e.target.value)}
                      placeholder="192.168.1.10"
                      className="max-w-xs font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow
                    label="TLS Certificate"
                    action={
                      <Button
                        size="sm"
                        onClick={async () => {
                          const res = await api.regenerateTls()
                          void refetchStatus()
                          pushToast(res.message, 'ok')
                        }}
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Regenerate Cert
                      </Button>
                    }
                  >
                    {statusData?.tls?.exists ? (
                      <div className="space-y-0.5 text-[12px]">
                        <div className="font-mono">{statusData.tls.subject}</div>
                        <div className="text-[var(--text-secondary)]">
                          Valid until: {statusData.tls.not_after ? new Date(statusData.tls.not_after).toLocaleDateString() : '—'} &middot; SANs: {(statusData.tls.sans || []).join(', ')}
                        </div>
                      </div>
                    ) : (
                      <span className="text-[var(--text-muted)]">Not generated</span>
                    )}
                  </KeyValueRow>
                  <KeyValueRow
                    label="Endpoint Ingest Bearer Token"
                    action={
                      <Button
                        size="sm"
                        onClick={() =>
                          setSecretModal({
                            key: 'endpoint_ingest_token',
                            label: 'Endpoint Ingest Bearer Token',
                            value: '',
                          })
                        }
                      >
                        Change...
                      </Button>
                    }
                  >
                    <span className="font-mono text-[var(--text-secondary)]">
                      {boolVal('has_endpoint_ingest_token') ? strVal('endpoint_ingest_token') : 'Not set'}
                    </span>
                  </KeyValueRow>
                </KeyValueTable>

                {strVal('router_source', 'pfsense') === 'pfsense' && (
                  <div className="space-y-2.5 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                          <Radar className="h-4 w-4 text-[var(--accent)]" />
                          <span>Discovered Interfaces (Read-Only)</span>
                          {unconfiguredCount > 0 && (
                            <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                          )}
                        </h2>
                        <p className="text-[12px] text-[var(--text-secondary)]">
                          Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                          {[24, 168].map((h) => (
                            <button
                              key={h}
                              type="button"
                              onClick={() => setDiscoveryHours(h)}
                              className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                                discoveryHours === h
                                  ? 'bg-[var(--accent)] text-white font-medium'
                                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              {h === 24 ? '24h' : '7d'}
                            </button>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          onClick={() => void refetchDiscoveredIfaces()}
                          disabled={isScanningIfaces}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                          Scan Now
                        </Button>
                      </div>
                    </div>

                    <DataTableWrapper label="Discovered pfSense interfaces">
                      <table>
                        <thead>
                          <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                            <th className="px-3 py-2 font-medium">Interface</th>
                            <th className="px-3 py-2 font-medium">Events / Hosts</th>
                            <th className="px-3 py-2 font-medium">Confidence</th>
                            <th className="px-3 py-2 font-medium">Label</th>
                            <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                            <th className="px-3 py-2 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                          {(discoveredIfaces?.interfaces || []).map((item) => {
                            const draft = ifaceDrafts[item.interface] || {
                              label: item.suggested_role,
                              cidr: item.suggested_cidr || '',
                            }
                            const conf = item.cidr_confidence || 'none'
                            const confBadge =
                              conf === 'dhcp' ? (
                                <Badge tone="ok">DHCP</Badge>
                              ) : conf === 'high' ? (
                                <Badge tone="info">Observed</Badge>
                              ) : conf === 'low' ? (
                                <Badge tone="warn">Verify CIDR</Badge>
                              ) : (
                                <Badge tone="neutral">No CIDR</Badge>
                              )
                            return (
                              <tr key={item.interface}>
                                <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                                  {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                                </td>
                                <td className="px-3 py-2">{confBadge}</td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                                  ) : (
                                    <Input
                                      aria-label={`Label for ${item.interface}`}
                                      value={draft.label}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, label: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-28"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2">
                                  {item.already_configured ? (
                                    <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                                      {item.suggested_cidr || '—'}
                                    </span>
                                  ) : (
                                    <Input
                                      aria-label={`CIDR for ${item.interface}`}
                                      placeholder="e.g. 192.168.10.0/24"
                                      value={draft.cidr}
                                      onChange={(e) =>
                                        setIfaceDrafts((prev) => ({
                                          ...prev,
                                          [item.interface]: { ...draft, cidr: e.target.value },
                                        }))
                                      }
                                      className="h-7 w-40 font-mono"
                                    />
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right">
                                  {item.already_configured ? (
                                    <Badge tone="ok">Configured</Badge>
                                  ) : (
                                    <Button
                                      size="sm"
                                      variant="primary"
                                      disabled={saveMutation.isPending}
                                      onClick={() => handleApproveDiscoveredInterface(item)}
                                    >
                                      <Plus className="h-3.5 w-3.5" />
                                      Add
                                    </Button>
                                  )}
                                </td>
                              </tr>
                            )
                          })}
                          {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                                {discoveredIfaces?.loki_ready === false
                                  ? 'Loki is not ready yet.'
                                  : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </DataTableWrapper>
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <Button onClick={handleReset} disabled={saveMutation.isPending}>
                Reset
              </Button>
              <Button variant="primary" onClick={handleSaveCurrent} disabled={saveMutation.isPending}>
                {saveMutation.isPending ? 'Saving...' : 'Save'}
              </Button>
            </div>
          </>
        )}
      </div>

      <ModalDialog
        open={Boolean(secretModal)}
        onOpenChange={(open) => {
          if (!open) setSecretModal(null)
        }}
        title={secretModal ? `Update ${secretModal.label}` : 'Update Secret'}
        description="Leave blank and save to clear this credential, or enter a new value."
      >
        {secretModal && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              handleSaveSecret()
            }}
            className="space-y-4"
          >
            <Input
              type="password"
              autoFocus
              value={secretModal.value}
              onChange={(e) =>
                setSecretModal((prev) => (prev ? { ...prev, value: e.target.value } : null))
              }
              placeholder="Enter new secret value"
              className="font-mono"
            />
            <div className="flex justify-end gap-2">
              <Button type="button" onClick={() => setSecretModal(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={saveMutation.isPending}>
                Save
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>
    </AppShell>
  )
}
