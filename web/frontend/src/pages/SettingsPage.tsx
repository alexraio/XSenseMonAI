import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  Cpu,
  Download,
  Eye,
  Lock,
  Mail,
  Network,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  Sliders,
  Trash2,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  EncryptedBackupExportModal,
  EncryptedBackupRestoreModal,
} from '@/components/backup/EncryptedBackupModals'
import { AppShell, type SidebarItem } from '@/components/layout/AppShell'
import { PrivacyAuditPayloadModal } from '@/components/privacy/PrivacyAuditPayloadModal'
import {
  Badge,
  Button,
  Card,
  DataTableWrapper,
  HelpPopover,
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
import { useAuth } from '@/lib/auth'
import { getReportLanguageOptions, isCloudLlmEndpoint, SMTP_PRESETS } from '@/lib/constants'

type SectionId = 'router' | 'ai' | 'privacy' | 'notifications' | 'detection' | 'system'

export function SettingsPage() {
  const navigate = useNavigate()
  const { refresh } = useAuth()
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
  const [chatTestOutput, setChatTestOutput] = useState<{
    tone: 'ok' | 'warn' | 'crit'
    text: string
  } | null>(null)
  const [emailTestOutput, setEmailTestOutput] = useState<{
    tone: 'ok' | 'warn' | 'crit'
    text: string
  } | null>(null)
  const [testingEmail, setTestingEmail] = useState(false)
  const [smtpPresetHint, setSmtpPresetHint] = useState('')
  const [discoveryHours, setDiscoveryHours] = useState(24)
  const [ifaceDrafts, setIfaceDrafts] = useState<Record<string, { label: string; cidr: string }>>({})
  const [auditSource, setAuditSource] = useState('')
  const [auditStatus, setAuditStatus] = useState('')
  const [auditModalId, setAuditModalId] = useState<string | null>(null)
  const [retentionDraft, setRetentionDraft] = useState('90')
  const [backupExportOpen, setBackupExportOpen] = useState(false)
  const [backupRestoreOpen, setBackupRestoreOpen] = useState(false)

  const { data: settingsData, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: api.getSettings,
  })

  const { data: statusData, refetch: refetchStatus } = useQuery({
    queryKey: ['system-status'],
    queryFn: api.getSystemStatus,
    refetchInterval: 5000,
  })

  const {
    data: watchdogData,
    refetch: refetchWatchdog,
    isFetching: isCheckingWatchdog,
  } = useQuery({
    queryKey: ['watchdog-status'],
    queryFn: api.getWatchdogStatus,
    enabled: section === 'system',
    refetchInterval: section === 'system' ? 15000 : false,
  })

  const runWatchdogMutation = useMutation({
    mutationFn: () => api.runWatchdogCheck(),
    onSuccess: (res) => {
      queryClient.setQueryData(['watchdog-status'], res)
      pushToast(
        res.active_incidents.length > 0
          ? `Watchdog check finished: ${res.active_incidents.length} active alert(s).`
          : 'Watchdog check finished: all monitored components healthy.',
        res.active_incidents.length > 0 ? 'error' : 'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Watchdog check failed', 'error')
    },
  })

  const ackWatchdogMutation = useMutation({
    mutationFn: (id: string) => api.ackWatchdogIncident(id),
    onSuccess: () => {
      void refetchWatchdog()
      pushToast('Incident acknowledged.', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Acknowledge failed', 'error')
    },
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
      const ret = settingsData.settings.privacy_audit_retention_days
      if (ret !== undefined && ret !== null) {
        setRetentionDraft(String(ret))
      }
    }
  }, [settingsData])

  const {
    data: privacyAuditData,
    isFetching: privacyAuditLoading,
    refetch: refetchPrivacyAudit,
  } = useQuery({
    queryKey: ['privacy-audit', auditSource, auditStatus],
    queryFn: () =>
      api.listPrivacyAudit({
        limit: 150,
        source: auditSource || undefined,
        privacy_status: auditStatus || undefined,
      }),
    enabled: section === 'privacy',
    refetchInterval: section === 'privacy' ? 15000 : false,
  })

  const prunePrivacyMutation = useMutation({
    mutationFn: () => api.prunePrivacyAudit(),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['privacy-audit'] })
      pushToast(
        `Pruned ${res.deleted} privacy audit record(s) older than ${res.retention_days} day(s).`,
        'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to prune privacy audit log', 'error')
    },
  })

  const saveRetentionMutation = useMutation({
    mutationFn: (days: number) =>
      api.updateSettings({ privacy_audit_retention_days: days }),
    onSuccess: (res) => {
      setForm((prev) => ({
        ...prev,
        privacy_audit_retention_days: res.settings.privacy_audit_retention_days,
      }))
      setRetentionDraft(String(res.settings.privacy_audit_retention_days ?? 90))
      void queryClient.invalidateQueries({ queryKey: ['settings'] })
      void queryClient.invalidateQueries({ queryKey: ['privacy-audit'] })
      pushToast(
        `Privacy audit retention updated to ${String(res.settings.privacy_audit_retention_days)} day(s).`,
        'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save retention policy', 'error')
    },
  })

  const saveMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.updateSettings(payload),
    onSuccess: (res) => {
      setForm(res.settings)
      void queryClient.invalidateQueries({ queryKey: ['settings'] })
      void queryClient.invalidateQueries({ queryKey: ['system-status'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
      void queryClient.invalidateQueries({ queryKey: ['discovered-pfsense-interfaces'] })
      void queryClient.invalidateQueries({ queryKey: ['chat-config'] })
      void queryClient.invalidateQueries({ queryKey: ['watchdog-status'] })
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
      setChatTestOutput(null)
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

  const sidebarItems: SidebarItem[] = [
    {
      id: 'router',
      label: routerTabLabel,
      icon: <Network className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_router',
    },
    {
      id: 'ai',
      label: 'AI Engine',
      icon: <Cpu className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_ai',
    },
    {
      id: 'privacy',
      label: 'Privacy Audit',
      icon: <ShieldCheck className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_privacy',
    },
    {
      id: 'notifications',
      label: 'Notifications',
      icon: <Bell className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_notifications',
    },
    {
      id: 'detection',
      label: 'Detection & Lifecycle',
      icon: <Sliders className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_detection',
    },
    {
      id: 'system',
      label: 'System & TLS',
      icon: <Server className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_system',
    },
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
        setChatTestOutput(null)
        setEmailTestOutput(null)
      }}
    >
      <TabsBar
        tabs={tabs}
        activeId={section}
        onSelect={(id) => {
          setSection(id as SectionId)
          setTestOutput(null)
          setChatTestOutput(null)
          setEmailTestOutput(null)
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
                        helpTopic="double_nat_dmz"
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
                        helpTopic="wan_interfaces"
                        hint="Changes trigger automatic Vector --watch-config reload."
                      >
                        <Input
                          value={strVal('pfsense_wan_interfaces')}
                          onChange={(e) => setVal('pfsense_wan_interfaces', e.target.value)}
                          className="font-mono"
                        />
                      </KeyValueRow>
                      <KeyValueRow
                        label="Interface Context (iface:Label:CIDR)"
                        helpTopic="interface_context"
                      >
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
                              onClick={() =>
                                setSecretModal({
                                  key: 'chat_llm_api_key',
                                  label: 'Assistant LLM API Key',
                                  value: '',
                                })
                              }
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
            )}

            {section === 'privacy' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h1 className="text-[15px] font-semibold">LLM Privacy &amp; Compliance Audit</h1>
                    <p className="text-[12px] text-[var(--text-secondary)]">
                      Verifiable audit trail of outbound Analyzer and XSenseBot LLM requests. Only
                      sanitized cloud payloads are retained; real local values and mapping tables are
                      never persisted in audit snapshots.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <a
                      href={api.getPrivacyAuditExportUrl({
                        format: 'json',
                        source: auditSource || undefined,
                        privacy_status: auditStatus || undefined,
                      })}
                      className="inline-flex h-7 items-center gap-1.5 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] no-underline"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Export JSON
                    </a>
                    <a
                      href={api.getPrivacyAuditExportUrl({
                        format: 'csv',
                        source: auditSource || undefined,
                        privacy_status: auditStatus || undefined,
                      })}
                      className="inline-flex h-7 items-center gap-1.5 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] no-underline"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Export CSV
                    </a>
                  </div>
                </div>

                {/* Compliance KPI Cards */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <Card className="p-3">
                    <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Cloud Anonymized
                    </div>
                    <div className="mt-1 flex items-baseline gap-2">
                      <span
                        className={`text-[20px] font-semibold tabular-nums ${
                          (privacyAuditData?.summary.cloud_unmasked ?? 0) > 0
                            ? 'text-[var(--status-warn)]'
                            : 'text-[var(--status-ok)]'
                        }`}
                      >
                        {privacyAuditData?.summary.cloud_anonymized_pct ?? 100}%
                      </span>
                      {(privacyAuditData?.summary.cloud_unmasked ?? 0) > 0 && (
                        <span className="text-[11px] text-[var(--status-warn)]">
                          {privacyAuditData?.summary.cloud_unmasked} unmasked
                        </span>
                      )}
                    </div>
                  </Card>
                  <Card className="p-3">
                    <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Cloud Sanitized Calls
                    </div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums">
                      {privacyAuditData?.summary.cloud_anonymized ?? 0}
                    </div>
                  </Card>
                  <Card className="p-3">
                    <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Local LLM Calls
                    </div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums">
                      {privacyAuditData?.summary.local_calls ?? 0}
                    </div>
                  </Card>
                  <Card className="p-3">
                    <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Entities Masked
                    </div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums">
                      {privacyAuditData?.summary.total_entities_masked ?? 0}
                    </div>
                  </Card>
                </div>

                {/* Retention Configuration Bar */}
                <KeyValueTable>
                  <KeyValueRow
                    label="Audit Log Retention (days)"
                    helpTopic="privacy_audit_retention"
                    hint="Records older than this period (1–3650 days, max 2,000 rows) are pruned automatically."
                    action={
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={saveRetentionMutation.isPending}
                          onClick={() => {
                            const parsed = Math.max(1, Math.min(3650, Number(retentionDraft) || 90))
                            saveRetentionMutation.mutate(parsed)
                          }}
                        >
                          {saveRetentionMutation.isPending ? 'Saving...' : 'Save Retention'}
                        </Button>
                        <Button
                          size="sm"
                          disabled={prunePrivacyMutation.isPending}
                          onClick={() => prunePrivacyMutation.mutate()}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Prune Expired
                        </Button>
                      </div>
                    }
                  >
                    <Input
                      type="number"
                      aria-label="Privacy Audit Retention Days"
                      min={1}
                      max={3650}
                      value={retentionDraft}
                      onChange={(e) => setRetentionDraft(e.target.value)}
                      className="w-28 font-mono tabular-nums"
                    />
                  </KeyValueRow>
                </KeyValueTable>

                {/* Filter Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      aria-label="Filter audit source"
                      value={auditSource}
                      onChange={(e) => setAuditSource(e.target.value)}
                      className="w-40"
                    >
                      <option value="">All Sources</option>
                      <option value="analyzer">Analyzer</option>
                      <option value="xsensebot">XSenseBot</option>
                    </Select>
                    <Select
                      aria-label="Filter privacy status"
                      value={auditStatus}
                      onChange={(e) => setAuditStatus(e.target.value)}
                      className="w-48"
                    >
                      <option value="">All Statuses</option>
                      <option value="anonymized">Cloud Anonymized</option>
                      <option value="unmasked">Cloud Unmasked</option>
                      <option value="local">Local LLM</option>
                    </Select>
                  </div>
                  <Button
                    size="sm"
                    disabled={privacyAuditLoading}
                    onClick={() => void refetchPrivacyAudit()}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${privacyAuditLoading ? 'animate-spin' : ''}`} />
                    Refresh
                  </Button>
                </div>

                {/* Audit Records Table */}
                <DataTableWrapper label="LLM privacy audit log" className="max-h-[55vh]">
                  <table>
                    <thead>
                      <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                        <th className="px-3 py-2 font-medium">Time</th>
                        <th className="px-3 py-2 font-medium">Source / Actor</th>
                        <th className="px-3 py-2 font-medium">Model / Host</th>
                        <th className="px-3 py-2 font-medium">Status</th>
                        <th className="px-3 py-2 font-medium">Masked</th>
                        <th className="px-3 py-2 font-medium">SHA-256</th>
                        <th className="px-3 py-2 text-right font-medium">Payload</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] text-[12px]">
                      {(privacyAuditData?.items || []).map((row) => (
                        <tr key={row.id} className="hover:bg-[var(--bg-surface-hover)]/60">
                          <td className="whitespace-nowrap px-3 py-2 font-mono tabular-nums text-[var(--text-secondary)]">
                            {new Date(row.timestamp).toLocaleString()}
                          </td>
                          <td className="px-3 py-2">
                            <div className="font-mono font-medium">{row.source}</div>
                            <div className="text-[11px] text-[var(--text-muted)]">{row.actor}</div>
                          </td>
                          <td className="px-3 py-2">
                            <div className="font-mono">
                              {row.llm_provider} / {row.model_used}
                            </div>
                            <div className="font-mono text-[11px] text-[var(--text-muted)]">
                              {row.endpoint_host || '—'}
                            </div>
                          </td>
                          <td className="px-3 py-2">
                            {row.privacy_status === 'anonymized' ? (
                              <Badge tone="ok">
                                <ShieldCheck className="h-3 w-3" />
                                Anonymized
                              </Badge>
                            ) : row.privacy_status === 'unmasked' ? (
                              <Badge tone="warn">
                                <AlertTriangle className="h-3 w-3" />
                                Unmasked
                              </Badge>
                            ) : (
                              <Badge tone="neutral">
                                <Lock className="h-3 w-3" />
                                Local
                              </Badge>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            {row.total_masked_entities > 0 ? (
                              <div className="flex flex-wrap gap-1">
                                {Object.entries(row.entity_counts).map(([cat, cnt]) => (
                                  <span
                                    key={cat}
                                    className="rounded-[2px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-1.5 py-0.5 font-mono text-[10.5px]"
                                  >
                                    {cnt} {cat}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <span className="text-[var(--text-muted)]">0</span>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-[var(--text-muted)]">
                            {row.payload_sha256 ? `${row.payload_sha256.slice(0, 12)}…` : '—'}
                          </td>
                          <td className="px-3 py-2 text-right">
                            <Button size="sm" onClick={() => setAuditModalId(row.id)}>
                              <Eye className="h-3.5 w-3.5" />
                              Inspect
                            </Button>
                          </td>
                        </tr>
                      ))}
                      {!privacyAuditLoading && (privacyAuditData?.items.length ?? 0) === 0 && (
                        <tr>
                          <td colSpan={7} className="px-4 py-8 text-center text-[var(--text-muted)]">
                            No LLM privacy audit entries recorded yet for the selected filters.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </DataTableWrapper>
              </div>
            )}

            {section === 'notifications' && (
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
                          setForm((prev) => ({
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
                            setForm((prev) => ({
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
                          onClick={() =>
                            setSecretModal({
                              key: 'smtp_password',
                              label: 'SMTP Password',
                              value: '',
                            })
                          }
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
            )}

            {section === 'detection' && (
              <div className="space-y-4">
                <h1 className="text-[15px] font-semibold">Detection Thresholds &amp; Lifecycle</h1>
                <KeyValueTable>
                  <KeyValueRow label="Monitoring Lifecycle Mode" helpTopic="monitoring_mode">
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
                  <KeyValueRow label="WAN Block Hit Threshold" helpTopic="zero_token_thresholds">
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
                  <KeyValueRow label="Alert Dedup Cooldown (minutes)" helpTopic="zero_token_thresholds">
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
                    helpTopic="whitelisted_outbound_ports"
                    hint="Comma-separated outbound destination ports (1-65535) dropped early by Vector. Triggers Vector reload."
                  >
                    <Input
                      value={strVal('whitelist_outbound_ports')}
                      onChange={(e) => setVal('whitelist_outbound_ports', e.target.value)}
                      placeholder="53,80,123,443,465,587,853,993,51820,1194"
                      className="font-mono"
                    />
                  </KeyValueRow>
                  <KeyValueRow
                    label="Trusted External IPs / CIDRs"
                    helpTopic="trusted_external_ips"
                    hint="Comma-separated external IPs or CIDRs excluded across Tier 1, Tier 2, and Tier 3."
                  >
                    <Input
                      value={strVal('whitelist_external_ips')}
                      onChange={(e) => setVal('whitelist_external_ips', e.target.value)}
                      placeholder="198.51.100.10,203.0.113.0/24"
                      className="font-mono"
                    />
                  </KeyValueRow>
                  {strVal('whitelist_internal_ips').trim() !== '' && (
                    <KeyValueRow
                      label="Legacy Internal IP Whitelist"
                      hint="Legacy setting exempting allowed outbound traffic only. Prefer Known Flows rules and clear this value."
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="rounded bg-[var(--bg-surface-hover)] px-2 py-1 font-mono text-[12px] text-[var(--text-primary)]">
                          {strVal('whitelist_internal_ips')}
                        </code>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => setVal('whitelist_internal_ips', '')}
                        >
                          Clear
                        </Button>
                      </div>
                    </KeyValueRow>
                  )}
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
              </div>
            )}

            {section === 'system' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h1 className="text-[15px] font-semibold">System, Security &amp; TLS</h1>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" onClick={() => void refetchStatus()}>
                      <RefreshCw className="h-3.5 w-3.5" />
                      Refresh Status
                    </Button>
                    <Button size="sm" onClick={handleExportBackup}>
                      <Download className="h-3.5 w-3.5" />
                      Export Masked JSON
                    </Button>
                  </div>
                </div>

                <Card className="p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                        <Lock className="h-4 w-4 text-[var(--accent)]" />
                        <span>Encrypted Backup &amp; Restore (.xsb)</span>
                        <HelpPopover topic="encrypted_backup" />
                      </div>
                      <p className="mt-0.5 text-[12px] text-[var(--text-secondary)]">
                        Create a portable AES-256-GCM archive of your database and re-encrypted
                        credentials, or restore a snapshot cleanly.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={() => setBackupExportOpen(true)}
                      >
                        <Download className="h-3.5 w-3.5" />
                        Create Encrypted Backup (.xsb)
                      </Button>
                      <Button size="sm" onClick={() => setBackupRestoreOpen(true)}>
                        <RotateCcw className="h-3.5 w-3.5" />
                        Restore from Backup...
                      </Button>
                    </div>
                  </div>
                </Card>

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

                <div className="space-y-3 border-t border-[var(--border-subtle)] pt-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="flex items-center gap-2 text-[14.5px] font-semibold">
                        <Activity className="h-4 w-4 text-[var(--accent)]" />
                        <span>Telemetry Silence Watchdog (&ldquo;Dead Man&apos;s Switch&rdquo;)</span>
                        <HelpPopover topic="watchdog_timers" />
                      </h2>
                      <p className="text-[12px] text-[var(--text-secondary)]">
                        Zero-Token monitoring for router telemetry silence, Loki/Vector health,
                        service heartbeats, and opt-in always-on Endpoint Agents.
                      </p>
                    </div>
                    <Button
                      size="sm"
                      disabled={runWatchdogMutation.isPending || isCheckingWatchdog}
                      onClick={() => runWatchdogMutation.mutate()}
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${runWatchdogMutation.isPending ? 'animate-spin' : ''}`}
                      />
                      Run Check Now
                    </Button>
                  </div>

                  <KeyValueTable>
                    <KeyValueRow
                      label="Enable Telemetry Watchdog"
                      hint="Runs every 60 seconds inside the Web control plane at 0 LLM token cost."
                    >
                      <Switch
                        checked={boolVal('watchdog_enabled', true)}
                        onCheckedChange={(v) => setVal('watchdog_enabled', v)}
                      />
                    </KeyValueRow>
                    <KeyValueRow
                      label="Router Silence Threshold (minutes)"
                      hint="Alert if no pfSense or FRITZ!Box telemetry arrives within this window (5–1440m)."
                    >
                      <Input
                        type="number"
                        min={5}
                        max={1440}
                        value={numVal('watchdog_router_silence_minutes', 30)}
                        onChange={(e) =>
                          setVal('watchdog_router_silence_minutes', Number(e.target.value))
                        }
                        className="w-28 font-mono tabular-nums"
                      />
                    </KeyValueRow>
                    <KeyValueRow
                      label="Pipeline Grace Period (minutes)"
                      hint="Consecutive outage time before alerting on Loki, Vector, or Analyzer/Collector heartbeats (1–120m)."
                    >
                      <Input
                        type="number"
                        min={1}
                        max={120}
                        value={numVal('watchdog_pipeline_grace_minutes', 5)}
                        onChange={(e) =>
                          setVal('watchdog_pipeline_grace_minutes', Number(e.target.value))
                        }
                        className="w-28 font-mono tabular-nums"
                      />
                    </KeyValueRow>
                    <KeyValueRow
                      label="Endpoint Agent Silence Threshold (minutes)"
                      hint="Applies only to hosts toggled on under Network → Endpoint Agents (5–1440m)."
                    >
                      <Input
                        type="number"
                        min={5}
                        max={1440}
                        value={numVal('watchdog_agent_silence_minutes', 30)}
                        onChange={(e) =>
                          setVal('watchdog_agent_silence_minutes', Number(e.target.value))
                        }
                        className="w-28 font-mono tabular-nums"
                      />
                    </KeyValueRow>
                    <KeyValueRow
                      label="Reminder Cooldown (minutes)"
                      hint="Wait before re-notifying for an unacknowledged outage (0 = disable reminders)."
                    >
                      <Input
                        type="number"
                        min={0}
                        max={10080}
                        value={numVal('watchdog_reminder_cooldown_minutes', 360)}
                        onChange={(e) =>
                          setVal('watchdog_reminder_cooldown_minutes', Number(e.target.value))
                        }
                        className="w-28 font-mono tabular-nums"
                      />
                    </KeyValueRow>
                    <KeyValueRow
                      label="Send Recovery Notifications"
                      hint="Notify via Telegram/Email with total downtime once a Watchdog alert recovers."
                    >
                      <Switch
                        checked={boolVal('watchdog_send_recovery', true)}
                        onCheckedChange={(v) => setVal('watchdog_send_recovery', v)}
                      />
                    </KeyValueRow>
                  </KeyValueTable>

                  {watchdogData && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-[12px] text-[var(--text-secondary)]">
                        <span className="font-medium text-[var(--text-primary)]">
                          Recent Watchdog Incidents ({watchdogData.incidents.length})
                        </span>
                        <span>
                          Opt-in watched agents:{' '}
                          <span className="font-mono">
                            {watchdogData.watched_agents.length > 0
                              ? watchdogData.watched_agents.join(', ')
                              : 'none'}
                          </span>
                        </span>
                      </div>

                      <DataTableWrapper label="Recent watchdog incidents">
                        <table>
                          <thead>
                            <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[11.5px] text-[var(--text-secondary)]">
                              <th className="px-3 py-2 font-medium">Status</th>
                              <th className="px-3 py-2 font-medium">Target</th>
                              <th className="px-3 py-2 font-medium">Detail</th>
                              <th className="px-3 py-2 font-medium">Opened</th>
                              <th className="px-3 py-2 font-medium">Downtime</th>
                              <th className="px-3 py-2 font-medium">Action</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-subtle)] text-[12px]">
                            {watchdogData.incidents.map((inc) => (
                              <tr key={inc.id}>
                                <td className="px-3 py-2">
                                  <Badge
                                    tone={
                                      inc.status === 'resolved'
                                        ? 'ok'
                                        : inc.severity === 'CRITICAL'
                                          ? 'crit'
                                          : 'warn'
                                    }
                                  >
                                    {inc.status === 'resolved' ? 'Resolved' : inc.severity}
                                  </Badge>
                                </td>
                                <td className="px-3 py-2 font-mono">{inc.target}</td>
                                <td className="px-3 py-2 text-[var(--text-secondary)]">
                                  {inc.detail || inc.title}
                                </td>
                                <td className="px-3 py-2 tabular-nums text-[var(--text-muted)]">
                                  {new Date(inc.opened_at).toLocaleString()}
                                </td>
                                <td className="px-3 py-2 font-mono tabular-nums">
                                  {inc.downtime_seconds !== null
                                    ? `${Math.floor(inc.downtime_seconds / 60)}m ${inc.downtime_seconds % 60}s`
                                    : '—'}
                                </td>
                                <td className="px-3 py-2">
                                  {inc.status === 'firing' && !inc.acknowledged_at ? (
                                    <Button
                                      size="sm"
                                      onClick={() => ackWatchdogMutation.mutate(inc.id)}
                                      disabled={ackWatchdogMutation.isPending}
                                    >
                                      <Check className="h-3 w-3" />
                                      Ack
                                    </Button>
                                  ) : inc.acknowledged_at ? (
                                    <span className="text-[11px] text-[var(--text-muted)]">
                                      Ack ({inc.acknowledged_by})
                                    </span>
                                  ) : (
                                    <span className="text-[11px] text-[var(--text-muted)]">—</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                            {watchdogData.incidents.length === 0 && (
                              <tr>
                                <td
                                  colSpan={6}
                                  className="px-4 py-5 text-center text-[var(--text-muted)]"
                                >
                                  No Watchdog incidents recorded.
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </DataTableWrapper>
                    </div>
                  )}
                </div>
              </div>
            )}

            {section !== 'privacy' && (
              <div className="flex justify-end gap-2 pt-2">
                <Button onClick={handleReset} disabled={saveMutation.isPending}>
                  Reset
                </Button>
                <Button variant="primary" onClick={handleSaveCurrent} disabled={saveMutation.isPending}>
                  {saveMutation.isPending ? 'Saving...' : 'Save'}
                </Button>
              </div>
            )}
          </>
        )}
      </div>

      <PrivacyAuditPayloadModal
        auditId={auditModalId}
        onClose={() => setAuditModalId(null)}
      />

      <EncryptedBackupExportModal
        open={backupExportOpen}
        onOpenChange={setBackupExportOpen}
      />

      <EncryptedBackupRestoreModal
        open={backupRestoreOpen}
        onOpenChange={setBackupRestoreOpen}
        context="settings"
        onRestored={(res) => {
          void (async () => {
            await queryClient.clear()
            await refresh()
            pushToast(
              `Backup restored (${res.manifest.mode === 'full' ? 'full' : 'config-only'}). Please sign in again.`,
              'ok',
            )
            navigate('/login')
          })()
        }}
      />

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
