import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  ChevronRight,
  Cpu,
  Eye,
  KeyRound,
  Laptop,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldPlus,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { AppShell, type SidebarItem } from '@/components/layout/AppShell'
import { RuleEditorModal, type RuleKind } from '@/components/rules/RuleEditorModal'
import {
  Badge,
  Button,
  Card,
  CopyButton,
  DataTableWrapper,
  HelpPopover,
  Input,
  ModalDialog,
  Select,
  StatusDot,
  Switch,
  TabsBar,
  useToast,
} from '@/components/ui/Primitives'
import {
  api,
  ApiError,
  type DiscoveredDevice,
  type EndpointAgent,
  type ExplorerEvent,
} from '@/lib/api'
import { useAuth } from '@/lib/auth'

type NetworkTab = 'devices' | 'agents' | 'enroll' | 'events'
type AgentPlatform = 'macos' | 'linux' | 'windows' | 'qnap'

function formatDeviceSource(source: string): { label: string; title: string } {
  switch (source) {
    case 'dhcp':
      return {
        label: 'DHCP',
        title: 'Learned from pfSense DHCP lease syslog (IP, MAC, hostname).',
      }
    case 'ptr':
      return {
        label: 'DNS (PTR)',
        title:
          'Hostname resolved via Reverse DNS (PTR) before a DHCP renewal was observed. MAC address populates automatically on next DHCP renewal or Endpoint Agent heartbeat.',
      }
    case 'endpoint_agent':
      return {
        label: 'Agent',
        title: 'Reported directly by an enrolled Endpoint Audit Agent.',
      }
    case 'fritzbox':
      return {
        label: 'FRITZ!Box',
        title: 'Discovered via FRITZ!Box TR-064 host table.',
      }
    default:
      return {
        label: source || '-',
        title: '',
      }
  }
}

export function NetworkPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const { pushToast } = useToast()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const initialTab = (searchParams.get('tab') as NetworkTab) || 'devices'
  const [activeTab, setActiveTab] = useState<NetworkTab>(
    ['devices', 'agents', 'enroll', 'events'].includes(initialTab) ? initialTab : 'devices',
  )

  // Devices filter
  const [deviceSearch, setDeviceSearch] = useState('')
  const [deviceSourceFilter, setDeviceSourceFilter] = useState('')

  // Enrollment state
  const [platform, setPlatform] = useState<AgentPlatform>('macos')
  const [privacyProfile, setPrivacyProfile] = useState<'balanced' | 'minimal'>('balanced')
  const [customIngestUrl, setCustomIngestUrl] = useState('')
  const [revealedToken, setRevealedToken] = useState<string>('')
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false)

  // Event Explorer state
  const [evSource, setEvSource] = useState('all')
  const [evTier, setEvTier] = useState('')
  const [evMinutes, setEvMinutes] = useState(60)
  const [evSearch, setEvSearch] = useState('')
  const [evLimit, setEvLimit] = useState(100)
  const [submittedExplorer, setSubmittedExplorer] = useState({
    source: 'all',
    tier: '',
    minutes: 60,
    search: '',
    limit: 100,
  })

  // Review & Suppress modal from Event Explorer
  const [suppressEvent, setSuppressEvent] = useState<ExplorerEvent | null>(null)

  const selectTab = (tab: NetworkTab) => {
    setActiveTab(tab)
    setSearchParams({ tab }, { replace: true })
  }

  const devicesQuery = useQuery({
    queryKey: ['network-devices'],
    queryFn: () => api.getDevices(168),
    enabled: activeTab === 'devices',
    refetchInterval: 30000,
  })

  const agentsQuery = useQuery({
    queryKey: ['network-agents'],
    queryFn: () => api.getAgents(168),
    enabled: activeTab === 'agents',
    refetchInterval: 30000,
  })

  const watchdogQuery = useQuery({
    queryKey: ['watchdog-status'],
    queryFn: api.getWatchdogStatus,
    enabled: activeTab === 'agents',
    refetchInterval: 30000,
  })

  const toggleWatchdogMut = useMutation({
    mutationFn: ({ host, watched }: { host: string; watched: boolean }) =>
      api.setWatchdogAgent(host, watched),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['watchdog-status'] })
      pushToast(
        res.watched
          ? `Watchdog enabled for '${res.host}'.`
          : `Watchdog disabled for '${res.host}'.`,
        'ok',
      )
    },
    onError: (err) => {
      pushToast(
        err instanceof ApiError ? err.message : 'Failed to update agent watchdog setting',
        'error',
      )
    },
  })

  const enrollQuery = useQuery({
    queryKey: ['network-enrollment'],
    queryFn: api.getEnrollment,
    enabled: activeTab === 'enroll',
  })

  useEffect(() => {
    if (enrollQuery.data?.ingest_url && !customIngestUrl) {
      setCustomIngestUrl(enrollQuery.data.ingest_url)
    }
  }, [enrollQuery.data?.ingest_url, customIngestUrl])

  const eventsQuery = useQuery({
    queryKey: ['network-events', submittedExplorer],
    queryFn: () => api.queryEvents(submittedExplorer),
    enabled: activeTab === 'events',
  })

  const revealTokenMut = useMutation({
    mutationFn: api.revealEnrollmentToken,
    onSuccess: (res) => {
      if (!res.token_configured) {
        pushToast('No endpoint ingest token configured yet. Click Rotate Token to generate one.', 'info')
      }
      setRevealedToken(res.token)
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Failed to reveal token', 'error'),
  })

  const rotateTokenMut = useMutation({
    mutationFn: api.rotateEnrollmentToken,
    onSuccess: (res) => {
      setRevealedToken(res.token)
      setRotateConfirmOpen(false)
      void queryClient.invalidateQueries({ queryKey: ['network-enrollment'] })
      pushToast(
        res.vector_reloaded
          ? `Endpoint token rotated (v${res.config_version}, Vector reloaded).`
          : `Endpoint token rotated (v${res.config_version}).`,
        'ok',
      )
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Rotate failed', 'error'),
  })

  const reviewSuppressMut = useMutation({
    mutationFn: async ({
      kind,
      payload,
    }: {
      kind: RuleKind
      payload: Record<string, unknown>
    }): Promise<unknown> => {
      if (kind === 'endpoint') return api.createEndpointRule(payload)
      if (kind === 'fritzbox') return api.createFritzBoxRule(payload)
      return api.createFlowRule(payload)
    },
    onSuccess: () => {
      setSuppressEvent(null)
      void queryClient.invalidateQueries({ queryKey: ['rules-bundle'] })
      void queryClient.invalidateQueries({ queryKey: ['rules-suggestions'] })
      pushToast('Suppression rule saved to ./config.', 'ok')
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Failed to add rule', 'error'),
  })

  const eventDraftSpec = useMemo((): {
    ruleType: RuleKind
    initialRule: Record<string, unknown>
    broadWarning?: string
  } | null => {
    if (!suppressEvent) return null
    const desc = `Authorized ${suppressEvent.sub_type}`
    if (suppressEvent.source === 'endpoint_audit') {
      return {
        ruleType: 'endpoint',
        initialRule: {
          enabled: true,
          host: suppressEvent.host || '*',
          category: suppressEvent.tier_or_category || '*',
          sub_type: suppressEvent.sub_type || '*',
          process_name: suppressEvent.process_name || '*',
          binary_path: suppressEvent.binary_path || '*',
          persistence_path: suppressEvent.persistence_path || '*',
          user: suppressEvent.user || '*',
          description: desc,
        },
      }
    }
    if (suppressEvent.source === 'fritzbox') {
      return {
        ruleType: 'fritzbox',
        initialRule: {
          enabled: true,
          category: suppressEvent.tier_or_category || '*',
          sub_type: suppressEvent.sub_type || '*',
          hostname: suppressEvent.src_host || '*',
          mac: suppressEvent.src_mac || '*',
          dst_ip: suppressEvent.dst_ip || '*',
          ip:
            !suppressEvent.src_mac && !suppressEvent.dst_ip
              ? suppressEvent.src_ip || '*'
              : '*',
          port: suppressEvent.dst_port && suppressEvent.dst_port !== '0' ? suppressEvent.dst_port : '*',
          proto: suppressEvent.proto || '*',
          description: desc,
        },
      }
    }
    const dstHost = suppressEvent.dst_host || '*'
    const dstIp = !suppressEvent.dst_host ? suppressEvent.dst_ip || '*' : '*'
    return {
      ruleType: 'flow',
      initialRule: {
        enabled: true,
        src_host: suppressEvent.src_host || '*',
        src_mac: suppressEvent.src_mac || '*',
        src_ip: !suppressEvent.src_host && !suppressEvent.src_mac ? suppressEvent.src_ip || '*' : '*',
        dst_host: dstHost,
        dst_ip: dstIp,
        ports:
          suppressEvent.dst_port && suppressEvent.dst_port !== '0'
            ? [suppressEvent.dst_port]
            : [],
        proto: suppressEvent.proto || '*',
        sub_types:
          suppressEvent.sub_type && suppressEvent.sub_type !== 'unknown'
            ? [suppressEvent.sub_type]
            : [],
        description: desc,
      },
      broadWarning:
        dstHost === '*' && dstIp === '*'
          ? 'Destination is wildcard (*). Consider narrowing destination host/IP or port.'
          : undefined,
    }
  }, [suppressEvent])

  const filteredDevices = useMemo(() => {
    const items = devicesQuery.data?.devices || []
    const needle = deviceSearch.trim().toLowerCase()
    return items.filter((d: DiscoveredDevice) => {
      if (deviceSourceFilter && d.source !== deviceSourceFilter) return false
      if (!needle) return true
      return (
        d.ip.toLowerCase().includes(needle) ||
        d.hostname.toLowerCase().includes(needle) ||
        d.mac.toLowerCase().includes(needle) ||
        d.interface.toLowerCase().includes(needle) ||
        (d.vendor || '').toLowerCase().includes(needle)
      )
    })
  }, [devicesQuery.data?.devices, deviceSearch, deviceSourceFilter])

  const effectiveUrl = customIngestUrl || enrollQuery.data?.ingest_url || 'http://192.168.1.10:5142/v1/events'
  const tokenPlaceholder = revealedToken || '<ENDPOINT_INGEST_TOKEN>'

  const installSnippet = useMemo(() => {
    if (platform === 'macos') {
      return `sudo ./agent/install/macos/install.sh \\\n  --binary /path/to/pfsensemon-agent-darwin-arm64 \\\n  --vector-url "${effectiveUrl}" \\\n  --token "${tokenPlaceholder}" \\\n  --profile ${privacyProfile}`
    }
    if (platform === 'linux') {
      return `sudo ./agent/install/linux/install.sh \\\n  --binary /path/to/pfsensemon-agent-linux-amd64 \\\n  --vector-url "${effectiveUrl}" \\\n  --token "${tokenPlaceholder}" \\\n  --profile ${privacyProfile}`
    }
    if (platform === 'windows') {
      return `.\\agent\\install\\windows\\install.ps1 \`\n  -BinaryPath C:\\Temp\\pfsensemon-agent-windows-amd64.exe \`\n  -VectorUrl "${effectiveUrl}" \`\n  -Token "${tokenPlaceholder}" \`\n  -PrivacyProfile ${privacyProfile}`
    }
    return `./agent/install/qnap/install-native.sh \\\n  --binary /share/Public/pfsensemon-agent-linux-amd64 \\\n  --vector-url "${effectiveUrl}" \\\n  --token "${tokenPlaceholder}" \\\n  --profile ${privacyProfile}`
  }, [platform, effectiveUrl, tokenPlaceholder, privacyProfile])

  const agentYamlSnippet = useMemo(
    () =>
      `vector_url: "${effectiveUrl}"\nbearer_token: "${tokenPlaceholder}"\nprivacy_profile: "${privacyProfile}"\nflush_interval_seconds: 10\nheartbeat_interval_seconds: 300`,
    [effectiveUrl, tokenPlaceholder, privacyProfile],
  )

  const sidebarItems: SidebarItem[] = [
    {
      id: 'devices',
      label: 'Devices',
      icon: <Laptop className="h-3.5 w-3.5" />,
      tooltipTopic: 'net_devices',
    },
    {
      id: 'agents',
      label: 'Endpoint Agents',
      icon: <Cpu className="h-3.5 w-3.5" />,
      tooltipTopic: 'net_agents',
    },
    {
      id: 'enroll',
      label: 'Enroll Agent',
      icon: <Plus className="h-3.5 w-3.5" />,
      tooltipTopic: 'net_enroll',
    },
    {
      id: 'events',
      label: 'Event Explorer',
      icon: <Activity className="h-3.5 w-3.5" />,
      tooltipTopic: 'net_events',
    },
  ]

  return (
    <AppShell
      sidebarTitle="Network & Endpoints"
      sidebarItems={sidebarItems}
      activeSidebarId={activeTab}
      onSelectSidebar={(id) => selectTab(id as NetworkTab)}
    >
      <div className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-6 pt-4 pb-2">
          <div>
            <h1 className="text-[17px] font-semibold">Network Inventory, Endpoint Agents &amp; Logs</h1>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Live LAN device discovery, connected endpoint telemetry agents, and bounded Loki event
              exploration.
            </p>
          </div>
          {activeTab === 'devices' && devicesQuery.data && (
            <Badge tone="neutral">{devicesQuery.data.total} discovered host(s)</Badge>
          )}
          {activeTab === 'agents' && agentsQuery.data && (
            <Badge tone={agentsQuery.data.summary.online > 0 ? 'ok' : 'neutral'}>
              {agentsQuery.data.summary.online} online / {agentsQuery.data.summary.total} total
            </Badge>
          )}
        </div>
        <div className="mx-auto max-w-7xl">
          <TabsBar
            tabs={[
              { id: 'devices', label: 'Devices' },
              { id: 'agents', label: 'Endpoint Agents' },
              { id: 'enroll', label: 'Enroll Agent' },
              { id: 'events', label: 'Event Explorer' },
            ]}
            activeId={activeTab}
            onSelect={(id) => selectTab(id as NetworkTab)}
          />
        </div>
      </div>

      <div className="mx-auto max-w-7xl space-y-4 px-4 py-5 sm:px-6">
        {activeTab === 'devices' && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-64">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-[var(--text-muted)]" />
                  <Input
                    aria-label="Filter devices"
                    placeholder="Search IP, hostname, MAC, vendor..."
                    value={deviceSearch}
                    onChange={(e) => setDeviceSearch(e.target.value)}
                    className="pl-8"
                  />
                </div>
                <Select
                  aria-label="Filter device source"
                  value={deviceSourceFilter}
                  onChange={(e) => setDeviceSourceFilter(e.target.value)}
                >
                  <option value="">All Sources</option>
                  <option value="dhcp">DHCP</option>
                  <option value="endpoint_agent">Endpoint Agent</option>
                  <option value="fritzbox">FRITZ!Box</option>
                  <option value="ptr">Reverse DNS (PTR)</option>
                </Select>
              </div>
              <Button
                size="sm"
                onClick={() => void devicesQuery.refetch()}
                disabled={devicesQuery.isFetching}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${devicesQuery.isFetching ? 'animate-spin' : ''}`} />
                Refresh
              </Button>
            </div>

            <DataTableWrapper label="Discovered LAN devices">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-3 py-2 font-medium">IP Address</th>
                    <th className="px-3 py-2 font-medium">Hostname</th>
                    <th className="px-3 py-2 font-medium">MAC Address</th>
                    <th className="px-3 py-2 font-medium">Interface</th>
                    <th className="px-3 py-2 font-medium">
                      <span className="inline-flex items-center gap-1">
                        <span>Source</span>
                        <HelpPopover topic="device_source" />
                      </span>
                    </th>
                    <th className="px-3 py-2 font-medium">Endpoint Agent</th>
                    <th className="px-3 py-2 font-medium">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {filteredDevices.map((dev: DiscoveredDevice) => {
                    const srcMeta = formatDeviceSource(dev.source)
                    return (
                    <tr key={`${dev.ip}-${dev.mac}`} className="hover:bg-[var(--bg-surface-hover)]/40">
                      <td className="px-3 py-2 font-mono text-[12px]">{dev.ip}</td>
                      <td className="px-3 py-2 font-medium">{dev.hostname || '-'}</td>
                      <td
                        className="px-3 py-2 font-mono text-[12px] text-[var(--text-secondary)]"
                        title={
                          !dev.mac && dev.source === 'ptr'
                            ? 'DNS PTR records do not carry Layer-2 MAC addresses; MAC will populate on the next DHCP renewal or Endpoint Agent enrollment.'
                            : undefined
                        }
                      >
                        <div>{dev.mac || '-'}</div>
                        {dev.vendor && (
                          <div className="font-sans text-[11px] text-[var(--text-muted)]">
                            {dev.vendor}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">{dev.interface || '-'}</td>
                      <td className="px-3 py-2">
                        <span title={srcMeta.title}>
                          <Badge tone="neutral">{srcMeta.label}</Badge>
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        {dev.has_agent ? (
                          <span className="inline-flex items-center gap-1.5 text-[12px]">
                            <StatusDot status={dev.agent_status || 'running'} />
                            <span>
                              {dev.agent_os || 'agent'} ({dev.agent_status || 'online'})
                            </span>
                          </span>
                        ) : (
                          <span className="text-[12px] text-[var(--text-muted)]">-</span>
                        )}
                      </td>
                      <td className="tabular-nums px-3 py-2 text-[12px] text-[var(--text-secondary)]">
                        {dev.last_seen ? new Date(dev.last_seen).toLocaleString() : '-'}
                      </td>
                    </tr>
                    )
                  })}
                  {!devicesQuery.isLoading && filteredDevices.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-4 py-8 text-center text-[var(--text-muted)]">
                        No DHCP leases or endpoint host identities observed yet in the last 7 days.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </DataTableWrapper>
          </>
        )}

        {activeTab === 'agents' && (
          <>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Card className="p-3.5">
                <div className="text-[12px] text-[var(--text-secondary)]">Total Agents</div>
                <div className="tabular-nums mt-1 text-[22px] font-semibold">
                  {agentsQuery.data?.summary.total ?? 0}
                </div>
              </Card>
              <Card className="p-3.5">
                <div className="text-[12px] text-[var(--text-secondary)]">Online (&le;15m)</div>
                <div className="tabular-nums mt-1 text-[22px] font-semibold text-[var(--status-ok)]">
                  {agentsQuery.data?.summary.online ?? 0}
                </div>
              </Card>
              <Card className="p-3.5">
                <div className="text-[12px] text-[var(--text-secondary)]">Stale (&le;24h)</div>
                <div className="tabular-nums mt-1 text-[22px] font-semibold text-[var(--status-warn)]">
                  {agentsQuery.data?.summary.stale ?? 0}
                </div>
              </Card>
              <Card className="p-3.5">
                <div className="text-[12px] text-[var(--text-secondary)]">Offline</div>
                <div className="tabular-nums mt-1 text-[22px] font-semibold text-[var(--status-crit)]">
                  {agentsQuery.data?.summary.offline ?? 0}
                </div>
              </Card>
            </div>

            <DataTableWrapper label="Connected endpoint agents">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Host</th>
                    <th className="px-3 py-2 font-medium">OS</th>
                    <th className="px-3 py-2 font-medium">IP Addresses</th>
                    <th className="px-3 py-2 font-medium">Privacy Profile</th>
                    <th className="px-3 py-2 font-medium">Events (7d)</th>
                    <th className="px-3 py-2 font-medium">Last Seen</th>
                    <th className="px-3 py-2 font-medium">
                      <span className="inline-flex items-center gap-1">
                        <span>Watchdog</span>
                        <HelpPopover topic="agent_watchdog" align="end" />
                      </span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {(agentsQuery.data?.agents || []).map((ag: EndpointAgent) => {
                    const isWatched = (watchdogQuery.data?.watched_agents || []).includes(
                      ag.host.toLowerCase(),
                    )
                    return (
                      <tr key={ag.host} className="hover:bg-[var(--bg-surface-hover)]/40">
                        <td className="px-3 py-2">
                          <span className="inline-flex items-center gap-1.5 capitalize">
                            <StatusDot
                              status={
                                ag.status === 'online'
                                  ? 'running'
                                  : ag.status === 'stale'
                                    ? 'stale'
                                    : 'offline'
                              }
                            />
                            {ag.status}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-medium font-mono">{ag.host}</td>
                        <td className="px-3 py-2 uppercase text-[12px]">{ag.host_os}</td>
                        <td className="px-3 py-2 font-mono text-[12px]">
                          {ag.host_ips.join(', ') || '-'}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone="neutral">{ag.privacy_profile}</Badge>
                        </td>
                        <td className="tabular-nums px-3 py-2 font-mono">{ag.event_count}</td>
                        <td className="tabular-nums px-3 py-2 text-[12px] text-[var(--text-secondary)]">
                          {new Date(ag.last_seen).toLocaleString()}
                        </td>
                        <td className="px-3 py-2">
                          <Switch
                            aria-label={`Watchdog for ${ag.host}`}
                            checked={isWatched}
                            disabled={!isAdmin || toggleWatchdogMut.isPending}
                            onCheckedChange={(checked) =>
                              toggleWatchdogMut.mutate({ host: ag.host, watched: checked })
                            }
                          />
                        </td>
                      </tr>
                    )
                  })}
                  {!agentsQuery.isLoading && (agentsQuery.data?.agents || []).length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-4 py-8 text-center text-[var(--text-muted)]">
                        <p className="mb-3">
                          No Endpoint Agents have sent telemetry in the last 7 days.
                        </p>
                        <Button variant="primary" size="sm" onClick={() => selectTab('enroll')}>
                          Enroll First Endpoint Agent
                        </Button>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </DataTableWrapper>
          </>
        )}

        {activeTab === 'enroll' && (
          <div className="space-y-4">
            <Card className="p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-1.5">
                    <h2 className="text-[15px] font-semibold">Endpoint Agent Enrollment</h2>
                    <HelpPopover topic="agent_enrollment" />
                  </div>
                  <p className="text-[12.5px] text-[var(--text-secondary)]">
                    Deploy the zero-dependency <span className="font-mono">pfsensemon-agent</span>{' '}
                    binary on macOS, Linux, Windows, or QNAP hosts to correlate sockets and processes
                    with firewall logs.
                  </p>
                </div>
                <Badge tone={enrollQuery.data?.endpoint_audit_enabled ? 'ok' : 'warn'}>
                  {enrollQuery.data?.endpoint_audit_enabled
                    ? 'Endpoint Correlation Enabled'
                    : 'Endpoint Correlation Disabled'}
                </Badge>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                    Vector Endpoint Ingest URL (TCP 5142)
                  </label>
                  <Input
                    value={customIngestUrl}
                    onChange={(e) => setCustomIngestUrl(e.target.value)}
                    placeholder="http://192.168.1.10:5142/v1/events"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                    Privacy Profile
                  </label>
                  <Select
                    value={privacyProfile}
                    onChange={(e) =>
                      setPrivacyProfile(e.target.value === 'minimal' ? 'minimal' : 'balanced')
                    }
                  >
                    <option value="balanced">balanced (Process, Socket, Auth, Persistence)</option>
                    <option value="minimal">minimal (Sanitized cmdline &amp; high-signal only)</option>
                  </Select>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-4 py-3">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2 text-[12.5px] font-medium">
                    <KeyRound className="h-3.5 w-3.5 text-[var(--accent)]" />
                    <span>Bearer Ingest Token (ENDPOINT_INGEST_TOKEN)</span>
                    <Badge tone={enrollQuery.data?.token_configured ? 'ok' : 'warn'}>
                      {enrollQuery.data?.token_configured
                        ? enrollQuery.data.token_masked
                        : 'Not set'}
                    </Badge>
                  </div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    {isAdmin
                      ? revealedToken
                        ? 'Token revealed below in snippets. Clear page or rotate anytime.'
                        : 'Reveal the current token to inject it into install commands, or rotate to issue a new key.'
                      : 'Administrator role required to reveal or rotate the Bearer ingest token.'}
                  </div>
                </div>

                {isAdmin && (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      disabled={revealTokenMut.isPending}
                      onClick={() => revealTokenMut.mutate()}
                    >
                      <Eye className="h-3.5 w-3.5" />
                      {revealedToken ? 'Refresh Token' : 'Reveal Token'}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setRotateConfirmOpen(true)}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Rotate Token
                    </Button>
                    {revealedToken && (
                      <CopyButton value={revealedToken} label="Copy bearer token" />
                    )}
                  </div>
                )}
              </div>
            </Card>

            <Card className="overflow-hidden">
              <TabsBar
                tabs={[
                  { id: 'macos', label: 'macOS (LaunchDaemon)' },
                  { id: 'linux', label: 'Linux (systemd)' },
                  { id: 'windows', label: 'Windows (Task Scheduler)' },
                  { id: 'qnap', label: 'QNAP NAS' },
                ]}
                activeId={platform}
                onSelect={(id) => setPlatform(id as AgentPlatform)}
              />
              <div className="space-y-4 p-5">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[12.5px] font-semibold">1. Install Command</span>
                    <CopyButton value={installSnippet} label={`Copy ${platform} install command`} />
                  </div>
                  <pre className="overflow-x-auto rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-input)] p-3 font-mono text-[12px]">
                    <code>{installSnippet}</code>
                  </pre>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[12.5px] font-semibold">2. Standalone agent.yaml</span>
                    <CopyButton value={agentYamlSnippet} label="Copy agent.yaml configuration" />
                  </div>
                  <pre className="overflow-x-auto rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-input)] p-3 font-mono text-[12px]">
                    <code>{agentYamlSnippet}</code>
                  </pre>
                </div>
              </div>
            </Card>
          </div>
        )}

        {activeTab === 'events' && (
          <>
            <Card className="p-4 space-y-3">
              <div className="flex items-center gap-1.5 text-[13px] font-semibold">
                <span>Event Explorer</span>
                <HelpPopover topic="event_explorer" />
              </div>
              <form
                className="grid grid-cols-1 gap-2.5 sm:grid-cols-6"
                onSubmit={(e) => {
                  e.preventDefault()
                  setSubmittedExplorer({
                    source: evSource,
                    tier: evTier,
                    minutes: evMinutes,
                    search: evSearch,
                    limit: evLimit,
                  })
                }}
              >
                <Select
                  aria-label="Event source"
                  value={evSource}
                  onChange={(e) => setEvSource(e.target.value)}
                >
                  <option value="all">All Sources</option>
                  <option value="pfsense">pfSense</option>
                  <option value="endpoint_audit">Endpoint Audit</option>
                  <option value="fritzbox">FRITZ!Box</option>
                </Select>

                <Select
                  aria-label="Tier or category"
                  value={evTier}
                  onChange={(e) => setEvTier(e.target.value)}
                >
                  <option value="">All Tiers / Categories</option>
                  <option value="tier_1_outbound_suspicious">Tier 1 Outbound</option>
                  <option value="tier_2_access_and_auth">Tier 2 Auth</option>
                  <option value="tier_3_wan_blocked">Tier 3 WAN Blocked</option>
                  <option value="tier_0_dhcp_identity">Tier 0 DHCP</option>
                  <option value="persistence">Endpoint Persistence</option>
                  <option value="network_socket">Endpoint Socket</option>
                  <option value="auth">Endpoint / FB Auth</option>
                  <option value="exposure">FRITZ!Box Exposure</option>
                </Select>

                <Select
                  aria-label="Timeframe"
                  value={String(evMinutes)}
                  onChange={(e) => setEvMinutes(Number(e.target.value))}
                >
                  <option value="15">Last 15 min</option>
                  <option value="60">Last 1 hour</option>
                  <option value="360">Last 6 hours</option>
                  <option value="1440">Last 24 hours</option>
                </Select>

                <Input
                  aria-label="Search events"
                  placeholder="IP, host, port, process..."
                  value={evSearch}
                  onChange={(e) => setEvSearch(e.target.value)}
                  className="sm:col-span-2"
                />

                <div className="flex gap-2">
                  <Select
                    aria-label="Event limit"
                    value={String(evLimit)}
                    onChange={(e) => setEvLimit(Number(e.target.value))}
                  >
                    <option value="50">50</option>
                    <option value="100">100</option>
                    <option value="250">250</option>
                    <option value="500">500</option>
                  </Select>
                  <Button type="submit" variant="primary" disabled={eventsQuery.isFetching}>
                    Query
                  </Button>
                </div>
              </form>
            </Card>

            <DataTableWrapper label="Event explorer results" className="max-h-[68vh]">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-3 py-2 font-medium">Time</th>
                    <th className="px-3 py-2 font-medium">
                      <span className="inline-flex items-center gap-1">
                        <span>Source</span>
                        <HelpPopover topic="device_source" />
                      </span>
                    </th>
                    <th className="px-3 py-2 font-medium">Tier / Category</th>
                    <th className="px-3 py-2 font-medium">Summary &amp; Payload</th>
                    <th className="px-3 py-2 text-right font-medium">Hits</th>
                    {isAdmin && <th className="px-3 py-2 text-right font-medium">Rule</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {(eventsQuery.data?.events || []).map((ev: ExplorerEvent) => {
                    const suppressible =
                      ev.tier_or_category === 'tier_1_outbound_suspicious' ||
                      ev.source === 'endpoint_audit' ||
                      ev.source === 'fritzbox'
                    return (
                      <tr key={ev.id} className="align-top hover:bg-[var(--bg-surface-hover)]/40">
                        <td className="tabular-nums whitespace-nowrap px-3 py-2 text-[11.5px] text-[var(--text-secondary)]">
                          {new Date(ev.timestamp).toLocaleString()}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone="neutral" className="font-mono">
                            {ev.source}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11.5px]">{ev.tier_or_category}</td>
                        <td className="px-3 py-2">
                          <details className="xsm-details">
                            <summary className="flex items-center gap-1.5 font-mono text-[12px] text-[var(--text-primary)]">
                              <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                              <span className="truncate">{ev.summary || ev.raw_log}</span>
                            </summary>
                            <div className="mt-2 space-y-1.5 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-input)] p-2.5 text-[11.5px]">
                              {ev.raw_log && (
                                <div className="font-mono break-all text-[var(--text-secondary)]">
                                  {ev.raw_log}
                                </div>
                              )}
                              <pre className="max-h-48 overflow-auto font-mono text-[11px] text-[var(--text-muted)]">
                                {JSON.stringify(ev.fields, null, 2)}
                              </pre>
                            </div>
                          </details>
                        </td>
                        <td className="tabular-nums px-3 py-2 text-right font-mono">
                          {ev.hit_count}
                        </td>
                        {isAdmin && (
                          <td className="px-3 py-2 text-right">
                            {suppressible ? (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => setSuppressEvent(ev)}
                              >
                                <ShieldPlus className="h-3.5 w-3.5 text-[var(--accent)]" />
                                Review &amp; Suppress
                              </Button>
                            ) : (
                              <span className="text-[11px] text-[var(--text-muted)]">-</span>
                            )}
                          </td>
                        )}
                      </tr>
                    )
                  })}
                  {!eventsQuery.isLoading && (eventsQuery.data?.events || []).length === 0 && (
                    <tr>
                      <td
                        colSpan={isAdmin ? 6 : 5}
                        className="px-4 py-8 text-center text-[var(--text-muted)]"
                      >
                        <Server className="mx-auto mb-2 h-5 w-5 opacity-60" />
                        No events matched the selected filters in Loki.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </DataTableWrapper>
          </>
        )}
      </div>

      <ModalDialog
        open={rotateConfirmOpen}
        onOpenChange={setRotateConfirmOpen}
        title="Rotate Endpoint Ingest Token"
        description="Rotating generates a new 48-character Bearer token and hot-reloads Vector immediately. Existing Endpoint Agents using the previous token will stop authenticating until their agent.yaml is updated."
      >
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" onClick={() => setRotateConfirmOpen(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="danger"
            disabled={rotateTokenMut.isPending}
            onClick={() => rotateTokenMut.mutate()}
          >
            {rotateTokenMut.isPending ? 'Rotating...' : 'Rotate & Reload Vector'}
          </Button>
        </div>
      </ModalDialog>

      <RuleEditorModal
        open={Boolean(suppressEvent && eventDraftSpec)}
        onOpenChange={(open) => {
          if (!open) setSuppressEvent(null)
        }}
        ruleType={eventDraftSpec?.ruleType || 'flow'}
        mode="review"
        initialRule={eventDraftSpec?.initialRule}
        broadWarning={eventDraftSpec?.broadWarning}
        isSaving={reviewSuppressMut.isPending}
        onSave={(payload) => {
          if (!eventDraftSpec) return
          reviewSuppressMut.mutate({ kind: eventDraftSpec.ruleType, payload })
        }}
      />
    </AppShell>
  )
}
