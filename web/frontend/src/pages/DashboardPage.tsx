import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, Check, Play, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { AppShell } from '@/components/layout/AppShell'
import {
  Badge,
  Button,
  Card,
  DataTableWrapper,
  HelpPopover,
  StatusDot,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'
import { useAuth } from '@/lib/auth'

function severityTone(severity: string): 'crit' | 'warn' | 'info' {
  const s = severity.toUpperCase()
  if (s === 'CRITICAL') return 'crit'
  if (s === 'WARNING') return 'warn'
  return 'info'
}

export function DashboardPage() {
  const { user } = useAuth()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [hours, setHours] = useState(24)
  const [activeTriggerId, setActiveTriggerId] = useState<string | null>(null)
  const [triggerStatusText, setTriggerStatusText] = useState<string>('')

  const { data, isLoading, refetch, isFetching } = useQuery({
    queryKey: ['dashboard-overview', hours],
    queryFn: () => api.getDashboardOverview(hours),
    refetchInterval: 15000,
  })

  const watchdogQuery = useQuery({
    queryKey: ['watchdog-status'],
    queryFn: api.getWatchdogStatus,
    refetchInterval: 30000,
  })

  const watchdogCheckMut = useMutation({
    mutationFn: () => api.runWatchdogCheck(),
    onSuccess: (res) => {
      queryClient.setQueryData(['watchdog-status'], res)
      pushToast(
        res.active_incidents.length > 0
          ? `Watchdog check completed: ${res.active_incidents.length} active alert(s).`
          : 'Watchdog check completed: all monitored components healthy.',
        res.active_incidents.length > 0 ? 'error' : 'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Watchdog check failed', 'error')
    },
  })

  const watchdogAckMut = useMutation({
    mutationFn: (id: string) => api.ackWatchdogIncident(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['watchdog-status'] })
      pushToast('Watchdog incident acknowledged (reminders muted until recovery).', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to acknowledge incident', 'error')
    },
  })

  useEffect(() => {
    if (!activeTriggerId) return
    const interval = window.setInterval(() => {
      void api
        .getTriggerStatus(activeTriggerId)
        .then((res) => {
          const t = res.trigger
          setTriggerStatusText(`${t.status}: ${t.detail}`)
          if (t.status === 'completed' || t.status === 'failed') {
            setActiveTriggerId(null)
            pushToast(
              t.status === 'completed' ? `Analysis completed: ${t.detail}` : `Analysis failed: ${t.detail}`,
              t.status === 'completed' ? 'ok' : 'error',
            )
            void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
            void queryClient.invalidateQueries({ queryKey: ['reports-unread-badge'] })
          }
        })
        .catch(() => setActiveTriggerId(null))
    }, 2000)
    return () => window.clearInterval(interval)
  }, [activeTriggerId, pushToast, queryClient])

  const handleRunAnalysis = async () => {
    try {
      const res = await api.triggerAnalysis()
      setActiveTriggerId(res.trigger.id)
      setTriggerStatusText(`${res.trigger.status}: ${res.trigger.detail}`)
      pushToast('Manual analysis window queued for analyzer.', 'info')
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to trigger analysis', 'error')
    }
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl space-y-5 px-4 py-5 sm:px-6">
        {/* Top Summary Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-[17px] font-semibold">Security Overview</h1>
              {data && (
                <>
                  <Badge tone="info">{data.router_source.toUpperCase()}</Badge>
                  {data.pfsense_double_nat_dmz && <Badge tone="warn">Double-NAT DMZ</Badge>}
                  <Badge tone="neutral" className="inline-flex items-center gap-1">
                    <span>Mode: {data.monitoring_mode}</span>
                    <HelpPopover topic="monitoring_mode" />
                  </Badge>
                  <Badge tone="neutral">
                    LLM: {data.llm_provider} / {data.llm_model}
                  </Badge>
                  <Badge tone="neutral" className="font-mono">
                    Config v{data.config_version}
                  </Badge>
                </>
              )}
            </div>
            <p className="mt-0.5 text-[12px] text-[var(--text-secondary)]">
              {data?.kpis.last_event_at
                ? `Last telemetry event: ${new Date(data.kpis.last_event_at).toLocaleString()}`
                : 'Waiting for incoming router or endpoint telemetry'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
              {[6, 24, 72].map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => setHours(h)}
                  className={`rounded-[2px] px-2.5 py-1 cursor-pointer ${
                    hours === h
                      ? 'bg-[var(--accent)] text-white font-medium'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {h}h
                </button>
              ))}
            </div>

            <Button size="sm" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </Button>

            {user?.role === 'admin' && (
              <div className="flex items-center gap-1">
                <Button
                  size="sm"
                  variant="primary"
                  disabled={Boolean(activeTriggerId)}
                  onClick={handleRunAnalysis}
                >
                  <Play className="h-3.5 w-3.5" />
                  {activeTriggerId ? 'Running Analysis...' : 'Run Analysis Now'}
                </Button>
                <HelpPopover topic="run_analysis_now" align="end" />
              </div>
            )}
          </div>
        </div>

        {triggerStatusText && (
          <div className="rounded-[4px] border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-3.5 py-2 text-[12.5px]">
            Manual analysis status: <span className="font-mono">{triggerStatusText}</span>
          </div>
        )}

        {/* Telemetry Silence Watchdog Status Strip / Alert Banner */}
        {watchdogQuery.data && watchdogQuery.data.enabled && (
          watchdogQuery.data.active_incidents.length > 0 ? (
            <div className="space-y-2 rounded-[4px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--status-crit)]">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>
                    Telemetry Silence Watchdog: {watchdogQuery.data.active_incidents.length} Active
                    Alert(s)
                  </span>
                  <HelpPopover topic="telemetry_watchdog" />
                </div>
                <div className="flex items-center gap-2">
                  {user?.role === 'admin' && (
                    <Button
                      size="sm"
                      disabled={watchdogCheckMut.isPending}
                      onClick={() => watchdogCheckMut.mutate()}
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${watchdogCheckMut.isPending ? 'animate-spin' : ''}`}
                      />
                      Check Now
                    </Button>
                  )}
                  <Link
                    to="/settings"
                    className="text-[12px] font-medium text-[var(--accent)] hover:underline"
                  >
                    Watchdog Settings
                  </Link>
                </div>
              </div>
              <div className="space-y-1.5">
                {watchdogQuery.data.active_incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[12px]"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={severityTone(inc.severity)}>{inc.severity}</Badge>
                        <span className="font-semibold text-[var(--text-primary)]">{inc.title}</span>
                        <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                          ({inc.target})
                        </span>
                        {inc.acknowledged_at && (
                          <Badge tone="neutral">Ack by {inc.acknowledged_by || 'admin'}</Badge>
                        )}
                      </div>
                      <div className="text-[var(--text-secondary)]">
                        {inc.detail} &middot; Opened {new Date(inc.opened_at).toLocaleString()}
                      </div>
                    </div>
                    {user?.role === 'admin' && !inc.acknowledged_at && (
                      <Button
                        size="sm"
                        disabled={watchdogAckMut.isPending}
                        onClick={() => watchdogAckMut.mutate(inc.id)}
                      >
                        <Check className="h-3.5 w-3.5" />
                        Acknowledge
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3.5 py-2 text-[12px]">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[var(--status-ok)]" />
                <span className="font-medium text-[var(--text-primary)]">
                  Dead Man&apos;s Switch Active
                </span>
                <HelpPopover topic="telemetry_watchdog" />
                <span className="text-[var(--text-secondary)]">
                  All {watchdogQuery.data.checks.length || 0} monitored check(s) healthy
                  {watchdogQuery.data.watched_agents.length > 0
                    ? ` (incl. ${watchdogQuery.data.watched_agents.length} watched agent${watchdogQuery.data.watched_agents.length === 1 ? '' : 's'})`
                    : ''}
                  {watchdogQuery.data.last_checked_at
                    ? ` · Checked ${new Date(watchdogQuery.data.last_checked_at).toLocaleTimeString()}`
                    : ''}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {user?.role === 'admin' && (
                  <Button
                    size="sm"
                    disabled={watchdogCheckMut.isPending}
                    onClick={() => watchdogCheckMut.mutate()}
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${watchdogCheckMut.isPending ? 'animate-spin' : ''}`}
                    />
                    Check Now
                  </Button>
                )}
              </div>
            </div>
          )
        )}

        {/* KPI Cards */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
          <Card className="p-4">
            <div className="text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-secondary)]">
              Total Events ({hours}h)
            </div>
            <div className="tabular-nums mt-1.5 font-mono text-[22px] font-semibold">
              {isLoading ? '—' : (data?.kpis.total_events ?? 0).toLocaleString()}
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-secondary)]">
              <span>Tier 1 / Outbound</span>
              <HelpPopover topic="tier_1_outbound" />
            </div>
            <div className="tabular-nums mt-1.5 font-mono text-[22px] font-semibold text-[var(--status-crit)]">
              {isLoading ? '—' : (data?.kpis.tier1_events ?? 0).toLocaleString()}
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-secondary)]">
              <span>Tier 2 / Auth &amp; Pass</span>
              <HelpPopover topic="tier_2_auth" />
            </div>
            <div className="tabular-nums mt-1.5 font-mono text-[22px] font-semibold text-[var(--status-warn)]">
              {isLoading ? '—' : (data?.kpis.tier2_events ?? 0).toLocaleString()}
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-secondary)]">
              <span>Tier 3 / WAN Blocks</span>
              <HelpPopover topic="tier_3_wan_blocks" />
            </div>
            <div className="tabular-nums mt-1.5 font-mono text-[22px] font-semibold text-[var(--accent)]">
              {isLoading ? '—' : (data?.kpis.tier3_blocks ?? 0).toLocaleString()}
            </div>
          </Card>

          <Card className="p-4">
            <div className="text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-secondary)]">
              Unread AI Reports
            </div>
            <div className="tabular-nums mt-1.5 font-mono text-[22px] font-semibold">
              {isLoading ? '—' : (data?.unread_reports ?? 0).toLocaleString()}
            </div>
          </Card>
        </div>

        {/* Chart + Service Pipeline */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="p-4 lg:col-span-2">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                <Activity className="h-4 w-4 text-[var(--accent)]" />
                <span>Telemetry Volume ({hours}h)</span>
              </div>
              <div className="flex items-center gap-3 text-[11.5px] text-[var(--text-secondary)]">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[var(--accent)]" />
                  Tier 3 Blocks
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[var(--status-warn)]" />
                  Tier 2 Auth
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[var(--status-crit)]" />
                  Tier 1 Outbound
                </span>
              </div>
            </div>
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data?.hourly_series || []} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    stroke="var(--chart-axis)"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(value: string) => {
                      const dt = new Date(value)
                      if (Number.isNaN(dt.getTime())) return value
                      if (hours <= 24) {
                        return dt.toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                          hour12: false,
                        })
                      }
                      return dt.toLocaleString([], {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                        hour12: false,
                      })
                    }}
                  />
                  <YAxis
                    stroke="var(--chart-axis)"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    labelFormatter={(value) => {
                      const dt = new Date(String(value))
                      if (Number.isNaN(dt.getTime())) return String(value)
                      const end = new Date(dt.getTime() + 59 * 60 * 1000)
                      const datePart = dt.toLocaleDateString([], { month: 'short', day: 'numeric' })
                      const startPart = dt.toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        hour12: false,
                      })
                      const endPart = end.toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        hour12: false,
                      })
                      return `${datePart}, ${startPart} – ${endPart}`
                    }}
                    contentStyle={{
                      backgroundColor: 'var(--bg-surface)',
                      border: '1px solid var(--border-strong)',
                      borderRadius: '4px',
                      fontSize: '12px',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="tier3"
                    name="Tier 3 WAN Blocks"
                    stroke="var(--accent)"
                    fill="var(--accent)"
                    fillOpacity={0.16}
                    strokeWidth={1.75}
                  />
                  <Area
                    type="monotone"
                    dataKey="tier2"
                    name="Tier 2 Auth/WAN Pass"
                    stroke="var(--status-warn)"
                    fill="var(--status-warn)"
                    fillOpacity={0.14}
                    strokeWidth={1.75}
                  />
                  <Area
                    type="monotone"
                    dataKey="tier1"
                    name="Tier 1 Outbound/Lateral"
                    stroke="var(--status-crit)"
                    fill="var(--status-crit)"
                    fillOpacity={0.18}
                    strokeWidth={1.75}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <h2 className="text-[13.5px] font-semibold">Pipeline &amp; Hot-Reload Sync</h2>
                <HelpPopover topic="pipeline_hot_reload" align="end" />
              </div>
              <Badge tone="neutral" className="font-mono">
                target v{data?.config_version ?? 1}
              </Badge>
            </div>
            <div className="divide-y divide-[var(--border-subtle)]">
              {(data?.services || []).map((svc) => (
                <div key={svc.service} className="py-2.5 first:pt-1 last:pb-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusDot status={svc.status} />
                      <span className="font-mono text-[12.5px] font-medium">{svc.service}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <span className="text-[11.5px] capitalize text-[var(--text-secondary)]">
                        {svc.status.replace('_', ' ')}
                      </span>
                      <Badge tone={svc.in_sync ? 'ok' : 'warn'} className="font-mono">
                        v{svc.applied_config_version}
                      </Badge>
                    </div>
                  </div>
                  <div className="mt-0.5 truncate pl-4 text-[11.5px] text-[var(--text-muted)]">
                    {svc.detail}
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>

        {/* Recent AI Security Reports */}
        <div className="space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[var(--accent)]" />
              <h2 className="text-[14px] font-semibold">Recent AI Security Reports</h2>
            </div>
            <Link
              to="/reports"
              className="text-[12.5px] font-medium text-[var(--accent)] hover:underline"
            >
              View All Reports &rarr;
            </Link>
          </div>

          <DataTableWrapper label="Recent AI security reports">
            <table>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                  <th className="px-4 py-2 font-medium">Time</th>
                  <th className="px-4 py-2 font-medium">Severity</th>
                  <th className="px-4 py-2 font-medium">Title</th>
                  <th className="px-4 py-2 font-medium">Source</th>
                  <th className="px-4 py-2 font-medium">Model</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-[13px]">
                {(data?.recent_reports || []).map((rep) => (
                  <tr key={rep.id} className="hover:bg-[var(--bg-surface-hover)]/50">
                    <td className="tabular-nums whitespace-nowrap px-4 py-2.5 text-[12px] text-[var(--text-secondary)]">
                      {new Date(rep.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={severityTone(rep.severity)}>{rep.severity}</Badge>
                    </td>
                    <td className="px-4 py-2.5 font-medium">
                      <Link
                        to={`/reports?id=${encodeURIComponent(rep.id)}`}
                        className="text-[var(--text-primary)] hover:text-[var(--accent)]"
                      >
                        {!rep.is_read && (
                          <span className="mr-2 inline-block h-2 w-2 rounded-full bg-[var(--accent)]" />
                        )}
                        {rep.title}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[12px] text-[var(--text-secondary)]">
                      {rep.router_source}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[12px] text-[var(--text-secondary)]">
                      {rep.model_used || '—'}
                    </td>
                  </tr>
                ))}
                {(!data || data.recent_reports.length === 0) && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-[var(--text-muted)]">
                      No AI security reports generated yet. Reports appear here automatically when anomalies exceed thresholds.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </DataTableWrapper>
        </div>
      </div>
    </AppShell>
  )
}
