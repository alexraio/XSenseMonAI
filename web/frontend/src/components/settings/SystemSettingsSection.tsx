import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Check,
  Download,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  EncryptedBackupExportModal,
  EncryptedBackupRestoreModal,
} from '@/components/backup/EncryptedBackupModals'
import {
  Badge,
  Button,
  Card,
  DataTableWrapper,
  HelpPopover,
  Input,
  KeyValueRow,
  KeyValueTable,
  Switch,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError, type TlsCertificateInfo } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { type OpenSecretModalFn, type SettingsFormAccess } from '@/components/settings/types'

interface SystemSettingsSectionProps {
  formAccess: SettingsFormAccess
  configVersion: number
  tls?: TlsCertificateInfo
  onRefetchStatus: () => void
  onOpenSecretModal: OpenSecretModalFn
}

export function SystemSettingsSection({
  formAccess,
  configVersion,
  tls,
  onRefetchStatus,
  onOpenSecretModal,
}: SystemSettingsSectionProps) {
  const navigate = useNavigate()
  const { refresh } = useAuth()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()
  const { setVal, strVal, boolVal, numVal } = formAccess

  const [backupExportOpen, setBackupExportOpen] = useState(false)
  const [backupRestoreOpen, setBackupRestoreOpen] = useState(false)

  const {
    data: watchdogData,
    refetch: refetchWatchdog,
    isFetching: isCheckingWatchdog,
  } = useQuery({
    queryKey: ['watchdog-status'],
    queryFn: api.getWatchdogStatus,
    refetchInterval: 15000,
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

  const handleExportBackup = async () => {
    const backup = await api.exportBackup()
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `xsensemon-backup-v${configVersion}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-[15px] font-semibold">System, Security &amp; TLS</h1>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={onRefetchStatus}>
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
                onRefetchStatus()
                pushToast(res.message, 'ok')
              }}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Regenerate Cert
            </Button>
          }
        >
          {tls?.exists ? (
            <div className="space-y-0.5 text-[12px]">
              <div className="font-mono">{tls.subject}</div>
              <div className="text-[var(--text-secondary)]">
                Valid until: {tls.not_after ? new Date(tls.not_after).toLocaleDateString() : '—'} &middot; SANs: {(tls.sans || []).join(', ')}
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
                onOpenSecretModal('endpoint_ingest_token', 'Endpoint Ingest Bearer Token')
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
    </div>
  )
}
