import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Download,
  Eye,
  Lock,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { PrivacyAuditPayloadModal } from '@/components/privacy/PrivacyAuditPayloadModal'
import {
  Badge,
  Button,
  Card,
  DataTableWrapper,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'

interface PrivacyAuditSectionProps {
  initialRetentionDays: number
  onRetentionSaved: (days: number) => void
}

export function PrivacyAuditSection({
  initialRetentionDays,
  onRetentionSaved,
}: PrivacyAuditSectionProps) {
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [auditSource, setAuditSource] = useState('')
  const [auditStatus, setAuditStatus] = useState('')
  const [auditModalId, setAuditModalId] = useState<string | null>(null)
  const [retentionDraft, setRetentionDraft] = useState(String(initialRetentionDays))

  useEffect(() => {
    setRetentionDraft(String(initialRetentionDays))
  }, [initialRetentionDays])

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
    refetchInterval: 15000,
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
    mutationFn: (days: number) => api.updateSettings({ privacy_audit_retention_days: days }),
    onSuccess: (res) => {
      const savedDays = Number(res.settings.privacy_audit_retention_days ?? 90)
      onRetentionSaved(savedDays)
      setRetentionDraft(String(savedDays))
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

  return (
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

      <PrivacyAuditPayloadModal
        auditId={auditModalId}
        onClose={() => setAuditModalId(null)}
      />
    </div>
  )
}
