import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Lock, ShieldCheck } from 'lucide-react'
import { Badge, CopyButton, ModalDialog } from '@/components/ui/Primitives'
import { api } from '@/lib/api'

function statusBadge(status: string) {
  if (status === 'anonymized') {
    return (
      <Badge tone="ok">
        <ShieldCheck className="h-3 w-3" />
        Cloud Anonymized
      </Badge>
    )
  }
  if (status === 'unmasked') {
    return (
      <Badge tone="warn">
        <AlertTriangle className="h-3 w-3" />
        Cloud Unmasked
      </Badge>
    )
  }
  return (
    <Badge tone="neutral">
      <Lock className="h-3 w-3" />
      Local LLM
    </Badge>
  )
}

export function PrivacyAuditPayloadModal({
  auditId,
  onClose,
}: {
  auditId: string | null
  onClose: () => void
}) {
  const { data, isLoading, error } = useQuery({
    queryKey: ['privacy-audit-detail', auditId],
    queryFn: () => api.getPrivacyAuditDetail(auditId as string),
    enabled: Boolean(auditId),
  })

  const item = data?.item
  const entityEntries = Object.entries(item?.entity_counts || {}).filter(([, v]) => v > 0)

  return (
    <ModalDialog
      open={Boolean(auditId)}
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      title="Privacy Audit — Outbound LLM Inspection"
      description="Tamper-evident proof of what was sent to the LLM endpoint (real local values are never stored in audit snapshots)."
      size="lg"
    >
      {isLoading && (
        <div className="py-8 text-center text-[12.5px] text-[var(--text-muted)]">
          Loading audit record...
        </div>
      )}

      {error && (
        <div className="rounded-[4px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12.5px] text-[var(--status-crit)]">
          Failed to load privacy audit record.
        </div>
      )}

      {item && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-2 rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 text-[12px] sm:grid-cols-2">
            <div>
              <span className="text-[var(--text-muted)]">Timestamp: </span>
              <span className="font-mono tabular-nums">
                {new Date(item.timestamp).toLocaleString()}
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-[var(--text-muted)]">Status: </span>
              {statusBadge(item.privacy_status)}
            </div>
            <div>
              <span className="text-[var(--text-muted)]">Source / Actor: </span>
              <span className="font-mono">
                {item.source} ({item.actor})
              </span>
            </div>
            <div>
              <span className="text-[var(--text-muted)]">Provider / Model: </span>
              <span className="font-mono">
                {item.llm_provider} / {item.model_used}
              </span>
            </div>
            <div>
              <span className="text-[var(--text-muted)]">Endpoint Host: </span>
              <span className="font-mono">{item.endpoint_host || '—'}</span>
            </div>
            <div>
              <span className="text-[var(--text-muted)]">Reference ID: </span>
              <span className="font-mono">{item.reference_id || '—'}</span>
            </div>
            <div className="sm:col-span-2 flex flex-wrap items-center gap-1.5">
              <span className="text-[var(--text-muted)]">Payload SHA-256: </span>
              <code className="break-all font-mono text-[11px] text-[var(--text-secondary)]">
                {item.payload_sha256 || '—'}
              </code>
              {item.payload_sha256 && (
                <CopyButton value={item.payload_sha256} label="Copy SHA-256" />
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[11.5px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
              Masked Entity Breakdown ({item.total_masked_entities} total)
            </div>
            {entityEntries.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {entityEntries.map(([cat, count]) => (
                  <Badge key={cat} tone="info" className="font-mono">
                    {count} {cat}
                  </Badge>
                ))}
              </div>
            ) : (
              <div className="text-[12px] text-[var(--text-muted)]">
                No sensitive local entities needed masking in this turn.
              </div>
            )}
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <div className="text-[11.5px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                Sanitized Outbound Payload Snapshot
              </div>
              {item.sanitized_payload && (
                <CopyButton value={item.sanitized_payload} label="Copy sanitized payload" />
              )}
            </div>

            {item.sanitized_payload ? (
              <div className="space-y-1.5">
                <pre className="max-h-80 overflow-auto rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--text-primary)] whitespace-pre-wrap break-words">
                  {item.sanitized_payload}
                </pre>
                {item.payload_truncated && (
                  <div className="text-[11px] text-[var(--text-muted)]">
                    Snapshot truncated to 32 KB limit; SHA-256 above covers the complete outbound
                    payload.
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-3 py-2.5 text-[12px] text-[var(--text-secondary)]">
                {item.payload_note || 'No outbound payload snapshot retained for this entry.'}
              </div>
            )}
          </div>
        </div>
      )}
    </ModalDialog>
  )
}
