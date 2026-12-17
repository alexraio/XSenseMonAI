import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCheck, CheckCircle2, Eye, Mail, ShieldAlert, ShieldCheck, ShieldPlus } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { AppShell } from '@/components/layout/AppShell'
import { PrivacyAuditPayloadModal } from '@/components/privacy/PrivacyAuditPayloadModal'
import { RuleEditorModal } from '@/components/rules/RuleEditorModal'
import {
  Badge,
  Button,
  Card,
  DataTableWrapper,
  HelpPopover,
  Input,
  ModalDialog,
  Select,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError, type SecurityReport, type SuggestedRule } from '@/lib/api'
import { useAuth } from '@/lib/auth'

function severityTone(severity: string): 'crit' | 'warn' | 'info' {
  const s = severity.toUpperCase()
  if (s === 'CRITICAL') return 'crit'
  if (s === 'WARNING') return 'warn'
  return 'info'
}

export function ReportsPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [severityFilter, setSeverityFilter] = useState('')
  const [unreadOnly, setUnreadOnly] = useState(searchParams.get('unread') === 'true')
  const [selected, setSelected] = useState<SecurityReport | null>(null)
  const [reviewSuggestion, setReviewSuggestion] = useState<SuggestedRule | null>(null)
  const [emailModalOpen, setEmailModalOpen] = useState(false)
  const [emailRecipients, setEmailRecipients] = useState('')
  const [auditModalId, setAuditModalId] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['reports-list', severityFilter, unreadOnly],
    queryFn: () =>
      api.listReports({
        severity: severityFilter || undefined,
        unread_only: unreadOnly,
        limit: 100,
      }),
    refetchInterval: 20000,
  })

  useEffect(() => {
    const requestedId = searchParams.get('id')
    if (requestedId && data?.reports) {
      const found = data.reports.find((r) => r.id === requestedId)
      if (found) setSelected(found)
    } else if (!selected && data?.reports && data.reports.length > 0) {
      setSelected(data.reports[0])
    }
  }, [data, searchParams, selected])

  const markRead = useMutation({
    mutationFn: ({ id, is_read }: { id: string; is_read: boolean }) =>
      api.setReportRead(id, is_read),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['reports-list'] })
      void queryClient.invalidateQueries({ queryKey: ['reports-unread-badge'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
    },
  })

  const markAllRead = useMutation({
    mutationFn: api.markAllReportsRead,
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['reports-list'] })
      void queryClient.invalidateQueries({ queryKey: ['reports-unread-badge'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
      pushToast(`Marked ${res.marked_count} report(s) as read.`, 'ok')
    },
  })

  const suppressRuleMut = useMutation({
    mutationFn: ({
      reportId,
      ruleType,
      rule,
    }: {
      reportId: string
      ruleType: 'flow' | 'endpoint' | 'fritzbox'
      rule: Record<string, unknown>
    }) =>
      api.suppressReportRule(reportId, {
        rule_type: ruleType,
        rule,
      }),
    onSuccess: () => {
      setReviewSuggestion(null)
      void queryClient.invalidateQueries({ queryKey: ['reports-list'] })
      void queryClient.invalidateQueries({ queryKey: ['rules-bundle'] })
      void queryClient.invalidateQueries({ queryKey: ['rules-suggestions'] })
      pushToast('Suppression rule saved and hot-reloaded.', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof Error ? err.message : 'Failed to apply rule', 'error')
    },
  })

  const sendEmailMut = useMutation({
    mutationFn: ({ reportId, recipients }: { reportId: string; recipients: string }) =>
      api.sendReportEmail(reportId, recipients),
    onSuccess: (res) => {
      setEmailModalOpen(false)
      pushToast(res.message, 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to send report email', 'error')
    },
  })

  const openEmailModal = () => {
    setEmailRecipients(data?.email_default_recipients || user?.email || '')
    setEmailModalOpen(true)
  }

  const activeReport =
    (data?.reports || []).find((r) => r.id === selected?.id) ?? selected

  const handleSelectReport = (rep: SecurityReport) => {
    setSelected(rep)
    if (!rep.is_read) {
      markRead.mutate({ id: rep.id, is_read: true })
    }
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl space-y-4 px-4 py-5 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 text-[var(--accent)]" />
            <h1 className="text-[17px] font-semibold">AI Security Reports</h1>
            {data && (
              <Badge tone={data.unread_count > 0 ? 'warn' : 'neutral'}>
                {data.unread_count} unread / {data.total_count} total
              </Badge>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1">
              <Select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="WARNING">WARNING</option>
                <option value="INFO">INFO</option>
              </Select>
              <HelpPopover topic="report_severity" />
            </div>

            <Button
              size="sm"
              variant={unreadOnly ? 'primary' : 'secondary'}
              onClick={() => setUnreadOnly((v) => !v)}
            >
              Unread Only
            </Button>

            <Button
              size="sm"
              disabled={!data || data.unread_count === 0 || markAllRead.isPending}
              onClick={() => markAllRead.mutate()}
            >
              <CheckCheck className="h-3.5 w-3.5" />
              Mark All Read
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-5">
          <div className="lg:col-span-2">
            <DataTableWrapper label="Security reports list" className="max-h-[72vh]">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Report</th>
                    <th className="px-3 py-2 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {(data?.reports || []).map((rep) => {
                    const active = activeReport?.id === rep.id
                    return (
                      <tr
                        key={rep.id}
                        onClick={() => handleSelectReport(rep)}
                        className={`cursor-pointer transition-colors ${
                          active
                            ? 'bg-[var(--accent-soft)]'
                            : 'hover:bg-[var(--bg-surface-hover)]/60'
                        }`}
                      >
                        <td className="px-3 py-2.5 align-top">
                          <Badge tone={severityTone(rep.severity)}>{rep.severity}</Badge>
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="font-medium text-[var(--text-primary)]">
                            {!rep.is_read && (
                              <span className="mr-1.5 inline-block h-2 w-2 rounded-full bg-[var(--accent)]" />
                            )}
                            {rep.title}
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                            {rep.router_source} &middot; {rep.model_used || 'llm'}
                            {rep.anonymized ? ' · anonymized' : ''}
                          </div>
                        </td>
                        <td className="tabular-nums whitespace-nowrap px-3 py-2.5 align-top text-[11.5px] text-[var(--text-secondary)]">
                          {new Date(rep.created_at).toLocaleString()}
                        </td>
                      </tr>
                    )
                  })}
                  {!isLoading && (!data || data.reports.length === 0) && (
                    <tr>
                      <td colSpan={3} className="px-4 py-8 text-center text-[var(--text-muted)]">
                        No reports match the current filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </DataTableWrapper>
          </div>

          <div className="lg:col-span-3">
            {activeReport ? (
              <Card className="p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <Badge tone={severityTone(activeReport.severity)}>{activeReport.severity}</Badge>
                      <Badge tone="neutral" className="font-mono">
                        {activeReport.router_source}
                      </Badge>
                      {activeReport.anonymized && (
                        <Badge tone="ok" className="inline-flex items-center gap-1">
                          <ShieldCheck className="h-3 w-3" />
                          <span>Anonymized</span>
                          <HelpPopover topic="report_anonymized" />
                        </Badge>
                      )}
                      <span className="tabular-nums text-[12px] text-[var(--text-secondary)]">
                        {new Date(activeReport.created_at).toLocaleString()}
                      </span>
                    </div>
                    <h2 className="mt-2 text-[16px] font-semibold">{activeReport.title}</h2>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {isAdmin && activeReport.privacy_audit_id && (
                      <Button
                        size="sm"
                        onClick={() => setAuditModalId(activeReport.privacy_audit_id || null)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Inspect Payload
                      </Button>
                    )}
                    {isAdmin && (
                      <Button size="sm" onClick={openEmailModal}>
                        <Mail className="h-3.5 w-3.5" />
                        Send via Email
                      </Button>
                    )}
                    <Button
                      size="sm"
                      onClick={() =>
                        markRead.mutate({ id: activeReport.id, is_read: !activeReport.is_read })
                      }
                    >
                      {activeReport.is_read ? 'Mark Unread' : 'Mark Read'}
                    </Button>
                  </div>
                </div>

                <div>
                  <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                    Executive Summary
                  </h3>
                  <p className="mt-1 whitespace-pre-wrap text-[13.5px] leading-relaxed">
                    {activeReport.executive_summary}
                  </p>
                </div>

                {activeReport.key_findings.length > 0 && (
                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                      Key Findings
                    </h3>
                    <ul className="mt-1.5 list-disc space-y-1 pl-5 text-[13px]">
                      {activeReport.key_findings.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {activeReport.recommended_actions.length > 0 && (
                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                      Recommended Actions
                    </h3>
                    <ul className="mt-1.5 list-disc space-y-1 pl-5 text-[13px]">
                      {activeReport.recommended_actions.map((act, idx) => (
                        <li key={idx}>{act}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {activeReport.suggested_rules && activeReport.suggested_rules.length > 0 && (
                  <div className="space-y-2 rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                          Suggested Suppression Rules (Benign Noise)
                        </h3>
                        <HelpPopover topic="suggested_suppression_rules" />
                      </div>
                      <Link
                        to="/rules"
                        className="text-[12px] text-[var(--accent)] hover:underline"
                      >
                        Manage Rules &rarr;
                      </Link>
                    </div>
                    <div className="space-y-2">
                      {activeReport.suggested_rules.map((sug: SuggestedRule) => (
                        <div
                          key={sug.rule_id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2"
                        >
                          <div className="min-w-0 flex-1 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge tone="neutral" className="uppercase">
                                {sug.rule_type}
                              </Badge>
                              <span className="truncate font-mono text-[12px] text-[var(--text-primary)]">
                                {sug.summary}
                              </span>
                            </div>
                            <div className="tabular-nums text-[11px] text-[var(--text-muted)]">
                              Observed hits: {sug.total_hits} &middot; Rule ID:{' '}
                              <span className="font-mono">{sug.rule_id}</span>
                            </div>
                          </div>

                          {sug.already_suppressed ? (
                            <Badge tone="ok">
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              Suppressed
                            </Badge>
                          ) : isAdmin ? (
                            <Button
                              size="sm"
                              variant="primary"
                              onClick={() => setReviewSuggestion(sug)}
                            >
                              <ShieldPlus className="h-3.5 w-3.5" />
                              Review &amp; Suppress
                            </Button>
                          ) : (
                            <span className="text-[11.5px] text-[var(--text-muted)]">
                              Admin required to suppress
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {activeReport.suspicious_ips.length > 0 && (
                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                      Involved IPs
                    </h3>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {activeReport.suspicious_ips.map((ip) => (
                        <Badge key={ip} tone="neutral" className="font-mono">
                          {ip}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                {activeReport.trigger_reasons.length > 0 && (
                  <div>
                    <div className="flex items-center gap-1.5">
                      <h3 className="text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                        Trigger Reasons
                      </h3>
                      <HelpPopover topic="trigger_reasons" />
                    </div>
                    <div className="mt-1 text-[12px] text-[var(--text-secondary)]">
                      {activeReport.trigger_reasons.join(' • ')}
                    </div>
                  </div>
                )}

                <div className="border-t border-[var(--border-subtle)] pt-3 text-[12px] text-[var(--text-muted)] font-mono">
                  Model: {activeReport.model_used || 'unknown'} &middot; Tokens:{' '}
                  {activeReport.input_tokens} in / {activeReport.output_tokens} out
                </div>
              </Card>
            ) : (
              <Card className="p-8 text-center text-[var(--text-muted)]">
                Select a report on the left to inspect findings and recommended actions.
              </Card>
            )}
          </div>
        </div>
      </div>

      {activeReport && (
        <ModalDialog
          open={emailModalOpen}
          onOpenChange={setEmailModalOpen}
          title="Send Security Report via Email"
          description="Deliver a formatted HTML + plain-text copy of this report using your configured SMTP relay."
        >
          {!data?.email_configured ? (
            <div className="space-y-4">
              <div className="rounded-[4px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--status-warn)]">
                SMTP transport is not configured yet. Configure your SMTP host and sender address in Settings &rarr; Notifications first.
              </div>
              <div className="flex justify-end gap-2">
                <Button type="button" onClick={() => setEmailModalOpen(false)}>
                  Close
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  onClick={() => {
                    setEmailModalOpen(false)
                    navigate('/settings')
                  }}
                >
                  Open Settings
                </Button>
              </div>
            </div>
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                sendEmailMut.mutate({
                  reportId: activeReport.id,
                  recipients: emailRecipients.trim(),
                })
              }}
              className="space-y-4"
            >
              <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-3 py-2 text-[12.5px]">
                <div className="flex items-center gap-2">
                  <Badge tone={severityTone(activeReport.severity)}>{activeReport.severity}</Badge>
                  <span className="font-medium text-[var(--text-primary)]">{activeReport.title}</span>
                </div>
              </div>
              <div className="space-y-1.5">
                <label
                  htmlFor="report-email-recipients"
                  className="block text-[12px] font-medium text-[var(--text-secondary)]"
                >
                  Recipients (comma-separated)
                </label>
                <Input
                  id="report-email-recipients"
                  value={emailRecipients}
                  onChange={(e) => setEmailRecipients(e.target.value)}
                  placeholder="admin@example.com, soc@example.com"
                  className="font-mono"
                />
              </div>
              <div className="flex justify-end gap-2">
                <Button type="button" onClick={() => setEmailModalOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={sendEmailMut.isPending}>
                  <Mail className="h-3.5 w-3.5" />
                  {sendEmailMut.isPending ? 'Sending...' : 'Send Email'}
                </Button>
              </div>
            </form>
          )}
        </ModalDialog>
      )}

      {activeReport && (
        <RuleEditorModal
          open={Boolean(reviewSuggestion)}
          onOpenChange={(open) => {
            if (!open) setReviewSuggestion(null)
          }}
          ruleType={reviewSuggestion?.rule_type || 'flow'}
          mode="review"
          initialRule={
            reviewSuggestion ? { ...reviewSuggestion.rule, enabled: true } : null
          }
          broadWarning={
            reviewSuggestion?.rule_type === 'flow' &&
            reviewSuggestion.rule.dst_ip === '*' &&
            !reviewSuggestion.rule.dst_host
              ? 'Broad destination wildcard (*): verify source port and protocol carefully before enabling.'
              : reviewSuggestion?.broad_warning
          }
          isSaving={suppressRuleMut.isPending}
          onSave={(editedRule) => {
            if (!reviewSuggestion) return
            suppressRuleMut.mutate({
              reportId: activeReport.id,
              ruleType: reviewSuggestion.rule_type,
              rule: editedRule,
            })
          }}
        />
      )}
      <PrivacyAuditPayloadModal
        auditId={auditModalId}
        onClose={() => setAuditModalId(null)}
      />
    </AppShell>
  )
}
