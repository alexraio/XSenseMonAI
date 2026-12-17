import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ChevronRight,
  Cpu,
  Download,
  Filter,
  Globe,
  Lightbulb,
  Pencil,
  Plus,
  RefreshCw,
  Router,
  Search,
  Trash2,
  Upload,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { AppShell, type SidebarItem } from '@/components/layout/AppShell'
import {
  RuleEditorModal,
  type RuleEditorMode,
  type RuleKind,
} from '@/components/rules/RuleEditorModal'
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
  Switch,
  TabsBar,
  useToast,
} from '@/components/ui/Primitives'
import {
  api,
  type GlobalWhitelists,
  type KnownEndpointRule,
  type KnownFlowRule,
  type KnownFritzBoxRule,
  type SuggestedRule,
} from '@/lib/api'
import { useAuth } from '@/lib/auth'

type RulesTab = 'flows' | 'endpoint' | 'fritzbox' | 'whitelists'

function formatFlowEndpoint(
  host?: string,
  mac?: string,
  ip?: string,
  ports?: string[],
): string {
  const parts: string[] = []
  if (host && host !== '*') parts.push(host)
  if (mac && mac !== '*') parts.push(mac)
  if (ip && ip !== '*') parts.push(ip)
  const label = parts.length > 0 ? parts.join(' / ') : '*'
  if (ports && ports.length > 0) return `${label} :${ports.join(',')}`
  return label
}

export function RulesPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const { pushToast } = useToast()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const initialTab = (searchParams.get('tab') as RulesTab) || 'flows'
  const [activeTab, setActiveTab] = useState<RulesTab>(
    ['flows', 'endpoint', 'fritzbox', 'whitelists'].includes(initialTab) ? initialTab : 'flows',
  )
  const [searchQuery, setSearchQuery] = useState('')
  const [advisorHours, setAdvisorHours] = useState<number>(24)

  // Shared editor modal state (create | review | edit)
  const [editorState, setEditorState] = useState<{
    open: boolean
    ruleType: RuleKind
    mode: RuleEditorMode
    editingId?: string
    initialRule?: Record<string, unknown> | null
    broadWarning?: string
  }>({
    open: false,
    ruleType: 'flow',
    mode: 'create',
    initialRule: null,
  })

  const [deleteTarget, setDeleteTarget] = useState<{
    kind: RuleKind
    id: string
    label: string
  } | null>(null)

  const [importModalOpen, setImportModalOpen] = useState(false)
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge')
  const [importRuleType, setImportRuleType] = useState<'auto' | RuleKind>('auto')
  const [importText, setImportText] = useState('')
  const [importError, setImportError] = useState('')

  const [wlForm, setWlForm] = useState<GlobalWhitelists>({
    whitelist_internal_ips: '',
    whitelist_external_ips: '',
    whitelist_outbound_ports: '',
    whitelist_flows: '',
  })

  const { data, isLoading } = useQuery({
    queryKey: ['rules-bundle'],
    queryFn: api.getRules,
  })

  const suggestionsQuery = useQuery({
    queryKey: ['rules-suggestions', advisorHours],
    queryFn: () => api.getRuleSuggestions(advisorHours, 10),
    enabled: activeTab !== 'whitelists',
  })

  useEffect(() => {
    if (data?.whitelists) {
      setWlForm(data.whitelists)
    }
  }, [data?.whitelists])

  const selectTab = (tab: RulesTab) => {
    setActiveTab(tab)
    setSearchParams({ tab }, { replace: true })
  }

  const invalidateRules = () => {
    void queryClient.invalidateQueries({ queryKey: ['rules-bundle'] })
    void queryClient.invalidateQueries({ queryKey: ['rules-suggestions'] })
    void queryClient.invalidateQueries({ queryKey: ['reports-list'] })
  }

  const saveRuleMut = useMutation({
    mutationFn: async (payload: Record<string, unknown>): Promise<{ rule: { id: string } }> => {
      const kind = editorState.ruleType
      if (editorState.mode === 'edit' && editorState.editingId) {
        if (kind === 'flow') return api.updateFlowRule(editorState.editingId, payload)
        if (kind === 'endpoint') return api.updateEndpointRule(editorState.editingId, payload)
        return api.updateFritzBoxRule(editorState.editingId, payload)
      }
      if (kind === 'flow') return api.createFlowRule(payload)
      if (kind === 'endpoint') return api.createEndpointRule(payload)
      return api.createFritzBoxRule(payload)
    },
    onSuccess: (res) => {
      invalidateRules()
      setEditorState((s) => ({ ...s, open: false }))
      pushToast(
        editorState.mode === 'edit'
          ? `Updated rule ${res.rule.id} (hot-reloaded by analyzer).`
          : `Saved rule ${res.rule.id} (hot-reloaded by analyzer).`,
        'ok',
      )
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Failed to save rule', 'error'),
  })

  const toggleRule = useMutation({
    mutationFn: async ({
      kind,
      id,
      enabled,
    }: {
      kind: RuleKind
      id: string
      enabled: boolean
    }): Promise<unknown> => {
      if (kind === 'flow') return api.toggleFlowRule(id, enabled)
      if (kind === 'endpoint') return api.toggleEndpointRule(id, enabled)
      return api.toggleFritzBoxRule(id, enabled)
    },
    onSuccess: () => {
      invalidateRules()
      pushToast('Rule status updated (hot-reloaded by analyzer).', 'ok')
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Toggle failed', 'error'),
  })

  const deleteRule = useMutation({
    mutationFn: ({ kind, id }: { kind: RuleKind; id: string }) => {
      if (kind === 'flow') return api.deleteFlowRule(id)
      if (kind === 'endpoint') return api.deleteEndpointRule(id)
      return api.deleteFritzBoxRule(id)
    },
    onSuccess: () => {
      invalidateRules()
      setDeleteTarget(null)
      pushToast('Rule deleted.', 'ok')
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Delete failed', 'error'),
  })

  const saveWhitelists = useMutation({
    mutationFn: () => api.updateWhitelists(wlForm),
    onSuccess: (res) => {
      invalidateRules()
      pushToast(
        res.vector_reloaded
          ? `Whitelists saved (v${res.config_version}, Vector reloaded).`
          : `Whitelists saved (v${res.config_version}).`,
        'ok',
      )
    },
    onError: (err) => pushToast(err instanceof Error ? err.message : 'Save failed', 'error'),
  })

  const importRulesMut = useMutation({
    mutationFn: async () => {
      let parsed: unknown
      try {
        parsed = JSON.parse(importText)
      } catch {
        throw new Error('Invalid JSON syntax. Paste a valid XSenseMon rules export or JSON array.')
      }

      let payload: {
        mode: 'merge' | 'replace'
        rule_type?: RuleKind
        flows?: Array<Record<string, unknown>>
        endpoint_rules?: Array<Record<string, unknown>>
        fritzbox_rules?: Array<Record<string, unknown>>
        rules?: Array<Record<string, unknown>>
      } = { mode: importMode }

      if (Array.isArray(parsed)) {
        if (importRuleType === 'auto') {
          throw new Error(
            'When importing a bare JSON array, select a Target Rule Type (Flow, Endpoint, or FRITZ!Box).',
          )
        }
        payload.rule_type = importRuleType
        payload.rules = parsed as Array<Record<string, unknown>>
      } else if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>
        if (Array.isArray(obj.flows)) {
          payload.flows = obj.flows as Array<Record<string, unknown>>
        }
        if (Array.isArray(obj.endpoint_rules)) {
          payload.endpoint_rules = obj.endpoint_rules as Array<Record<string, unknown>>
        }
        if (Array.isArray(obj.fritzbox_rules)) {
          payload.fritzbox_rules = obj.fritzbox_rules as Array<Record<string, unknown>>
        }
        if (Array.isArray(obj.rules)) {
          const inferredType =
            importRuleType !== 'auto'
              ? importRuleType
              : obj.rule_type === 'flow' ||
                  obj.rule_type === 'endpoint' ||
                  obj.rule_type === 'fritzbox'
                ? obj.rule_type
                : undefined
          if (!inferredType) {
            throw new Error(
              'Select a Target Rule Type (Flow, Endpoint, or FRITZ!Box) for generic {"rules": [...]} files.',
            )
          }
          payload.rule_type = inferredType
          payload.rules = obj.rules as Array<Record<string, unknown>>
        }
      } else {
        throw new Error('JSON root must be an object or an array of rule objects.')
      }

      if (
        !payload.flows &&
        !payload.endpoint_rules &&
        !payload.fritzbox_rules &&
        !payload.rules
      ) {
        throw new Error(
          'No recognizable rule arrays found (expected flows, endpoint_rules, fritzbox_rules, or rules).',
        )
      }

      return api.importRulesJson(payload)
    },
    onSuccess: (res) => {
      invalidateRules()
      setImportModalOpen(false)
      setImportText('')
      setImportError('')
      pushToast(
        `Imported rules (${res.mode}): ${res.imported.flows} flows, ${res.imported.endpoint_rules} endpoint, ${res.imported.fritzbox_rules} fritzbox.`,
        'ok',
      )
    },
    onError: (err) => {
      setImportError(err instanceof Error ? err.message : 'Import failed')
    },
  })

  const needle = searchQuery.trim().toLowerCase()

  const filteredFlows = useMemo(() => {
    const items = data?.flows || []
    if (!needle) return items
    return items.filter((r) => JSON.stringify(r).toLowerCase().includes(needle))
  }, [data?.flows, needle])

  const filteredEndpoints = useMemo(() => {
    const items = data?.endpoint_rules || []
    if (!needle) return items
    return items.filter((r) => JSON.stringify(r).toLowerCase().includes(needle))
  }, [data?.endpoint_rules, needle])

  const filteredFritz = useMemo(() => {
    const items = data?.fritzbox_rules || []
    if (!needle) return items
    return items.filter((r) => JSON.stringify(r).toLowerCase().includes(needle))
  }, [data?.fritzbox_rules, needle])

  const currentTabSuggestions: SuggestedRule[] = useMemo(() => {
    if (!suggestionsQuery.data) return []
    if (activeTab === 'flows') return suggestionsQuery.data.flows || []
    if (activeTab === 'endpoint') return suggestionsQuery.data.endpoint_rules || []
    if (activeTab === 'fritzbox') return suggestionsQuery.data.fritzbox_rules || []
    return []
  }, [suggestionsQuery.data, activeTab])

  const openCreateModal = (ruleType: RuleKind) => {
    setEditorState({
      open: true,
      ruleType,
      mode: 'create',
      editingId: undefined,
      initialRule: null,
      broadWarning: undefined,
    })
  }

  const openEditModal = (ruleType: RuleKind, ruleObj: Record<string, unknown>, id: string) => {
    setEditorState({
      open: true,
      ruleType,
      mode: 'edit',
      editingId: id,
      initialRule: ruleObj,
      broadWarning: undefined,
    })
  }

  const openReviewSuggestionModal = (sug: SuggestedRule) => {
    setEditorState({
      open: true,
      ruleType: sug.rule_type,
      mode: 'review',
      editingId: undefined,
      initialRule: { ...sug.rule, enabled: true },
      broadWarning: sug.broad_warning,
    })
  }

  const sidebarItems: SidebarItem[] = [
    {
      id: 'flows',
      label: 'Known Flows',
      icon: <Filter className="h-3.5 w-3.5" />,
      tooltipTopic: 'rules_flows',
    },
    {
      id: 'endpoint',
      label: 'Endpoint Rules',
      icon: <Cpu className="h-3.5 w-3.5" />,
      tooltipTopic: 'rules_endpoint',
    },
    {
      id: 'fritzbox',
      label: 'FRITZ!Box Rules',
      icon: <Router className="h-3.5 w-3.5" />,
      tooltipTopic: 'rules_fritzbox',
    },
    {
      id: 'whitelists',
      label: 'Global Whitelists',
      icon: <Globe className="h-3.5 w-3.5" />,
      tooltipTopic: 'rules_whitelists',
    },
  ]

  return (
    <AppShell
      sidebarTitle="Suppression Rules"
      sidebarItems={sidebarItems}
      activeSidebarId={activeTab}
      onSelectSidebar={(id) => selectTab(id as RulesTab)}
    >
      <div className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-6 pt-4 pb-2">
          <div>
            <div className="flex items-center gap-1.5">
              <h1 className="text-[17px] font-semibold">Zero-Token Suppression Rules</h1>
              <HelpPopover topic="zero_token_rules" />
            </div>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Authorized flows, endpoint baselines, and FRITZ!Box exceptions persisted in SQLite
              with live hot-reload.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {data && (
              <Badge tone="neutral">
                {data.counts.flows} flows &middot; {data.counts.endpoint_rules} endpoint &middot;{' '}
                {data.counts.fritzbox_rules} fritzbox
              </Badge>
            )}
            <a
              href={api.getRulesExportUrl(
                activeTab === 'flows'
                  ? 'flow'
                  : activeTab === 'endpoint'
                    ? 'endpoint'
                    : activeTab === 'fritzbox'
                      ? 'fritzbox'
                      : 'all',
              )}
              className="inline-flex h-7 items-center gap-1.5 rounded-[3px] border border-[var(--border-default)] bg-[var(--bg-surface)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-surface-hover)]"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </a>
            {isAdmin && (
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setImportError('')
                  setImportModalOpen(true)
                }}
              >
                <Upload className="h-3.5 w-3.5" />
                Import JSON
              </Button>
            )}
            {!isAdmin && <Badge tone="warn">Read-Only Role</Badge>}
          </div>
        </div>
        <div className="mx-auto max-w-7xl">
          <TabsBar
            tabs={[
              { id: 'flows', label: `Known Flows (${data?.counts.flows ?? 0})` },
              { id: 'endpoint', label: `Endpoint Rules (${data?.counts.endpoint_rules ?? 0})` },
              { id: 'fritzbox', label: `FRITZ!Box Rules (${data?.counts.fritzbox_rules ?? 0})` },
              { id: 'whitelists', label: 'Global Whitelists' },
            ]}
            activeId={activeTab}
            onSelect={(id) => selectTab(id as RulesTab)}
          />
        </div>
      </div>

      <div className="mx-auto max-w-7xl space-y-4 px-4 py-5 sm:px-6">
        {activeTab !== 'whitelists' && (
          <>
            <Card className="p-3.5">
              <details
                className="xsm-details"
                open={currentTabSuggestions.length > 0}
              >
                <summary className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ChevronRight className="h-4 w-4 text-[var(--text-muted)]" />
                    <Lightbulb className="h-4 w-4 text-[var(--accent)]" />
                    <span className="text-[13px] font-semibold">
                      Rule Advisor (Recommended from Recent Telemetry)
                    </span>
                    <span onClick={(e) => e.stopPropagation()}>
                      <HelpPopover topic="rule_advisor" />
                    </span>
                    <Badge tone={currentTabSuggestions.length > 0 ? 'info' : 'neutral'}>
                      {currentTabSuggestions.length} candidate(s)
                    </Badge>
                  </div>
                  <div
                    className="flex items-center gap-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Select
                      aria-label="Rule advisor timeframe"
                      value={String(advisorHours)}
                      onChange={(e) => setAdvisorHours(Number(e.target.value))}
                    >
                      <option value="24">Last 24h</option>
                      <option value="168">Last 7d</option>
                    </Select>
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => void suggestionsQuery.refetch()}
                      disabled={suggestionsQuery.isFetching}
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${suggestionsQuery.isFetching ? 'animate-spin' : ''}`}
                      />
                      Refresh
                    </Button>
                  </div>
                </summary>

                <div className="mt-3 space-y-2 border-t border-[var(--border-subtle)] pt-3">
                  {currentTabSuggestions.length > 0 ? (
                    currentTabSuggestions.map((sug) => (
                      <div
                        key={sug.rule_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-3 py-2"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={sug.source === 'ai_report' ? 'info' : 'neutral'}>
                              {sug.source === 'ai_report' ? 'AI Report' : 'Telemetry'}
                            </Badge>
                            {sug.sub_type && (
                              <Badge tone="neutral" className="font-mono">
                                {sug.sub_type}
                              </Badge>
                            )}
                            <span className="truncate font-mono text-[12px] text-[var(--text-primary)]">
                              {sug.summary}
                            </span>
                            <span className="tabular-nums text-[11px] text-[var(--text-muted)]">
                              ({sug.total_hits} hits)
                            </span>
                          </div>
                          {sug.broad_warning && (
                            <div className="flex items-center gap-1 text-[11.5px] text-[var(--status-warn)]">
                              <AlertTriangle className="h-3 w-3 shrink-0" />
                              <span>{sug.broad_warning}</span>
                            </div>
                          )}
                        </div>
                        {isAdmin ? (
                          <Button
                            size="sm"
                            variant="primary"
                            onClick={() => openReviewSuggestionModal(sug)}
                          >
                            Review &amp; Add
                          </Button>
                        ) : (
                          <span className="text-[11.5px] text-[var(--text-muted)]">
                            Admin required
                          </span>
                        )}
                      </div>
                    ))
                  ) : (
                    <div className="text-[12px] text-[var(--text-muted)]">
                      {activeTab === 'fritzbox' &&
                      suggestionsQuery.data?.router_source === 'pfsense'
                        ? 'No FRITZ!Box rule candidates found because FRITZ!Box collector is in Standby (router_source=pfsense / Double-NAT DMZ).'
                        : 'No unsuppressed rule candidates detected in the selected window.'}
                    </div>
                  )}
                </div>
              </details>
            </Card>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative w-full max-w-sm">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-[var(--text-muted)]" />
                <Input
                  aria-label="Filter rules"
                  placeholder="Filter by IP, hostname, MAC, port, process, or description..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-8"
                />
              </div>

              {isAdmin && (
                <div>
                  {activeTab === 'flows' && (
                    <Button variant="primary" size="sm" onClick={() => openCreateModal('flow')}>
                      <Plus className="h-3.5 w-3.5" />
                      Add Flow Rule
                    </Button>
                  )}
                  {activeTab === 'endpoint' && (
                    <Button variant="primary" size="sm" onClick={() => openCreateModal('endpoint')}>
                      <Plus className="h-3.5 w-3.5" />
                      Add Endpoint Rule
                    </Button>
                  )}
                  {activeTab === 'fritzbox' && (
                    <Button variant="primary" size="sm" onClick={() => openCreateModal('fritzbox')}>
                      <Plus className="h-3.5 w-3.5" />
                      Add FRITZ!Box Rule
                    </Button>
                  )}
                </div>
              )}
            </div>
          </>
        )}

        {activeTab === 'flows' && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5">
              <h2 className="text-[13.5px] font-semibold">Known Flows</h2>
              <HelpPopover topic="known_flows" />
            </div>
            <DataTableWrapper label="Known flow suppression rules">
            <table>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                  <th className="px-3 py-2 font-medium">Active</th>
                  <th className="px-3 py-2 font-medium">Source</th>
                  <th className="px-3 py-2 font-medium">Destination</th>
                  <th className="px-3 py-2 font-medium">Ports / Proto</th>
                  <th className="px-3 py-2 font-medium">Description</th>
                  <th className="px-3 py-2 font-medium">Origin</th>
                  {isAdmin && <th className="px-3 py-2 text-right font-medium">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                {filteredFlows.map((rule: KnownFlowRule) => {
                  const editable = rule.editable !== false
                  return (
                    <tr key={rule.id} className="hover:bg-[var(--bg-surface-hover)]/40">
                      <td className="px-3 py-2">
                        <Switch
                          checked={rule.enabled}
                          disabled={!isAdmin || !editable || toggleRule.isPending}
                          aria-label={`Toggle flow rule ${rule.id}`}
                          onCheckedChange={(checked) =>
                            toggleRule.mutate({ kind: 'flow', id: rule.id, enabled: checked })
                          }
                        />
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {formatFlowEndpoint(rule.src_host, rule.src_mac, rule.src_ip, rule.src_ports)}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {formatFlowEndpoint(rule.dst_host, rule.dst_mac, rule.dst_ip)}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {(rule.ports && rule.ports.length > 0 ? rule.ports.join(',') : '*')}/
                        {rule.proto || '*'}
                      </td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {rule.description || '-'}
                      </td>
                      <td
                        className="px-3 py-2"
                        title={editable ? 'known_flows.json' : 'WHITELIST_FLOWS'}
                      >
                        <Badge tone={editable ? 'info' : 'neutral'}>
                          {editable ? 'File' : 'Inline'}
                        </Badge>
                      </td>
                      {isAdmin && (
                        <td className="px-3 py-2 text-right whitespace-nowrap">
                          {editable ? (
                            <div className="inline-flex items-center gap-0.5">
                              <Button
                                size="sm"
                                variant="ghost"
                                aria-label={`Edit flow rule ${rule.id}`}
                                onClick={() =>
                                  openEditModal(
                                    'flow',
                                    rule as unknown as Record<string, unknown>,
                                    rule.id,
                                  )
                                }
                              >
                                <Pencil className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                aria-label={`Delete flow rule ${rule.id}`}
                                onClick={() =>
                                  setDeleteTarget({
                                    kind: 'flow',
                                    id: rule.id,
                                    label: rule.description || rule.id,
                                  })
                                }
                              >
                                <Trash2 className="h-3.5 w-3.5 text-[var(--status-crit)]" />
                              </Button>
                            </div>
                          ) : (
                            <span className="text-[11px] text-[var(--text-muted)]">Inline</span>
                          )}
                        </td>
                      )}
                    </tr>
                  )
                })}
                {!isLoading && filteredFlows.length === 0 && (
                  <tr>
                    <td
                      colSpan={isAdmin ? 7 : 6}
                      className="px-4 py-8 text-center text-[var(--text-muted)]"
                    >
                      No Known Flow rules configured. Review recommendations above or add one
                      manually.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </DataTableWrapper>
          </div>
        )}

        {activeTab === 'endpoint' && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5">
              <h2 className="text-[13.5px] font-semibold">Endpoint Rules</h2>
              <HelpPopover topic="endpoint_rules" />
            </div>
            <DataTableWrapper label="Known endpoint suppression rules">
            <table>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                  <th className="px-3 py-2 font-medium">Active</th>
                  <th className="px-3 py-2 font-medium">Host</th>
                  <th className="px-3 py-2 font-medium">Category / Sub-Type</th>
                  <th className="px-3 py-2 font-medium">Process / Binary / Path</th>
                  <th className="px-3 py-2 font-medium">User</th>
                  <th className="px-3 py-2 font-medium">Description</th>
                  {isAdmin && <th className="px-3 py-2 text-right font-medium">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                {filteredEndpoints.map((rule: KnownEndpointRule) => {
                  const target =
                    [
                      rule.process_name !== '*' ? rule.process_name : '',
                      rule.binary_path !== '*' ? rule.binary_path : '',
                      rule.persistence_path !== '*' ? rule.persistence_path : '',
                    ]
                      .filter(Boolean)
                      .join(' · ') || '*'
                  return (
                    <tr key={rule.id} className="hover:bg-[var(--bg-surface-hover)]/40">
                      <td className="px-3 py-2">
                        <Switch
                          checked={rule.enabled}
                          disabled={!isAdmin || toggleRule.isPending}
                          aria-label={`Toggle endpoint rule ${rule.id}`}
                          onCheckedChange={(checked) =>
                            toggleRule.mutate({ kind: 'endpoint', id: rule.id, enabled: checked })
                          }
                        />
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">{rule.host}</td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {rule.category}/{rule.sub_type || '*'}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px] break-all">{target}</td>
                      <td className="px-3 py-2 font-mono text-[12px]">{rule.user || '*'}</td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {rule.description || '-'}
                      </td>
                      {isAdmin && (
                        <td className="px-3 py-2 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-0.5">
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Edit endpoint rule ${rule.id}`}
                              onClick={() =>
                                openEditModal(
                                  'endpoint',
                                  rule as unknown as Record<string, unknown>,
                                  rule.id,
                                )
                              }
                            >
                              <Pencil className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Delete endpoint rule ${rule.id}`}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'endpoint',
                                  id: rule.id,
                                  label: rule.description || rule.id,
                                })
                              }
                            >
                              <Trash2 className="h-3.5 w-3.5 text-[var(--status-crit)]" />
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  )
                })}
                {!isLoading && filteredEndpoints.length === 0 && (
                  <tr>
                    <td
                      colSpan={isAdmin ? 7 : 6}
                      className="px-4 py-8 text-center text-[var(--text-muted)]"
                    >
                      No Endpoint suppression rules configured.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </DataTableWrapper>
          </div>
        )}

        {activeTab === 'fritzbox' && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5">
              <h2 className="text-[13.5px] font-semibold">FRITZ!Box Rules</h2>
              <HelpPopover topic="fritzbox_rules" />
            </div>
            <DataTableWrapper label="Known FRITZ!Box suppression rules">
            <table>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                  <th className="px-3 py-2 font-medium">Active</th>
                  <th className="px-3 py-2 font-medium">Category / Sub-Type</th>
                  <th className="px-3 py-2 font-medium">Device / IP</th>
                  <th className="px-3 py-2 font-medium">Port / Proto</th>
                  <th className="px-3 py-2 font-medium">UTC Window</th>
                  <th className="px-3 py-2 font-medium">Description</th>
                  {isAdmin && <th className="px-3 py-2 text-right font-medium">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                {filteredFritz.map((rule: KnownFritzBoxRule) => {
                  const ident =
                    [
                      rule.hostname !== '*' ? rule.hostname : '',
                      rule.mac !== '*' ? rule.mac : '',
                      rule.dst_ip !== '*' ? rule.dst_ip : '',
                      rule.ip !== '*' ? rule.ip : '',
                    ]
                      .filter(Boolean)
                      .join(' · ') || '*'
                  return (
                    <tr key={rule.id} className="hover:bg-[var(--bg-surface-hover)]/40">
                      <td className="px-3 py-2">
                        <Switch
                          checked={rule.enabled}
                          disabled={!isAdmin || toggleRule.isPending}
                          aria-label={`Toggle FRITZ!Box rule ${rule.id}`}
                          onCheckedChange={(checked) =>
                            toggleRule.mutate({ kind: 'fritzbox', id: rule.id, enabled: checked })
                          }
                        />
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {rule.category}/{rule.sub_type || '*'}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">{ident}</td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {rule.port || '*'}/{rule.proto || '*'}
                      </td>
                      <td className="px-3 py-2 font-mono text-[12px]">
                        {rule.time_window_utc || 'Always'}
                      </td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {rule.description || '-'}
                      </td>
                      {isAdmin && (
                        <td className="px-3 py-2 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-0.5">
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Edit FRITZ!Box rule ${rule.id}`}
                              onClick={() =>
                                openEditModal(
                                  'fritzbox',
                                  rule as unknown as Record<string, unknown>,
                                  rule.id,
                                )
                              }
                            >
                              <Pencil className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Delete FRITZ!Box rule ${rule.id}`}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'fritzbox',
                                  id: rule.id,
                                  label: rule.description || rule.id,
                                })
                              }
                            >
                              <Trash2 className="h-3.5 w-3.5 text-[var(--status-crit)]" />
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  )
                })}
                {!isLoading && filteredFritz.length === 0 && (
                  <tr>
                    <td
                      colSpan={isAdmin ? 7 : 6}
                      className="px-4 py-8 text-center text-[var(--text-muted)]"
                    >
                      No FRITZ!Box suppression rules configured.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </DataTableWrapper>
          </div>
        )}

        {activeTab === 'whitelists' && (
          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="flex items-center gap-1.5">
                  <h2 className="text-[15px] font-semibold">Global Whitelists &amp; Ports</h2>
                  <HelpPopover topic="global_whitelists" />
                </div>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  Changes to Whitelist Outbound Ports automatically re-render Vector config and
                  trigger a hot-reload.
                </p>
              </div>
              {isAdmin && (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={saveWhitelists.isPending}
                  onClick={() => saveWhitelists.mutate()}
                >
                  Save Whitelists
                </Button>
              )}
            </div>

            <KeyValueTable>
              <KeyValueRow
                label="Whitelist Internal IPs"
                hint="Comma-separated internal host IPs/CIDRs exempt from Tier 1 alerts."
              >
                <Input
                  value={wlForm.whitelist_internal_ips}
                  disabled={!isAdmin}
                  onChange={(e) =>
                    setWlForm((f) => ({ ...f, whitelist_internal_ips: e.target.value }))
                  }
                  placeholder="192.168.1.50,10.0.0.0/24"
                />
              </KeyValueRow>
              <KeyValueRow
                label="Whitelist External IPs"
                hint="Comma-separated trusted external IPs/CIDRs."
              >
                <Input
                  value={wlForm.whitelist_external_ips}
                  disabled={!isAdmin}
                  onChange={(e) =>
                    setWlForm((f) => ({ ...f, whitelist_external_ips: e.target.value }))
                  }
                  placeholder="198.51.100.10,203.0.113.0/24"
                />
              </KeyValueRow>
              <KeyValueRow
                label="Whitelist Outbound Ports"
                hint="Comma-separated outbound destination ports dropped early by Vector."
              >
                <Input
                  value={wlForm.whitelist_outbound_ports}
                  disabled={!isAdmin}
                  onChange={(e) =>
                    setWlForm((f) => ({ ...f, whitelist_outbound_ports: e.target.value }))
                  }
                  placeholder="53,80,123,443,465,587,853,993,51820,1194"
                />
              </KeyValueRow>
              <KeyValueRow
                label="Inline Whitelist Flows"
                hint="Semicolon-separated compact rules (e.g. nas>198.51.100.10:443/tcp)."
              >
                <Input
                  value={wlForm.whitelist_flows}
                  disabled={!isAdmin}
                  onChange={(e) => setWlForm((f) => ({ ...f, whitelist_flows: e.target.value }))}
                  placeholder="workstation-1>198.51.100.20:8443/tcp"
                />
              </KeyValueRow>
            </KeyValueTable>
          </Card>
        )}
      </div>

      <RuleEditorModal
        open={editorState.open}
        onOpenChange={(open) => setEditorState((s) => ({ ...s, open }))}
        ruleType={editorState.ruleType}
        mode={editorState.mode}
        initialRule={editorState.initialRule}
        broadWarning={editorState.broadWarning}
        isSaving={saveRuleMut.isPending}
        onSave={(payload) => saveRuleMut.mutate(payload)}
      />

      <ModalDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title="Delete Suppression Rule"
        description={
          deleteTarget
            ? `Permanently delete rule "${deleteTarget.label}" (${deleteTarget.id})?`
            : undefined
        }
      >
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" onClick={() => setDeleteTarget(null)}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="danger"
            disabled={deleteRule.isPending}
            onClick={() => {
              if (deleteTarget) {
                deleteRule.mutate({ kind: deleteTarget.kind, id: deleteTarget.id })
              }
            }}
          >
            {deleteRule.isPending ? 'Deleting...' : 'Delete Rule'}
          </Button>
        </div>
      </ModalDialog>

      <ModalDialog
        open={importModalOpen}
        onOpenChange={(open) => {
          setImportModalOpen(open)
          if (!open) setImportError('')
        }}
        title="Import Suppression Rules (JSON)"
        description="Upload an exported XSenseMon rules JSON bundle or a single-category legacy known_*.json file."
        size="lg"
      >
        <div className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11.5px] font-medium text-[var(--text-secondary)]">
                Import Mode
              </label>
              <Select
                aria-label="Import mode"
                value={importMode}
                onChange={(e) => setImportMode(e.target.value as 'merge' | 'replace')}
              >
                <option value="merge">Merge (add / update matching IDs)</option>
                <option value="replace">Replace included categories</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-[11.5px] font-medium text-[var(--text-secondary)]">
                Target Type (for legacy arrays)
              </label>
              <Select
                aria-label="Target rule type"
                value={importRuleType}
                onChange={(e) => setImportRuleType(e.target.value as 'auto' | RuleKind)}
              >
                <option value="auto">Auto-detect bundle keys</option>
                <option value="flow">Known Flows</option>
                <option value="endpoint">Endpoint Rules</option>
                <option value="fritzbox">FRITZ!Box Rules</option>
              </Select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11.5px] font-medium text-[var(--text-secondary)]">
              Choose JSON file (optional)
            </label>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (!file) return
                const reader = new FileReader()
                reader.onload = () => {
                  setImportText(String(reader.result || ''))
                  setImportError('')
                }
                reader.readAsText(file)
              }}
              className="block w-full text-[12px] text-[var(--text-secondary)] file:mr-3 file:rounded-[3px] file:border file:border-[var(--border-default)] file:bg-[var(--bg-surface-alt)] file:px-2.5 file:py-1 file:text-[12px] file:font-medium file:text-[var(--text-primary)] hover:file:bg-[var(--bg-surface-hover)]"
            />
          </div>

          <div>
            <label className="mb-1 block text-[11.5px] font-medium text-[var(--text-secondary)]">
              JSON Payload
            </label>
            <textarea
              rows={8}
              value={importText}
              onChange={(e) => {
                setImportText(e.target.value)
                setImportError('')
              }}
              placeholder='{"flows": [...], "endpoint_rules": [...], "fritzbox_rules": [...]}'
              className="w-full rounded-[3px] border border-[var(--border-default)] bg-[var(--bg-surface)] p-2.5 font-mono text-[12px] text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
            />
          </div>

          {importError && (
            <div className="rounded-[3px] border border-[var(--status-crit)]/40 bg-[var(--status-crit)]/10 px-3 py-2 text-[12px] text-[var(--status-crit)]">
              {importError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" onClick={() => setImportModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={!importText.trim() || importRulesMut.isPending}
              onClick={() => importRulesMut.mutate()}
            >
              {importRulesMut.isPending ? 'Importing...' : 'Validate & Import'}
            </Button>
          </div>
        </div>
      </ModalDialog>
    </AppShell>
  )
}
