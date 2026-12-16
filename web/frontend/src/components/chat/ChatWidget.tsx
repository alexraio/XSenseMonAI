import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertCircle,
  AlertTriangle,
  ArrowUp,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Eye,
  FileText,
  HelpCircle,
  History,
  Loader2,
  Lock,
  Maximize2,
  MessageSquarePlus,
  Minimize2,
  Plus,
  Search,
  Server,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
  Wrench,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { PrivacyAuditPayloadModal } from '@/components/privacy/PrivacyAuditPayloadModal'
import {
  ApiError,
  api,
  type ChatMessage,
  type ChatObjectRef,
  type ChatSessionSummary,
  type ChatToolCallTrace,
} from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { ChatMarkdown } from './ChatMarkdown'

interface LiveToolItem {
  call_id: string
  name: string
  arguments: Record<string, unknown>
  status: 'running' | 'done' | 'error'
  duration_ms?: number
  summary?: string
}

function formatShortTime(iso: string | undefined): string {
  if (!iso) return ''
  try {
    const d = new Date(iso)
    return d.toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return ''
  }
}

function formatToolArgsPreview(args: Record<string, unknown>): string {
  const entries = Object.entries(args || {}).filter(
    ([, v]) => v !== '' && v !== null && v !== undefined,
  )
  if (entries.length === 0) return ''
  return entries
    .slice(0, 2)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(', ')
}

function ObjectKindIcon({ kind }: { kind: string }) {
  if (kind === 'endpoint') return <Cpu className="h-3 w-3 shrink-0 text-[var(--status-info)]" />
  if (kind === 'report') return <FileText className="h-3 w-3 shrink-0 text-[var(--status-warn)]" />
  return <Server className="h-3 w-3 shrink-0 text-[var(--status-ok)]" />
}

function ToolTraceList({
  traces,
  defaultExpanded = false,
}: {
  traces: Array<LiveToolItem | ChatToolCallTrace>
  defaultExpanded?: boolean
}) {
  const [expanded, setExpanded] = useState(defaultExpanded)
  if (!traces || traces.length === 0) return null

  return (
    <div className="mb-2 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)]/70">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between px-2.5 py-1.5 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
      >
        <span className="flex items-center gap-1.5 font-medium">
          <Wrench className="h-3 w-3 text-[var(--accent)]" />
          <span>
            {traces.length} tool {traces.length === 1 ? 'lookup' : 'lookups'}
          </span>
        </span>
        {expanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
      </button>
      {expanded && (
        <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
          {traces.map((t, idx) => {
            const isLive = 'status' in t
            const running = isLive && t.status === 'running'
            const ok = isLive ? t.status === 'done' : t.ok
            const argStr = formatToolArgsPreview(t.arguments)
            return (
              <div
                key={`${t.call_id}-${idx}`}
                className="flex items-center justify-between gap-2 px-2.5 py-1 text-[11px]"
              >
                <div className="flex min-w-0 items-center gap-1.5">
                  {running ? (
                    <Loader2 className="h-3 w-3 shrink-0 animate-spin text-[var(--accent)]" />
                  ) : ok ? (
                    <CheckCircle2 className="h-3 w-3 shrink-0 text-[var(--status-ok)]" />
                  ) : (
                    <AlertCircle className="h-3 w-3 shrink-0 text-[var(--status-crit)]" />
                  )}
                  <span className="truncate font-mono text-[var(--text-primary)]">{t.name}</span>
                  {argStr && (
                    <span className="truncate font-mono text-[10.5px] text-[var(--text-muted)]">
                      ({argStr})
                    </span>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-2 text-[10.5px] text-[var(--text-muted)]">
                  {t.summary && <span className="max-w-32 truncate">{t.summary}</span>}
                  {typeof t.duration_ms === 'number' && !running && (
                    <span className="tabular-nums font-mono">{t.duration_ms}ms</span>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

export function ChatWidget() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const queryClient = useQueryClient()
  const [isOpen, setIsOpen] = useState(false)
  const [isExpanded, setIsExpanded] = useState(false)
  const [showHelp, setShowHelp] = useState(false)
  const [showHistory, setShowHistory] = useState(false)
  const [showObjectPicker, setShowObjectPicker] = useState(false)
  const [objectQuery, setObjectQuery] = useState('')
  const [auditModalId, setAuditModalId] = useState<string | null>(null)

  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [activeTitle, setActiveTitle] = useState('New chat')
  const [activeCreatedAt, setActiveCreatedAt] = useState<string>(new Date().toISOString())
  const [messages, setMessages] = useState<ChatMessage[]>([])

  const [input, setInput] = useState('')
  const [attachedObjects, setAttachedObjects] = useState<ChatObjectRef[]>([])
  const [isStreaming, setIsStreaming] = useState(false)
  const [streamingText, setStreamingText] = useState('')
  const [streamingTools, setStreamingTools] = useState<LiveToolItem[]>([])
  const [errorBanner, setErrorBanner] = useState<string | null>(null)

  const abortRef = useRef<AbortController | null>(null)
  const scrollEndRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)

  const { data: chatConfig } = useQuery({
    queryKey: ['chat-config'],
    queryFn: () => api.getChatConfig(),
    refetchInterval: 60000,
    retry: false,
  })

  const { data: sessionsData, refetch: refetchSessions } = useQuery({
    queryKey: ['chat-sessions'],
    queryFn: () => api.listChatSessions(),
    enabled: isOpen && Boolean(chatConfig?.enabled && chatConfig?.allowed),
  })

  const { data: objectsData, isFetching: objectsLoading } = useQuery({
    queryKey: ['chat-objects', objectQuery],
    queryFn: () => api.getChatObjects(objectQuery),
    enabled: isOpen && showObjectPicker && Boolean(chatConfig?.enabled && chatConfig?.allowed),
    staleTime: 15000,
  })

  const groupedObjects = useMemo(() => {
    const items = objectsData?.objects ?? []
    return {
      devices: items.filter((o) => o.kind === 'device'),
      endpoints: items.filter((o) => o.kind === 'endpoint'),
      reports: items.filter((o) => o.kind === 'report'),
    }
  }, [objectsData])

  useEffect(() => {
    if (isOpen) {
      scrollEndRef.current?.scrollIntoView({ behavior: 'smooth' })
    }
  }, [isOpen, messages, streamingText, streamingTools.length])

  if (!chatConfig || !chatConfig.enabled || !chatConfig.allowed) {
    return null
  }

  const startNewChat = () => {
    if (isStreaming) return
    setActiveSessionId(null)
    setActiveTitle('New chat')
    setActiveCreatedAt(new Date().toISOString())
    setMessages([])
    setStreamingText('')
    setStreamingTools([])
    setErrorBanner(null)
    setShowHistory(false)
    setShowHelp(false)
    setTimeout(() => textareaRef.current?.focus(), 20)
  }

  const openSession = async (summary: ChatSessionSummary) => {
    if (isStreaming) return
    setErrorBanner(null)
    try {
      const res = await api.getChatSession(summary.id)
      setActiveSessionId(res.session.id)
      setActiveTitle(res.session.title)
      setActiveCreatedAt(res.session.created_at)
      setMessages(res.session.messages)
      setShowHistory(false)
      setShowHelp(false)
    } catch (err) {
      setErrorBanner(err instanceof ApiError ? err.message : 'Failed to load chat session')
    }
  }

  const handleDeleteSession = async (sessionId: string) => {
    try {
      await api.deleteChatSession(sessionId)
      if (activeSessionId === sessionId) {
        startNewChat()
      }
      await refetchSessions()
    } catch (err) {
      setErrorBanner(err instanceof ApiError ? err.message : 'Failed to delete session')
    }
  }

  const handleStopStreaming = () => {
    abortRef.current?.abort()
  }

  const handleAttachObject = (obj: ChatObjectRef) => {
    setAttachedObjects((prev) => {
      if (prev.some((p) => p.kind === obj.kind && p.id === obj.id)) return prev
      if (prev.length >= 4) return prev
      return [...prev, obj]
    })
    setShowObjectPicker(false)
    setObjectQuery('')
    textareaRef.current?.focus()
  }

  const handleRemoveObject = (kind: string, id: string) => {
    setAttachedObjects((prev) => prev.filter((o) => !(o.kind === kind && o.id === id)))
  }

  const sendMessage = async (overrideText?: string) => {
    const content = (overrideText ?? input).trim()
    if (!content || isStreaming) return

    setErrorBanner(null)
    setShowHistory(false)
    setShowHelp(false)
    setShowObjectPicker(false)

    const objectsToSend = [...attachedObjects]
    if (!overrideText) setInput('')
    setAttachedObjects([])

    let sid = activeSessionId
    if (!sid) {
      try {
        const created = await api.createChatSession('New chat')
        sid = created.session.id
        setActiveSessionId(sid)
        setActiveCreatedAt(created.session.created_at)
      } catch (err) {
        setErrorBanner(err instanceof ApiError ? err.message : 'Failed to create chat session')
        return
      }
    }

    const optimisticUserMsg: ChatMessage = {
      id: `local-${Date.now()}`,
      session_id: sid,
      role: 'user',
      content,
      tool_calls: [],
      attached_objects: objectsToSend,
      model_used: '',
      created_at: new Date().toISOString(),
    }
    setMessages((prev) => [...prev, optimisticUserMsg])
    if (activeTitle === 'New chat') {
      setActiveTitle(content.slice(0, 60))
    }

    setIsStreaming(true)
    setStreamingText('')
    setStreamingTools([])

    const controller = new AbortController()
    abortRef.current = controller

    let collectedText = ''
    let gotDone = false

    try {
      await api.streamChatMessage(
        sid,
        { content, attached_objects: objectsToSend },
        (ev) => {
          if (ev.type === 'session') {
            if (ev.session_title) setActiveTitle(ev.session_title)
          } else if (ev.type === 'tool_start') {
            setStreamingTools((prev) => [
              ...prev,
              {
                call_id: ev.call_id,
                name: ev.name,
                arguments: ev.arguments || {},
                status: 'running',
              },
            ])
          } else if (ev.type === 'tool_done') {
            setStreamingTools((prev) => {
              let matched = false
              const next = prev.map((t) => {
                if (t.call_id === ev.call_id) {
                  matched = true
                  return {
                    ...t,
                    status: (ev.ok ? 'done' : 'error') as 'done' | 'error',
                    duration_ms: ev.duration_ms,
                    summary: ev.summary,
                  }
                }
                return t
              })
              if (!matched) {
                next.push({
                  call_id: ev.call_id,
                  name: ev.name,
                  arguments: ev.arguments || {},
                  status: ev.ok ? 'done' : 'error',
                  duration_ms: ev.duration_ms,
                  summary: ev.summary,
                })
              }
              return next
            })
          } else if (ev.type === 'delta') {
            collectedText += ev.text
            setStreamingText(collectedText)
          } else if (ev.type === 'done') {
            gotDone = true
            setMessages((prev) => [...prev, ev.message])
            if (ev.session_title) setActiveTitle(ev.session_title)
            setStreamingText('')
            setStreamingTools([])
          } else if (ev.type === 'error') {
            setErrorBanner(ev.message)
          }
        },
        controller.signal,
      )
      if (!gotDone && collectedText.trim()) {
        // Reload persisted messages if stream closed cleanly after partial text
        const reloaded = await api.getChatSession(sid).catch(() => null)
        if (reloaded?.session?.messages) {
          setMessages(reloaded.session.messages)
        }
      }
      void queryClient.invalidateQueries({ queryKey: ['chat-sessions'] })
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        const reloaded = await api.getChatSession(sid).catch(() => null)
        if (reloaded?.session?.messages) {
          setMessages(reloaded.session.messages)
        }
      } else {
        setErrorBanner(err instanceof ApiError ? err.message : 'Assistant request failed')
      }
      setStreamingText('')
      setStreamingTools([])
    } finally {
      abortRef.current = null
      setIsStreaming(false)
    }
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      void sendMessage()
    }
  }

  if (!isOpen) {
    return (
      <button
        type="button"
        onClick={() => setIsOpen(true)}
        title="Open XSenseBot Assistant"
        aria-label="Open XSenseBot Assistant"
        className="fixed bottom-5 right-5 z-50 flex h-12 w-12 items-center justify-center rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] transition-transform hover:scale-105 hover:border-[var(--accent)] cursor-pointer"
        style={{ boxShadow: 'var(--shadow-popover)' }}
      >
        <Bot className="h-5 w-5 text-[var(--accent)]" />
        <span
          className={`absolute right-1 top-1 h-2.5 w-2.5 rounded-full border border-[var(--bg-surface)] ${
            chatConfig.llm_configured ? 'bg-[var(--status-ok)]' : 'bg-[var(--status-warn)]'
          }`}
        />
      </button>
    )
  }

  const panelSizeClass = isExpanded
    ? 'w-[740px] h-[82vh] max-w-[calc(100vw-2rem)] max-h-[calc(100vh-2rem)]'
    : 'w-[420px] h-[600px] max-w-[calc(100vw-2rem)] max-h-[calc(100vh-2rem)]'

  return (
    <section
      aria-label="XSenseBot AI Assistant"
      className={`fixed bottom-5 right-5 z-50 flex flex-col overflow-hidden rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] transition-all ${panelSizeClass}`}
      style={{ boxShadow: 'var(--shadow-popover)' }}
    >
      {/* Top Bar */}
      <div className="flex h-10 shrink-0 items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-topbar)] px-3">
        <div className="flex items-center gap-2">
          <Bot className="h-4 w-4 text-[var(--accent)]" />
          <span className="text-[13px] font-semibold">XSenseBot</span>
          {chatConfig.model && (
            <span className="hidden sm:inline rounded-[2px] bg-[var(--bg-surface-alt)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)] border border-[var(--border-subtle)]">
              {chatConfig.model}
            </span>
          )}
          {chatConfig.anonymize_active && (
            <span
              title="Cloud privacy proxy active: local IPs, hostnames, MACs, emails, and usernames are anonymized before reaching the cloud LLM and restored locally."
              className="inline-flex items-center gap-1 rounded-[2px] border border-[var(--status-ok)]/40 bg-[var(--status-ok)]/10 px-1.5 py-0.5 text-[10px] font-medium text-[var(--status-ok)]"
            >
              <ShieldCheck className="h-3 w-3 shrink-0" />
              <span>Anonymized</span>
            </span>
          )}
        </div>
        <div className="flex items-center gap-0.5">
          <button
            type="button"
            onClick={() => {
              setShowHelp((v) => !v)
              setShowHistory(false)
            }}
            title="See what XSenseBot can do"
            aria-label="See what XSenseBot can do"
            className={`flex h-7 w-7 items-center justify-center rounded-[3px] cursor-pointer ${
              showHelp
                ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
            }`}
          >
            <HelpCircle className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => setIsExpanded((v) => !v)}
            title={isExpanded ? 'Compact view' : 'Expand view'}
            aria-label={isExpanded ? 'Compact view' : 'Expand view'}
            className="flex h-7 w-7 items-center justify-center rounded-[3px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            {isExpanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => setIsOpen(false)}
            title="Close XSenseBot"
            aria-label="Close XSenseBot"
            className="flex h-7 w-7 items-center justify-center rounded-[3px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Sub-header: Active title + New chat + History */}
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)]/60 px-3 py-2">
        <div className="min-w-0">
          <div className="truncate text-[12px] font-medium text-[var(--text-primary)]">
            {messages.length === 0 && !activeSessionId ? 'No question yet' : activeTitle}
          </div>
          <div className="text-[10.5px] text-[var(--text-muted)]">
            {formatShortTime(activeCreatedAt)}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={startNewChat}
            disabled={isStreaming}
            className="inline-flex h-7 items-center gap-1 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 text-[11.5px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] disabled:opacity-50 cursor-pointer"
          >
            <MessageSquarePlus className="h-3.5 w-3.5" />
            <span>New chat</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowHistory((v) => !v)
              setShowHelp(false)
            }}
            className={`inline-flex h-7 items-center gap-1 rounded-[3px] border px-2 text-[11.5px] font-medium cursor-pointer ${
              showHistory
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                : 'border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)]'
            }`}
          >
            <History className="h-3.5 w-3.5" />
            <span>History</span>
          </button>
        </div>
      </div>

      {/* Main Content Area */}
      <div className="relative flex-1 overflow-y-auto px-3.5 py-3">
        {showHelp ? (
          <div className="space-y-3 text-[12.5px]">
            <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3">
              <div className="font-semibold text-[var(--text-primary)]">
                Read-Only Security Operations Assistant
              </div>
              <p className="mt-1 text-[12px] text-[var(--text-secondary)] leading-relaxed">
                XSenseBot queries Loki telemetry, DHCP/PTR device inventory, endpoint agents,
                suppression rules, and stored AI reports in read-only mode. It never modifies rules,
                settings, or firewall state.
              </p>
              <div className="mt-2 flex flex-wrap gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                <span>Source: {chatConfig.router_source}</span>
                <span>·</span>
                <span>
                  LLM: {chatConfig.llm_provider} ({chatConfig.model || 'unconfigured'})
                </span>
              </div>
              {chatConfig.anonymize_active && (
                <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[var(--status-ok)]">
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    Cloud privacy proxy active: local infrastructure values are anonymized outbound
                    and restored locally.
                  </span>
                </div>
              )}
            </div>
            <div>
              <div className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                Active Read-Only Tools ({chatConfig.tools.length})
              </div>
              <div className="space-y-1.5">
                {chatConfig.tools.map((t) => (
                  <div
                    key={t.name}
                    className="rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)]/50 px-2.5 py-1.5"
                  >
                    <div className="font-mono text-[11.5px] font-medium text-[var(--accent)]">
                      {t.name}
                    </div>
                    <div className="text-[11.5px] text-[var(--text-secondary)]">{t.description}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : showHistory ? (
          <div className="space-y-2">
            <div className="text-[11.5px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
              Saved Conversations
            </div>
            {(sessionsData?.sessions || []).length === 0 ? (
              <div className="py-10 text-center text-[12px] text-[var(--text-muted)]">
                No saved chat history yet.
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-subtle)] rounded-[4px] border border-[var(--border-subtle)]">
                {(sessionsData?.sessions || []).map((s) => (
                  <div
                    key={s.id}
                    className={`flex items-center justify-between gap-2 px-3 py-2 hover:bg-[var(--bg-surface-hover)] ${
                      activeSessionId === s.id ? 'bg-[var(--accent-soft)]/50' : ''
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => void openSession(s)}
                      className="min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <div className="truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                        {s.title}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)]">
                        {s.message_count} messages · {formatShortTime(s.updated_at)}
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteSession(s.id)}
                      title="Delete conversation"
                      aria-label={`Delete conversation ${s.title}`}
                      className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[3px] text-[var(--text-muted)] hover:bg-[var(--status-crit-soft)] hover:text-[var(--status-crit)] cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : messages.length === 0 && !isStreaming ? (
          <div className="flex h-full flex-col justify-start pt-4">
            <h2 className="text-[17px] font-semibold text-[var(--text-primary)]">
              Hi, I&apos;m XSenseBot
            </h2>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
              Ask about anything XSenseMon monitors. I read your logs, rules, and reports, and I
              change nothing.{' '}
              <button
                type="button"
                onClick={() => setShowHelp(true)}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                See what I can do
              </button>
            </p>

            {!chatConfig.llm_configured && (
              <div className="mt-3 rounded-[4px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn)]">
                No AI model is configured yet. Configure the LLM provider in Settings &rarr; AI
                Engine before sending queries.
              </div>
            )}

            <div className="mt-5">
              <div className="mb-2 text-[12px] text-[var(--text-muted)]">
                Try a question about your installation:
              </div>
              <div className="space-y-1.5">
                {chatConfig.suggested_prompts.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    disabled={!chatConfig.llm_configured || isStreaming}
                    onClick={() => void sendMessage(prompt)}
                    className="flex w-full items-start gap-2 rounded-[4px] px-2.5 py-2 text-left text-[12.5px] text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] disabled:opacity-50 cursor-pointer"
                  >
                    <Terminal className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                    <span>{prompt}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                {msg.role === 'user' ? (
                  <div className="max-w-[88%] rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-3 py-2 text-[12.5px] text-[var(--text-primary)]">
                    {msg.attached_objects && msg.attached_objects.length > 0 && (
                      <div className="mb-1.5 flex flex-wrap gap-1">
                        {msg.attached_objects.map((obj) => (
                          <span
                            key={`${obj.kind}:${obj.id}`}
                            className="inline-flex items-center gap-1 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-secondary)]"
                          >
                            <ObjectKindIcon kind={obj.kind} />
                            <span className="max-w-44 truncate">{obj.label}</span>
                          </span>
                        ))}
                      </div>
                    )}
                    <div className="whitespace-pre-wrap leading-relaxed">{msg.content}</div>
                  </div>
                ) : (
                  <div className="w-full rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/45 px-3 py-2.5">
                    <ToolTraceList traces={msg.tool_calls || []} />
                    <ChatMarkdown content={msg.content} />
                    {msg.privacy_status && (
                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)]/60 pt-1.5 text-[10.5px]">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {msg.privacy_status === 'anonymized' ? (
                            <span className="inline-flex items-center gap-1 rounded-[2px] border border-[var(--status-ok)]/35 bg-[var(--status-ok)]/10 px-1.5 py-0.5 font-medium text-[var(--status-ok)]">
                              <ShieldCheck className="h-3 w-3 shrink-0" />
                              <span>Anonymized</span>
                            </span>
                          ) : msg.privacy_status === 'unmasked' ? (
                            <span className="inline-flex items-center gap-1 rounded-[2px] border border-[var(--status-warn)]/35 bg-[var(--status-warn)]/10 px-1.5 py-0.5 font-medium text-[var(--status-warn)]">
                              <AlertTriangle className="h-3 w-3 shrink-0" />
                              <span>Cloud (Unmasked)</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-[2px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-1.5 py-0.5 font-medium text-[var(--text-secondary)]">
                              <Lock className="h-3 w-3 shrink-0" />
                              <span>Local LLM</span>
                            </span>
                          )}
                          {msg.privacy_status === 'anonymized' && msg.anonymization_summary && (
                            <span className="font-mono text-[var(--text-muted)]">
                              {msg.anonymization_summary}
                            </span>
                          )}
                        </div>
                        {isAdmin && msg.privacy_audit_id && (
                          <button
                            type="button"
                            onClick={() => setAuditModalId(msg.privacy_audit_id || null)}
                            className="inline-flex items-center gap-1 rounded-[2px] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent)] hover:bg-[var(--accent-soft)] cursor-pointer"
                          >
                            <Eye className="h-3 w-3" />
                            <span>Inspect payload</span>
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}

            {isStreaming && (
              <div className="w-full rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/45 px-3 py-2.5">
                <ToolTraceList traces={streamingTools} defaultExpanded />
                {streamingText ? (
                  <ChatMarkdown content={streamingText} />
                ) : (
                  <div className="flex items-center gap-2 text-[12px] text-[var(--text-muted)]">
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--accent)]" />
                    <span>
                      {streamingTools.some((t) => t.status === 'running')
                        ? 'Querying telemetry...'
                        : 'Thinking...'}
                    </span>
                  </div>
                )}
              </div>
            )}

            {errorBanner && (
              <div className="flex items-start gap-2 rounded-[4px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12px] text-[var(--status-crit)]">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{errorBanner}</span>
              </div>
            )}
            <div ref={scrollEndRef} />
          </div>
        )}
      </div>

      {/* Add Object Popover */}
      {showObjectPicker && (
        <div
          className="mx-3 mb-2 flex max-h-60 flex-col overflow-hidden rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface)]"
          style={{ boxShadow: 'var(--shadow-popover)' }}
        >
          <div className="flex items-center gap-1.5 border-b border-[var(--border-subtle)] px-2.5 py-1.5">
            <Search className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            <input
              type="text"
              autoFocus
              value={objectQuery}
              onChange={(e) => setObjectQuery(e.target.value)}
              placeholder="Filter devices, agents, or reports..."
              className="w-full bg-transparent text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setShowObjectPicker(false)}
              className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="overflow-y-auto p-1.5 text-[12px]">
            {objectsLoading ? (
              <div className="py-4 text-center text-[var(--text-muted)]">Loading objects...</div>
            ) : groupedObjects.devices.length === 0 &&
              groupedObjects.endpoints.length === 0 &&
              groupedObjects.reports.length === 0 ? (
              <div className="py-4 text-center text-[var(--text-muted)]">No matching objects found.</div>
            ) : (
              <>
                {groupedObjects.devices.length > 0 && (
                  <div className="mb-1">
                    <div className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                      Network Devices
                    </div>
                    {groupedObjects.devices.map((obj) => (
                      <button
                        key={`${obj.kind}:${obj.id}`}
                        type="button"
                        onClick={() => handleAttachObject(obj)}
                        className="flex w-full items-center gap-2 rounded-[3px] px-2 py-1 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      >
                        <ObjectKindIcon kind={obj.kind} />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[var(--text-primary)]">{obj.label}</div>
                          {obj.subtitle && (
                            <div className="truncate text-[10.5px] text-[var(--text-muted)]">
                              {obj.subtitle}
                            </div>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
                {groupedObjects.endpoints.length > 0 && (
                  <div className="mb-1">
                    <div className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                      Endpoint Agents
                    </div>
                    {groupedObjects.endpoints.map((obj) => (
                      <button
                        key={`${obj.kind}:${obj.id}`}
                        type="button"
                        onClick={() => handleAttachObject(obj)}
                        className="flex w-full items-center gap-2 rounded-[3px] px-2 py-1 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      >
                        <ObjectKindIcon kind={obj.kind} />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[var(--text-primary)]">{obj.label}</div>
                          {obj.subtitle && (
                            <div className="truncate text-[10.5px] text-[var(--text-muted)]">
                              {obj.subtitle}
                            </div>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
                {groupedObjects.reports.length > 0 && (
                  <div>
                    <div className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                      AI Reports
                    </div>
                    {groupedObjects.reports.map((obj) => (
                      <button
                        key={`${obj.kind}:${obj.id}`}
                        type="button"
                        onClick={() => handleAttachObject(obj)}
                        className="flex w-full items-center gap-2 rounded-[3px] px-2 py-1 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      >
                        <ObjectKindIcon kind={obj.kind} />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[var(--text-primary)]">{obj.label}</div>
                          {obj.subtitle && (
                            <div className="truncate text-[10.5px] text-[var(--text-muted)]">
                              {obj.subtitle}
                            </div>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Composer */}
      <div className="shrink-0 px-3 pb-2">
        <div className="rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-input)] px-3 py-2 focus-within:border-[var(--accent)]">
          {attachedObjects.length > 0 && (
            <div className="mb-1.5 flex flex-wrap gap-1">
              {attachedObjects.map((obj) => (
                <span
                  key={`${obj.kind}:${obj.id}`}
                  className="inline-flex items-center gap-1 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-1.5 py-0.5 text-[11px] text-[var(--text-primary)]"
                >
                  <ObjectKindIcon kind={obj.kind} />
                  <span className="max-w-44 truncate">{obj.label}</span>
                  <button
                    type="button"
                    onClick={() => handleRemoveObject(obj.kind, obj.id)}
                    aria-label={`Remove ${obj.label}`}
                    className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="flex items-end gap-2">
            <textarea
              ref={textareaRef}
              rows={2}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              disabled={!chatConfig.llm_configured || isStreaming}
              placeholder={
                chatConfig.llm_configured
                  ? 'Ask me about your firewall, devices, or alerts...'
                  : 'Configure an LLM in Settings to enable queries...'
              }
              className="max-h-28 w-full resize-none bg-transparent text-[12.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none disabled:opacity-50"
            />
            {isStreaming ? (
              <button
                type="button"
                onClick={handleStopStreaming}
                title="Stop generation"
                aria-label="Stop generation"
                className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--status-crit)] text-white hover:opacity-90 cursor-pointer"
              >
                <Square className="h-3 w-3 fill-current" />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void sendMessage()}
                disabled={!input.trim() || !chatConfig.llm_configured}
                title="Send message"
                aria-label="Send message"
                className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <ArrowUp className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <div className="mt-1.5 flex items-center justify-between border-t border-[var(--border-subtle)]/60 pt-1.5">
            <button
              type="button"
              onClick={() => setShowObjectPicker((v) => !v)}
              disabled={isStreaming}
              className="inline-flex items-center gap-1 rounded-[3px] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3 w-3" />
              <span>Add object</span>
            </button>
            <div className="flex items-center gap-1.5 text-[10.5px] text-[var(--text-muted)]">
              <span
                className={`h-2 w-2 rounded-full ${
                  chatConfig.llm_configured ? 'bg-[var(--status-ok)]' : 'bg-[var(--status-warn)]'
                }`}
              />
              <span>{chatConfig.llm_configured ? 'Ready' : 'Unconfigured'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="shrink-0 pb-2 text-center text-[10.5px] text-[var(--text-muted)]">
        Read-only assistant — changes nothing. Verify critical security findings.
      </div>

      <PrivacyAuditPayloadModal
        auditId={auditModalId}
        onClose={() => setAuditModalId(null)}
      />
    </section>
  )
}
