import * as DialogPrimitive from '@radix-ui/react-dialog'
import * as SelectPrimitive from '@radix-ui/react-select'
import * as SwitchPrimitive from '@radix-ui/react-switch'
import { Check, ChevronDown, Copy, X } from 'lucide-react'
import {
  Children,
  Fragment,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ChangeEvent,
  type InputHTMLAttributes,
  type OptionHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
} from 'react'
import { HelpPopover, NavTooltip } from '@/components/ui/HelpTooltip'
import { type HelpTopicId } from '@/lib/helpContent'

export { HelpPopover, NavTooltip }

export function Button({
  variant = 'secondary',
  size = 'md',
  className = '',
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  size?: 'sm' | 'md'
}) {
  const base =
    'inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-[3px] font-medium transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] [&>svg]:shrink-0'
  const sizes = {
    sm: 'h-7 px-2.5 text-[12px]',
    md: 'h-8 px-3.5 text-[13px]',
  }
  const variants = {
    primary:
      'bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] border border-transparent',
    secondary:
      'bg-[var(--bg-surface-alt)] text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] border border-[var(--border-strong)]',
    ghost:
      'bg-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] border border-transparent',
    danger:
      'bg-[var(--status-crit-soft)] text-[var(--status-crit)] hover:opacity-90 border border-[var(--status-crit)]/40',
  }
  return (
    <button className={`${base} ${sizes[size]} ${variants[variant]} ${className}`} {...props}>
      {children}
    </button>
  )
}

export function Input({
  className = '',
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  const hasExplicitWidth = /(?:^|\s)(?:[a-z0-9-]+:)*w-/.test(className)
  return (
    <input
      className={`h-8 ${hasExplicitWidth ? '' : 'w-full '}rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-input)] px-2.5 text-[13px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none disabled:opacity-50 ${className}`}
      {...props}
    />
  )
}

const SUPPORTS_BASE_SELECT =
  typeof CSS !== 'undefined' &&
  typeof CSS.supports === 'function' &&
  CSS.supports('appearance', 'base-select')

const EMPTY_SELECT_SENTINEL = '__xsm_empty__'

interface ExtractedSelectOption {
  value: string
  label: ReactNode
  disabled?: boolean
}

function extractSelectOptions(children: ReactNode): ExtractedSelectOption[] {
  const options: ExtractedSelectOption[] = []
  Children.forEach(children, (child) => {
    if (!isValidElement(child)) return
    if (child.type === Fragment) {
      const fragmentProps = child.props as { children?: ReactNode }
      options.push(...extractSelectOptions(fragmentProps.children))
      return
    }
    if (child.type === 'option') {
      const optProps = child.props as OptionHTMLAttributes<HTMLOptionElement>
      const rawVal =
        optProps.value !== undefined ? String(optProps.value) : String(optProps.children ?? '')
      options.push({
        value: rawVal === '' ? EMPTY_SELECT_SENTINEL : rawVal,
        label: optProps.children,
        disabled: optProps.disabled,
      })
    }
  })
  return options
}

export function Select({
  className = '',
  children,
  value,
  onChange,
  id,
  name,
  disabled,
  required,
  'aria-label': ariaLabel,
  'aria-labelledby': ariaLabelledBy,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement>) {
  if (SUPPORTS_BASE_SELECT) {
    return (
      <select
        id={id}
        name={name}
        value={value}
        onChange={onChange}
        disabled={disabled}
        required={required}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        className={`xsm-select ${className}`.trim()}
        {...props}
      >
        {children}
      </select>
    )
  }

  const options = extractSelectOptions(children)
  const stringValue = value !== undefined && value !== null ? String(value) : undefined
  const radixValue =
    stringValue === undefined ? undefined : stringValue === '' ? EMPTY_SELECT_SENTINEL : stringValue

  return (
    <SelectPrimitive.Root
      value={radixValue}
      name={name}
      disabled={disabled}
      required={required}
      onValueChange={(next) => {
        const normalized = next === EMPTY_SELECT_SENTINEL ? '' : next
        onChange?.({
          target: { value: normalized, name: name ?? '' },
          currentTarget: { value: normalized, name: name ?? '' },
        } as unknown as ChangeEvent<HTMLSelectElement>)
      }}
    >
      <SelectPrimitive.Trigger
        id={id}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        className={`inline-flex h-8 min-w-0 max-w-full items-center justify-between gap-2 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-input)] px-2.5 text-[13px] text-[var(--text-primary)] whitespace-nowrap cursor-pointer transition-colors hover:border-[var(--text-muted)] hover:bg-[var(--bg-surface-alt)] focus:border-[var(--accent)] focus:outline-none data-[state=open]:border-[var(--accent)] data-[state=open]:ring-1 data-[state=open]:ring-[var(--accent)] disabled:opacity-50 disabled:cursor-not-allowed ${className}`}
      >
        <span className="truncate">
          <SelectPrimitive.Value />
        </span>
        <SelectPrimitive.Icon asChild>
          <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" aria-hidden="true" />
        </SelectPrimitive.Icon>
      </SelectPrimitive.Trigger>
      <SelectPrimitive.Portal>
        <SelectPrimitive.Content
          position="popper"
          sideOffset={4}
          className="z-[70] max-h-72 min-w-[var(--radix-select-trigger-width)] overflow-hidden rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 text-[13px] text-[var(--text-primary)] shadow-[var(--shadow-popover)]"
        >
          <SelectPrimitive.Viewport className="max-h-72 overflow-y-auto">
            {options.map((opt) => (
              <SelectPrimitive.Item
                key={opt.value}
                value={opt.value}
                disabled={opt.disabled}
                className="relative flex w-full cursor-pointer select-none items-center justify-between gap-2 rounded-[3px] px-2 py-1.5 text-[13px] text-[var(--text-primary)] outline-none data-[highlighted]:bg-[var(--bg-surface-hover)] data-[state=checked]:bg-[var(--accent-soft)] data-[state=checked]:font-medium data-[disabled]:pointer-events-none data-[disabled]:opacity-45"
              >
                <SelectPrimitive.ItemText>{opt.label}</SelectPrimitive.ItemText>
                <SelectPrimitive.ItemIndicator className="ml-auto inline-flex shrink-0 items-center text-[var(--accent)]">
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                </SelectPrimitive.ItemIndicator>
              </SelectPrimitive.Item>
            ))}
          </SelectPrimitive.Viewport>
        </SelectPrimitive.Content>
      </SelectPrimitive.Portal>
    </SelectPrimitive.Root>
  )
}

export function Switch({
  checked,
  onCheckedChange,
  disabled,
  id,
  'aria-label': ariaLabel,
}: {
  checked: boolean
  onCheckedChange: (checked: boolean) => void
  disabled?: boolean
  id?: string
  'aria-label'?: string
}) {
  return (
    <SwitchPrimitive.Root
      id={id}
      aria-label={ariaLabel}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent bg-[var(--border-strong)] transition-colors data-[state=checked]:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
    >
      <SwitchPrimitive.Thumb className="pointer-events-none block h-3.5 w-3.5 translate-x-0.5 rounded-full bg-white transition-transform data-[state=checked]:translate-x-[18px]" />
    </SwitchPrimitive.Root>
  )
}

export function Badge({
  tone = 'neutral',
  children,
  className = '',
}: {
  tone?: 'neutral' | 'ok' | 'warn' | 'crit' | 'info'
  children: ReactNode
  className?: string
}) {
  const styles = {
    neutral: 'bg-[var(--bg-surface-alt)] text-[var(--text-secondary)] border-[var(--border-subtle)]',
    ok: 'bg-[var(--status-ok-soft)] text-[var(--status-ok)] border-[var(--status-ok)]/30',
    warn: 'bg-[var(--status-warn-soft)] text-[var(--status-warn)] border-[var(--status-warn)]/30',
    crit: 'bg-[var(--status-crit-soft)] text-[var(--status-crit)] border-[var(--status-crit)]/30',
    info: 'bg-[var(--status-info-soft)] text-[var(--status-info)] border-[var(--status-info)]/30',
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[3px] border px-2 py-0.5 text-[11.5px] font-medium ${styles[tone]} ${className}`}
    >
      {children}
    </span>
  )
}

export function StatusDot({ status }: { status: string }) {
  const norm = status.toLowerCase()
  let color = 'bg-[var(--text-muted)]'
  if (norm === 'running' || norm === 'ok' || norm === 'completed') {
    color = 'bg-[var(--status-ok)]'
  } else if (norm === 'standby' || norm === 'waiting_setup' || norm === 'pending' || norm === 'starting') {
    color = 'bg-[var(--accent)]'
  } else if (norm === 'degraded' || norm === 'stale' || norm === 'warning') {
    color = 'bg-[var(--status-warn)]'
  } else if (norm === 'offline' || norm === 'failed' || norm === 'critical') {
    color = 'bg-[var(--status-crit)]'
  }
  return <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${color}`} />
}

export function Card({
  children,
  className = '',
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={`rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] ${className}`}
    >
      {children}
    </div>
  )
}

export function TabsBar({
  tabs,
  activeId,
  onSelect,
}: {
  tabs: Array<{ id: string; label: string }>
  activeId: string
  onSelect: (id: string) => void
}) {
  return (
    <div
      role="tablist"
      className="flex items-center gap-6 border-b border-[var(--border-subtle)] px-6 pt-1"
    >
      {tabs.map((tab) => {
        const active = tab.id === activeId
        return (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onSelect(tab.id)}
            className={`relative pb-2.5 pt-2 text-[13px] font-medium transition-colors cursor-pointer ${
              active
                ? 'text-[var(--text-primary)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            {tab.label}
            {active && (
              <span className="absolute inset-x-0 bottom-0 h-[2px] bg-[var(--accent)]" />
            )}
          </button>
        )
      })}
    </div>
  )
}

export function KeyValueTable({
  children,
  className = '',
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={`overflow-hidden rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)] ${className}`}
    >
      {children}
    </div>
  )
}

export function KeyValueRow({
  label,
  hint,
  helpTopic,
  children,
  action,
}: {
  label: string
  hint?: string
  helpTopic?: HelpTopicId
  children: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="grid grid-cols-1 gap-2 px-4 py-2.5 sm:grid-cols-[240px_1fr] sm:items-center hover:bg-[var(--bg-surface-hover)]/40">
      <div>
        <div className="flex items-center gap-1.5 text-[13px] font-medium text-[var(--text-secondary)]">
          <span>{label}</span>
          {helpTopic && <HelpPopover topic={helpTopic} />}
        </div>
        {hint && <div className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">{hint}</div>}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 flex-1 text-[13px] text-[var(--text-primary)]">{children}</div>
        {action && <div className="shrink-0">{action}</div>}
      </div>
    </div>
  )
}

export function DataTableWrapper({
  label,
  children,
  className = '',
}: {
  label: string
  children: ReactNode
  className?: string
}) {
  return (
    <div
      tabIndex={0}
      role="region"
      aria-label={label}
      className={`table-scroll-region rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] ${className}`}
    >
      {children}
    </div>
  )
}

export function ModalDialog({
  open,
  onOpenChange,
  title,
  description,
  size = 'md',
  children,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  size?: 'md' | 'lg'
  children: ReactNode
}) {
  const widthCls = size === 'lg' ? 'w-[min(95vw,600px)]' : 'w-[min(94vw,460px)]'
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/60 backdrop-blur-[1px]" />
        <DialogPrimitive.Content
          className={`fixed left-1/2 top-1/2 z-50 ${widthCls} max-h-[90vh] overflow-y-auto -translate-x-1/2 -translate-y-1/2 rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-5 text-[var(--text-primary)] shadow-xl focus:outline-none`}
        >
          <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-3">
            <div>
              <DialogPrimitive.Title className="text-[15px] font-semibold">
                {title}
              </DialogPrimitive.Title>
              {description && (
                <DialogPrimitive.Description className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
                  {description}
                </DialogPrimitive.Description>
              )}
            </div>
            <DialogPrimitive.Close asChild>
              <button
                type="button"
                aria-label="Close dialog"
                className="rounded-[3px] p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </DialogPrimitive.Close>
          </div>
          <div className="mt-4">{children}</div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

interface ToastItem {
  id: number
  tone: 'ok' | 'error' | 'info'
  message: string
}

const ToastContext = createContext<{
  pushToast: (message: string, tone?: 'ok' | 'error' | 'info') => void
} | null>(null)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([])

  const pushToast = useCallback((message: string, tone: 'ok' | 'error' | 'info' = 'info') => {
    const id = Date.now() + Math.floor(Math.random() * 1000)
    setToasts((prev) => [...prev, { id, tone, message }])
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id))
    }, 4500)
  }, [])

  const value = useMemo(() => ({ pushToast }), [pushToast])

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed bottom-4 right-4 z-[60] flex max-w-sm flex-col gap-2"
      >
        {toasts.map((t) => {
          const border =
            t.tone === 'ok'
              ? 'border-[var(--status-ok)]'
              : t.tone === 'error'
                ? 'border-[var(--status-crit)]'
                : 'border-[var(--accent)]'
          return (
            <div
              key={t.id}
              className={`pointer-events-auto rounded-[4px] border-l-4 ${border} border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-[12.5px] text-[var(--text-primary)] shadow-lg`}
            >
              {t.message}
            </div>
          )
        })}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast() {
  const ctx = useContext(ToastContext)
  if (!ctx) throw new Error('useToast must be used within ToastProvider')
  return ctx
}

let lastCopyAnnouncement = ''

function legacyCopyText(text: string): boolean {
  const previousFocus = document.activeElement as HTMLElement | null
  const field = document.createElement('textarea')
  field.value = text
  field.setAttribute('readonly', '')
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0'
  document.body.append(field)
  field.select()
  try {
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    field.remove()
    previousFocus?.focus({ preventScroll: true })
  }
}

export function CopyButton({
  value,
  label = 'Copy value',
  className = '',
}: {
  value: string
  label?: string
  className?: string
}) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle')
  const [announcement, setAnnouncement] = useState('')
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    }
  }, [])

  const handleCopy = async () => {
    if (!value) return
    let ok = false
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value)
        ok = true
      } else {
        ok = legacyCopyText(value)
      }
    } catch {
      ok = legacyCopyText(value)
    }

    if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    let msg = ok ? 'Copied' : 'Copy failed'
    if (msg === lastCopyAnnouncement) msg += '\u00A0'
    lastCopyAnnouncement = msg

    setStatus(ok ? 'copied' : 'failed')
    setAnnouncement(msg)
    timerRef.current = window.setTimeout(() => {
      setStatus('idle')
      setAnnouncement('')
    }, 2000)
  }

  return (
    <span className={`relative inline-flex items-center gap-1.5 ${className}`}>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={label}
        title={label}
        data-copied={status === 'copied' ? '' : undefined}
        data-failed={status === 'failed' ? '' : undefined}
        className="inline-flex min-h-6 min-w-6 items-center justify-center gap-1 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface-alt)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
      >
        {status === 'copied' ? (
          <Check className="h-3.5 w-3.5 text-[var(--status-ok)]" aria-hidden="true" />
        ) : (
          <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" aria-hidden="true" />
        )}
        <span>{status === 'copied' ? 'Copied' : status === 'failed' ? 'Failed' : 'Copy'}</span>
      </button>
      <span
        role="status"
        className="sr-only"
      >
        {announcement}
      </span>
    </span>
  )
}
