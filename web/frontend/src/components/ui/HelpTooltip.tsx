import { AlertTriangle, HelpCircle, X } from 'lucide-react'
import {
  cloneElement,
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type ReactElement,
} from 'react'
import { HELP_TOPICS, NAV_TOOLTIPS, type HelpTopicId, type NavTooltipId } from '@/lib/helpContent'

function toSafeToken(reactId: string): string {
  return reactId.replace(/[^a-zA-Z0-9_-]/g, '')
}

export function HelpPopover({
  topic,
  className = '',
  align = 'start',
}: {
  topic: HelpTopicId
  className?: string
  align?: 'start' | 'end'
}) {
  const entry = HELP_TOPICS[topic] as {
    title: string
    summary: string
    caution?: string
    example?: string
  }
  const safeId = toSafeToken(useId())
  const popoverId = `xsm-help-${safeId}`
  const anchorName = `--xsm-help-anchor-${safeId}`

  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const popoverRef = useRef<HTMLDivElement | null>(null)
  const [isOpen, setIsOpen] = useState(false)

  useEffect(() => {
    const el = popoverRef.current
    if (!el) return
    const handleToggle = (event: Event) => {
      const nextState = (event as Event & { newState?: string }).newState
      if (nextState === 'open' || nextState === 'closed') {
        setIsOpen(nextState === 'open')
      } else {
        setIsOpen(el.matches(':popover-open'))
      }
    }
    el.addEventListener('toggle', handleToggle)
    return () => {
      el.removeEventListener('toggle', handleToggle)
    }
  }, [])

  return (
    <span className={`inline-flex shrink-0 items-center ${className}`}>
      <button
        ref={triggerRef}
        type="button"
        aria-label={`Help: ${entry.title}`}
        aria-expanded={isOpen}
        aria-controls={popoverId}
        {...({
          commandfor: popoverId,
          command: 'toggle-popover',
        } as Record<string, string>)}
        style={{ anchorName } as CSSProperties}
        onClick={(e) => {
          e.stopPropagation()
        }}
        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-surface-hover)] hover:text-[var(--accent)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] cursor-pointer"
      >
        <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      </button>

      <div
        ref={popoverRef}
        id={popoverId}
        role="region"
        aria-label={entry.title}
        {...({ popover: 'auto' } as Record<string, string>)}
        style={{ positionAnchor: anchorName } as CSSProperties}
        onClick={(e) => e.stopPropagation()}
        className={`xsm-help-popover ${align === 'end' ? 'xsm-help-popover-end' : ''}`}
      >
        <div className="flex items-start justify-between gap-2 border-b border-[var(--border-subtle)] pb-2">
          <div className="text-[12.5px] font-semibold leading-snug text-[var(--text-primary)]">
            {entry.title}
          </div>
          <button
            type="button"
            aria-label={`Close ${entry.title}`}
            {...({
              commandfor: popoverId,
              command: 'hide-popover',
            } as Record<string, string>)}
            onClick={() => {
              window.requestAnimationFrame(() => {
                triggerRef.current?.focus()
              })
            }}
            className="shrink-0 rounded-[3px] p-0.5 text-[var(--text-muted)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)] cursor-pointer"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <p className="mt-2 text-[12px] leading-relaxed text-[var(--text-secondary)]">
          {entry.summary}
        </p>

        {entry.caution && (
          <div className="mt-2.5 flex items-start gap-2 rounded-[3px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-2.5 py-2 text-[11.5px] leading-snug text-[var(--text-primary)]">
            <AlertTriangle
              className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--status-warn)]"
              aria-hidden="true"
            />
            <div>
              <span className="font-semibold text-[var(--status-warn)]">Caution: </span>
              <span>{entry.caution}</span>
            </div>
          </div>
        )}

        {entry.example && (
          <div className="mt-2.5 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-2.5 py-1.5">
            <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
              Example
            </div>
            <code className="mt-0.5 block break-all font-mono text-[11.5px] text-[var(--text-primary)]">
              {entry.example}
            </code>
          </div>
        )}
      </div>
    </span>
  )
}

interface InteractiveTriggerProps {
  style?: CSSProperties
  'aria-describedby'?: string
  [key: string]: unknown
}

export function NavTooltip({
  text,
  topic,
  side = 'bottom',
  children,
}: {
  text?: string
  topic?: NavTooltipId
  side?: 'bottom' | 'right'
  children: ReactElement<InteractiveTriggerProps>
}) {
  const resolvedText = topic ? NAV_TOOLTIPS[topic] : (text ?? '')
  const safeId = toSafeToken(useId())
  const tooltipId = `xsm-nav-tip-${safeId}`
  const anchorName = `--xsm-nav-anchor-${safeId}`

  if (!resolvedText) {
    return children
  }

  const existingDescribedBy = children.props['aria-describedby']
  const describedBy = existingDescribedBy ? `${existingDescribedBy} ${tooltipId}` : tooltipId

  const trigger = cloneElement(children, {
    interestfor: tooltipId,
    'aria-describedby': describedBy,
    style: {
      ...(children.props.style ?? {}),
      anchorName,
    } as CSSProperties,
  })

  return (
    <>
      {trigger}
      <div
        id={tooltipId}
        role="tooltip"
        {...({ popover: 'hint' } as Record<string, string>)}
        style={{ positionAnchor: anchorName } as CSSProperties}
        className={`xsm-nav-tooltip ${side === 'right' ? 'xsm-nav-tooltip-right' : ''}`}
      >
        {resolvedText}
      </div>
    </>
  )
}
