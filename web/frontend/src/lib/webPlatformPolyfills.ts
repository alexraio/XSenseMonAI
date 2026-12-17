let initialized = false

/**
 * Conditionally load web platform polyfills only when native browser APIs are missing.
 * Also normalizes `popover="hint"` to `"auto"` on toggletip/tooltip fallback where unsupported.
 */
export function initWebPlatformPolyfills(): void {
  if (initialized || typeof window === 'undefined' || typeof document === 'undefined') {
    return
  }
  initialized = true

  const hasNativePopover =
    typeof HTMLElement !== 'undefined' && Object.hasOwn(HTMLElement.prototype, 'popover')

  if (!hasNativePopover) {
    void import('@oddbird/popover-polyfill')
  }

  if (
    typeof HTMLButtonElement !== 'undefined' &&
    !('commandForElement' in HTMLButtonElement.prototype)
  ) {
    void import('invokers-polyfill')
  }

  if (
    typeof HTMLButtonElement !== 'undefined' &&
    !('interestForElement' in HTMLButtonElement.prototype)
  ) {
    void import('interestfor')
  }

  if (
    typeof CSS !== 'undefined' &&
    typeof CSS.supports === 'function' &&
    !CSS.supports('anchor-name: --a')
  ) {
    void import('@oddbird/css-anchor-positioning')
  }

  // Fallback for browsers with native popover="auto" but without popover="hint" (e.g. Safari):
  // downgrade hint popovers to "auto" on beforetoggle so Escape/light-dismiss work.
  if (hasNativePopover) {
    const probe = document.createElement('div')
    probe.setAttribute('popover', 'hint')
    if (probe.popover !== 'hint') {
      document.addEventListener(
        'beforetoggle',
        (event) => {
          const target = event.target
          if (!(target instanceof HTMLElement)) return
          const nextState = (event as Event & { newState?: string }).newState
          if (nextState === 'open' && target.getAttribute('popover') === 'hint') {
            target.popover = 'auto'
          }
        },
        true,
      )
    }
  }
}
