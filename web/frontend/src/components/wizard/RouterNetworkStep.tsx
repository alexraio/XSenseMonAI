import { ArrowLeft, ArrowRight, Network, Radar } from 'lucide-react'
import { useState } from 'react'
import {
  Badge,
  Button,
  Card,
  Input,
  KeyValueRow,
  KeyValueTable,
  Switch,
  useToast,
} from '@/components/ui/Primitives'
import type {
  WizardDraft,
  WizardDraftPatch,
  WizardStatusBadge,
} from '@/components/wizard/wizardState'
import { api, ApiError, type PfSenseDiscoveryResult } from '@/lib/api'

interface RouterNetworkStepProps {
  draft: WizardDraft
  patchDraft: WizardDraftPatch
  pfsenseDiscovery: PfSenseDiscoveryResult | null
  onPfSenseDiscoveryChange: (result: PfSenseDiscoveryResult | null) => void
  fbProbeResult: WizardStatusBadge | null
  onFbProbeResultChange: (result: WizardStatusBadge | null) => void
  onBack: () => void
  onNext: () => void
}

export function RouterNetworkStep({
  draft,
  patchDraft,
  pfsenseDiscovery,
  onPfSenseDiscoveryChange,
  fbProbeResult,
  onFbProbeResultChange,
  onBack,
  onNext,
}: RouterNetworkStepProps) {
  const { pushToast } = useToast()
  const [probingPfSense, setProbingPfSense] = useState(false)
  const [probingFb, setProbingFb] = useState(false)

  const handlePfSenseDiscovery = async () => {
    setProbingPfSense(true)
    try {
      const res = await api.discoverPfSenseSyslog({
        lookback_minutes: 30,
        check_upstream_fritzbox: true,
        upstream_fritzbox_host: draft.upstreamFritzHost.trim() || '192.168.178.1',
      })
      onPfSenseDiscoveryChange(res)
      const updates: Partial<WizardDraft> = {}
      const cleanedGateway = draft.gatewayIps.trim().startsWith('192.168.65.')
        ? ''
        : draft.gatewayIps
      if (res.gateway_ips.length > 0 && !cleanedGateway) {
        updates.gatewayIps = res.gateway_ips.join(',')
      } else if (cleanedGateway !== draft.gatewayIps) {
        updates.gatewayIps = ''
      }
      if (res.suggested_wan_interfaces.length > 0) {
        const merged = Array.from(
          new Set([
            ...res.suggested_wan_interfaces,
            ...draft.wanInterfaces.split(',').map((x) => x.trim()).filter(Boolean),
          ]),
        )
        updates.wanInterfaces = merged.join(',')
      }
      if (res.suggested_interface_context && !draft.interfaceContext) {
        updates.interfaceContext = res.suggested_interface_context
      }
      if (res.double_nat_detected || res.upstream_fritzbox?.reachable) {
        updates.doubleNatDmz = true
        if (res.dmz_subnet_guess) updates.dmzSubnet = res.dmz_subnet_guess
      }
      if (Object.keys(updates).length > 0) patchDraft(updates)
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Discovery probe failed', 'error')
    } finally {
      setProbingPfSense(false)
    }
  }

  const handleFritzBoxProbe = async () => {
    setProbingFb(true)
    onFbProbeResultChange(null)
    try {
      const res = await api.probeFritzBox({
        host: draft.fbHost.trim() || '192.168.178.1',
        port: Number(draft.fbPort) || 49443,
        use_tls: draft.fbUseTls,
        username: draft.fbUser.trim(),
        password: draft.fbPassword,
      })
      onFbProbeResultChange({ ok: res.ok, message: res.message })
    } catch (err) {
      onFbProbeResultChange({
        ok: false,
        message: err instanceof ApiError ? err.message : 'FRITZ!Box probe failed',
      })
    } finally {
      setProbingFb(false)
    }
  }

  return (
    <Card className="p-5 space-y-5">
      <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-3">
        <Network className="h-4 w-4 text-[var(--accent)]" />
        <h2 className="text-[15px] font-semibold">2. Primary Router &amp; Topology</h2>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => patchDraft({ routerSource: 'pfsense' })}
          className={`rounded-[4px] border p-4 text-left transition-colors cursor-pointer ${
            draft.routerSource === 'pfsense'
              ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
              : 'border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] hover:border-[var(--border-strong)]'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[14px] font-semibold">pfSense / OPNsense</span>
            {draft.routerSource === 'pfsense' && <Badge tone="info">Selected</Badge>}
          </div>
          <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
            3-Tier firewall syslog monitoring via UDP 5140. Supports direct WAN or Double-NAT behind an upstream ISP router / FRITZ!Box DMZ.
          </p>
        </button>

        <button
          type="button"
          onClick={() => patchDraft({ routerSource: 'fritzbox' })}
          className={`rounded-[4px] border p-4 text-left transition-colors cursor-pointer ${
            draft.routerSource === 'fritzbox'
              ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
              : 'border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] hover:border-[var(--border-strong)]'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[14px] font-semibold">AVM FRITZ!Box (Standalone)</span>
            {draft.routerSource === 'fritzbox' && <Badge tone="info">Selected</Badge>}
          </div>
          <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
            Polls TR-064 telemetry directly from a FRITZ!Box when it is your only router (no pfSense firewall).
          </p>
        </button>
      </div>

      {draft.routerSource === 'pfsense' ? (
        <div className="space-y-4">
          <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3.5 text-[12.5px]">
            <div className="font-medium text-[var(--text-primary)]">
              Configure pfSense Remote Syslog
            </div>
            <p className="mt-1 text-[var(--text-secondary)]">
              In pfSense WebGUI go to <strong>Status &rarr; System Logs &rarr; Settings</strong>, enable Remote Logging, set Server to{' '}
              <code className="font-mono text-[var(--text-primary)]">{draft.hostIp}:5140</code>, and check Firewall Events + DHCP Events.
            </p>
          </div>

          <KeyValueTable>
            <KeyValueRow
              label="Behind Upstream Router / FRITZ!Box DMZ"
              helpTopic="double_nat_dmz"
              hint="Enable when pfSense WAN has a private RFC1918 IP behind an upstream ISP router or FRITZ!Box Exposed Host."
            >
              <div className="flex items-center gap-3">
                <Switch
                  checked={draft.doubleNatDmz}
                  onCheckedChange={(v) => patchDraft({ doubleNatDmz: v })}
                  aria-label="Behind upstream router or FRITZ!Box in DMZ"
                />
                <span className="text-[12.5px] text-[var(--text-secondary)]">
                  {draft.doubleNatDmz
                    ? 'Double-NAT DMZ active (FRITZ!Box collector remains in Standby)'
                    : 'Direct public WAN'}
                </span>
              </div>
            </KeyValueRow>

            {draft.doubleNatDmz && (
              <>
                <KeyValueRow
                  label="DMZ / Upstream Subnet"
                  hint="Subnet between upstream FRITZ!Box and pfSense WAN (e.g. 192.168.178.0/24)."
                >
                  <Input
                    value={draft.dmzSubnet}
                    onChange={(e) => patchDraft({ dmzSubnet: e.target.value })}
                    placeholder="192.168.178.0/24"
                    className="max-w-xs font-mono"
                  />
                </KeyValueRow>
                <KeyValueRow label="Upstream FRITZ!Box IP (for probe)">
                  <Input
                    value={draft.upstreamFritzHost}
                    onChange={(e) => patchDraft({ upstreamFritzHost: e.target.value })}
                    placeholder="192.168.178.1"
                    className="max-w-xs font-mono"
                  />
                </KeyValueRow>
              </>
            )}

            <KeyValueRow
              label="pfSense WAN Interfaces"
              helpTopic="wan_interfaces"
              hint="Comma-separated interface names (e.g. wan,igc0,igb0,pppoe0)."
            >
              <Input
                value={draft.wanInterfaces}
                onChange={(e) => patchDraft({ wanInterfaces: e.target.value })}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow
              label="Interface Context (optional)"
              helpTopic="interface_context"
              hint="Format: iface:Label:CIDR (auto-filled by syslog discovery)."
            >
              <Input
                value={draft.interfaceContext}
                onChange={(e) => patchDraft({ interfaceContext: e.target.value })}
                placeholder="igc0:WAN:192.168.178.0/24,igc1:LAN:192.168.10.0/24"
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="pfSense Gateway IPs (optional)">
              <Input
                value={draft.gatewayIps}
                onChange={(e) => patchDraft({ gatewayIps: e.target.value })}
                placeholder="192.168.10.1"
                className="font-mono"
              />
            </KeyValueRow>
          </KeyValueTable>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <Button onClick={handlePfSenseDiscovery} disabled={probingPfSense}>
              <Radar className="h-3.5 w-3.5" />
              {probingPfSense ? 'Scanning Loki Syslog...' : 'Auto-Discover from Live Syslog'}
            </Button>
            {pfsenseDiscovery && (
              <span className="text-[12px] text-[var(--text-secondary)]">
                Seen <strong className="tabular-nums">{pfsenseDiscovery.events_seen}</strong> events across{' '}
                <strong>{pfsenseDiscovery.interfaces.length}</strong> interface(s)
              </span>
            )}
          </div>

          {pfsenseDiscovery?.docker_nat_host_ignored && pfsenseDiscovery.gateway_ips.length === 0 && (
            <div className="rounded-[4px] border border-[var(--border-strong)] bg-[var(--bg-surface-alt)] px-3.5 py-2.5 text-[12px] text-[var(--text-secondary)]">
              Syslog UDP peer IP <code className="font-mono text-[var(--text-primary)]">{pfsenseDiscovery.docker_nat_host_ignored}</code> is a Docker Desktop NAT proxy and was excluded from Gateway IPs. Leave Gateway IPs empty or enter pfSense&apos;s real LAN IP (e.g. <code className="font-mono">192.168.10.1</code>).
            </div>
          )}

          {pfsenseDiscovery?.upstream_fritzbox?.reachable && (
            <div className="rounded-[4px] border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-3.5 py-2.5 text-[12.5px]">
              {pfsenseDiscovery.upstream_fritzbox.message}
            </div>
          )}

          {pfsenseDiscovery && pfsenseDiscovery.interfaces.length > 0 && (
            <div className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 text-[12px] space-y-2">
              <div className="font-medium">Discovered Interfaces</div>
              <div className="flex flex-wrap gap-2">
                {pfsenseDiscovery.interfaces.map((iface) => (
                  <Badge
                    key={iface.interface}
                    tone={iface.double_nat_suspected ? 'warn' : 'info'}
                  >
                    <span className="font-mono">{iface.interface}</span>
                    <span>&rarr; {iface.suggested_role}</span>
                    {iface.suggested_cidr && <span className="font-mono">({iface.suggested_cidr})</span>}
                  </Badge>
                ))}
              </div>
              {pfsenseDiscovery.wan_ip_candidates && pfsenseDiscovery.wan_ip_candidates.length > 0 && (
                <div className="text-[11.5px] text-[var(--text-secondary)]">
                  Detected pfSense WAN / DMZ IP:{' '}
                  <code className="font-mono text-[var(--text-primary)]">
                    {pfsenseDiscovery.wan_ip_candidates.join(', ')}
                  </code>
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <KeyValueTable>
            <KeyValueRow label="FRITZ!Box Host / IP">
              <Input
                value={draft.fbHost}
                onChange={(e) => patchDraft({ fbHost: e.target.value })}
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="TR-064 Port &amp; TLS">
              <div className="flex items-center gap-3">
                <Input
                  value={draft.fbPort}
                  onChange={(e) => patchDraft({ fbPort: e.target.value })}
                  className="w-28 font-mono"
                />
                <Switch
                  checked={draft.fbUseTls}
                  onCheckedChange={(v) => {
                    patchDraft({ fbUseTls: v, fbPort: v ? '49443' : '49000' })
                  }}
                  aria-label="Use TLS for FRITZ!Box TR-064"
                />
                <span className="text-[12.5px] text-[var(--text-secondary)]">
                  {draft.fbUseTls ? 'TLS enabled (49443)' : 'Plain HTTP (49000)'}
                </span>
              </div>
            </KeyValueRow>
            <KeyValueRow label="FRITZ!Box Username">
              <Input
                value={draft.fbUser}
                onChange={(e) => patchDraft({ fbUser: e.target.value })}
                className="max-w-xs"
              />
            </KeyValueRow>
            <KeyValueRow label="FRITZ!Box Password">
              <Input
                type="password"
                value={draft.fbPassword}
                onChange={(e) => patchDraft({ fbPassword: e.target.value })}
                placeholder="Leave blank if already configured"
                className="max-w-xs"
              />
            </KeyValueRow>
            <KeyValueRow label="Router Identifier">
              <Input
                value={draft.fbRouterName}
                onChange={(e) => patchDraft({ fbRouterName: e.target.value })}
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
          </KeyValueTable>

          <div className="flex items-center gap-3">
            <Button onClick={handleFritzBoxProbe} disabled={probingFb}>
              <Radar className="h-3.5 w-3.5" />
              {probingFb ? 'Probing TR-064...' : 'Probe FRITZ!Box TR-064'}
            </Button>
            {fbProbeResult && (
              <Badge tone={fbProbeResult.ok ? 'ok' : 'crit'}>{fbProbeResult.message}</Badge>
            )}
          </div>
        </div>
      )}

      <div className="flex justify-between pt-2">
        <Button onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Button>
        <Button variant="primary" onClick={onNext}>
          Next: AI Engine
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </Card>
  )
}
