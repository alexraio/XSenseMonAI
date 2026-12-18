import { Plus, Radar, RefreshCw } from 'lucide-react'
import { useEffect, useState } from 'react'
import {
  Badge,
  Button,
  DataTableWrapper,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  Switch,
} from '@/components/ui/Primitives'
import { type PfSenseDiscoveredInterface, type PfSenseDiscoveryResult } from '@/lib/api'
import { type OpenSecretModalFn, type SettingsFormAccess } from '@/components/settings/types'

interface RouterSettingsSectionProps {
  formAccess: SettingsFormAccess
  onOpenSecretModal: OpenSecretModalFn
  discoveredIfaces?: PfSenseDiscoveryResult
  unconfiguredCount: number
  discoveryHours: number
  onDiscoveryHoursChange: (hours: number) => void
  isScanningIfaces: boolean
  onScanNow: () => void
  isSaving: boolean
  onSavePartial: (payload: Record<string, unknown>) => void
}

export function RouterSettingsSection({
  formAccess,
  onOpenSecretModal,
  discoveredIfaces,
  unconfiguredCount,
  discoveryHours,
  onDiscoveryHoursChange,
  isScanningIfaces,
  onScanNow,
  isSaving,
  onSavePartial,
}: RouterSettingsSectionProps) {
  const { setVal, strVal, boolVal, numVal } = formAccess
  const [ifaceDrafts, setIfaceDrafts] = useState<Record<string, { label: string; cidr: string }>>({})

  useEffect(() => {
    if (!discoveredIfaces?.interfaces) return
    setIfaceDrafts((prev) => {
      const next = { ...prev }
      for (const item of discoveredIfaces.interfaces) {
        if (!next[item.interface]) {
          next[item.interface] = {
            label: item.suggested_role,
            cidr: item.suggested_cidr || '',
          }
        }
      }
      return next
    })
  }, [discoveredIfaces])

  const handleApproveDiscoveredInterface = (item: PfSenseDiscoveredInterface) => {
    const draft = ifaceDrafts[item.interface] || {
      label: item.suggested_role,
      cidr: item.suggested_cidr || '',
    }
    const cleanLabel = draft.label.trim().replace(/[,;:]/g, '_') || item.suggested_role
    const cleanCidr = draft.cidr.trim()
    const newEntry = cleanCidr
      ? `${item.interface}:${cleanLabel}:${cleanCidr}`
      : `${item.interface}:${cleanLabel}`

    const currentCtx = strVal('pfsense_interface_context')
    const entries = currentCtx
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    const alreadyPresent = entries.some(
      (e) => e.split(':')[0]?.trim().toLowerCase() === item.interface.toLowerCase(),
    )
    if (alreadyPresent) return

    const updatedCtx = [...entries, newEntry].join(',')
    setVal('pfsense_interface_context', updatedCtx)
    onSavePartial({ pfsense_interface_context: updatedCtx })
  }

  return (
    <div className="space-y-4">
      <h1 className="text-[15px] font-semibold">Router &amp; Network Topology</h1>
      <KeyValueTable>
        <KeyValueRow label="Primary Router Source">
          <Select
            value={strVal('router_source', 'pfsense')}
            onChange={(e) => setVal('router_source', e.target.value)}
            className="w-full max-w-xs"
          >
            <option value="pfsense">pfSense / OPNsense (Syslog)</option>
            <option value="fritzbox">AVM FRITZ!Box (TR-064 Standalone)</option>
          </Select>
        </KeyValueRow>

        {strVal('router_source', 'pfsense') === 'pfsense' ? (
          <>
            <KeyValueRow
              label="Upstream FRITZ!Box / Router DMZ (Double-NAT)"
              helpTopic="double_nat_dmz"
              hint="Enable when pfSense WAN sits behind an upstream ISP router/FRITZ!Box. Keeps FRITZ!Box collector in Standby."
            >
              <Switch
                checked={boolVal('pfsense_double_nat_dmz')}
                onCheckedChange={(v) => setVal('pfsense_double_nat_dmz', v)}
              />
            </KeyValueRow>
            {boolVal('pfsense_double_nat_dmz') && (
              <KeyValueRow label="DMZ / Upstream Subnet">
                <Input
                  value={strVal('pfsense_dmz_subnet')}
                  onChange={(e) => setVal('pfsense_dmz_subnet', e.target.value)}
                  placeholder="192.168.178.0/24"
                  className="max-w-xs font-mono"
                />
              </KeyValueRow>
            )}
            <KeyValueRow
              label="pfSense WAN Interfaces"
              helpTopic="wan_interfaces"
              hint="Changes trigger automatic Vector --watch-config reload."
            >
              <Input
                value={strVal('pfsense_wan_interfaces')}
                onChange={(e) => setVal('pfsense_wan_interfaces', e.target.value)}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow
              label="Interface Context (iface:Label:CIDR)"
              helpTopic="interface_context"
            >
              <Input
                value={strVal('pfsense_interface_context')}
                onChange={(e) => setVal('pfsense_interface_context', e.target.value)}
                className="font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="pfSense Gateway IPs">
              <Input
                value={strVal('pfsense_gateway_ips')}
                onChange={(e) => setVal('pfsense_gateway_ips', e.target.value)}
                className="font-mono"
              />
            </KeyValueRow>
          </>
        ) : (
          <>
            <KeyValueRow label="FRITZ!Box Host">
              <Input
                value={strVal('fritzbox_host', '192.168.178.1')}
                onChange={(e) => setVal('fritzbox_host', e.target.value)}
                className="max-w-xs font-mono"
              />
            </KeyValueRow>
            <KeyValueRow label="TR-064 Port &amp; TLS">
              <div className="flex items-center gap-3">
                <Input
                  type="number"
                  value={numVal('fritzbox_port', 49443)}
                  onChange={(e) => setVal('fritzbox_port', Number(e.target.value))}
                  className="w-28 font-mono"
                />
                <Switch
                  checked={boolVal('fritzbox_use_tls', true)}
                  onCheckedChange={(v) => setVal('fritzbox_use_tls', v)}
                />
                <span className="text-[12.5px] text-[var(--text-secondary)]">TLS</span>
              </div>
            </KeyValueRow>
            <KeyValueRow label="FRITZ!Box Username">
              <Input
                value={strVal('fritzbox_user', 'pfsensemon')}
                onChange={(e) => setVal('fritzbox_user', e.target.value)}
                className="max-w-xs"
              />
            </KeyValueRow>
            <KeyValueRow
              label="FRITZ!Box Password"
              action={
                <Button
                  size="sm"
                  onClick={() => onOpenSecretModal('fritzbox_password', 'FRITZ!Box Password')}
                >
                  Change...
                </Button>
              }
            >
              <span className="font-mono text-[var(--text-secondary)]">
                {boolVal('has_fritzbox_password') ? strVal('fritzbox_password') : 'Not set'}
              </span>
            </KeyValueRow>
            <KeyValueRow label="Poll Interval (seconds)">
              <Input
                type="number"
                min={15}
                value={numVal('fritzbox_poll_interval_seconds', 60)}
                onChange={(e) => setVal('fritzbox_poll_interval_seconds', Number(e.target.value))}
                className="w-28 font-mono tabular-nums"
              />
            </KeyValueRow>
          </>
        )}
      </KeyValueTable>

      {strVal('router_source', 'pfsense') === 'pfsense' && (
        <div className="space-y-2.5 pt-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-[14px] font-semibold">
                <Radar className="h-4 w-4 text-[var(--accent)]" />
                <span>Discovered Interfaces (Read-Only)</span>
                {unconfiguredCount > 0 && (
                  <Badge tone="warn">{unconfiguredCount} unconfigured</Badge>
                )}
              </h2>
              <p className="text-[12px] text-[var(--text-secondary)]">
                Multi-tier passive scan across Loki syslog. Review and click Add to append without overwriting existing mappings.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <div className="flex rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-0.5 text-[12px]">
                {[24, 168].map((h) => (
                  <button
                    key={h}
                    type="button"
                    onClick={() => onDiscoveryHoursChange(h)}
                    className={`rounded-[2px] px-2 py-0.5 cursor-pointer ${
                      discoveryHours === h
                        ? 'bg-[var(--accent)] text-white font-medium'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {h === 24 ? '24h' : '7d'}
                  </button>
                ))}
              </div>
              <Button
                size="sm"
                onClick={onScanNow}
                disabled={isScanningIfaces}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isScanningIfaces ? 'animate-spin' : ''}`} />
                Scan Now
              </Button>
            </div>
          </div>

          <DataTableWrapper label="Discovered pfSense interfaces">
            <table>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                  <th className="px-3 py-2 font-medium">Interface</th>
                  <th className="px-3 py-2 font-medium">Events / Hosts</th>
                  <th className="px-3 py-2 font-medium">Confidence</th>
                  <th className="px-3 py-2 font-medium">Label</th>
                  <th className="px-3 py-2 font-medium">CIDR (optional)</th>
                  <th className="px-3 py-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                {(discoveredIfaces?.interfaces || []).map((item) => {
                  const draft = ifaceDrafts[item.interface] || {
                    label: item.suggested_role,
                    cidr: item.suggested_cidr || '',
                  }
                  const conf = item.cidr_confidence || 'none'
                  const confBadge =
                    conf === 'dhcp' ? (
                      <Badge tone="ok">DHCP</Badge>
                    ) : conf === 'high' ? (
                      <Badge tone="info">Observed</Badge>
                    ) : conf === 'low' ? (
                      <Badge tone="warn">Verify CIDR</Badge>
                    ) : (
                      <Badge tone="neutral">No CIDR</Badge>
                    )
                  return (
                    <tr key={item.interface}>
                      <td className="px-3 py-2 font-mono font-medium">{item.interface}</td>
                      <td className="px-3 py-2 tabular-nums text-[var(--text-secondary)]">
                        {item.event_count} / {item.distinct_hosts ?? 0} host(s)
                      </td>
                      <td className="px-3 py-2">{confBadge}</td>
                      <td className="px-3 py-2">
                        {item.already_configured ? (
                          <span className="text-[var(--text-secondary)]">{item.suggested_role}</span>
                        ) : (
                          <Input
                            aria-label={`Label for ${item.interface}`}
                            value={draft.label}
                            onChange={(e) =>
                              setIfaceDrafts((prev) => ({
                                ...prev,
                                [item.interface]: { ...draft, label: e.target.value },
                              }))
                            }
                            className="h-7 w-28"
                          />
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {item.already_configured ? (
                          <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                            {item.suggested_cidr || '—'}
                          </span>
                        ) : (
                          <Input
                            aria-label={`CIDR for ${item.interface}`}
                            placeholder="e.g. 192.168.10.0/24"
                            value={draft.cidr}
                            onChange={(e) =>
                              setIfaceDrafts((prev) => ({
                                ...prev,
                                [item.interface]: { ...draft, cidr: e.target.value },
                              }))
                            }
                            className="h-7 w-40 font-mono"
                          />
                        )}
                      </td>
                      <td className="px-3 py-2 text-right">
                        {item.already_configured ? (
                          <Badge tone="ok">Configured</Badge>
                        ) : (
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={isSaving}
                            onClick={() => handleApproveDiscoveredInterface(item)}
                          >
                            <Plus className="h-3.5 w-3.5" />
                            Add
                          </Button>
                        )}
                      </td>
                    </tr>
                  )
                })}
                {(!discoveredIfaces || discoveredIfaces.interfaces.length === 0) && (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-[var(--text-muted)]">
                      {discoveredIfaces?.loki_ready === false
                        ? 'Loki is not ready yet.'
                        : `No pfSense interfaces observed in the last ${discoveryHours === 24 ? '24 hours' : '7 days'}.`}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </DataTableWrapper>
        </div>
      )}
    </div>
  )
}
