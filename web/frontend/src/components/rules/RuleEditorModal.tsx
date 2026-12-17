import { AlertTriangle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Button, Input, ModalDialog, Select, Switch } from '@/components/ui/Primitives'

export type RuleKind = 'flow' | 'endpoint' | 'fritzbox'
export type RuleEditorMode = 'create' | 'review' | 'edit'

function toCsvList(val: unknown): string {
  if (Array.isArray(val)) return val.map((v) => String(v)).join(',')
  if (typeof val === 'string') return val
  return ''
}

function parseCsvList(raw: string): string[] {
  return raw
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
}

export function RuleEditorModal({
  open,
  onOpenChange,
  ruleType,
  mode,
  initialRule,
  broadWarning,
  isSaving,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  ruleType: RuleKind
  mode: RuleEditorMode
  initialRule?: Record<string, unknown> | null
  broadWarning?: string
  isSaving?: boolean
  onSave: (payload: Record<string, unknown>) => void
}) {
  const [enabled, setEnabled] = useState(true)

  // Flow fields
  const [flowFields, setFlowFields] = useState({
    src_host: '*',
    src_mac: '*',
    src_ip: '*',
    src_ports: '',
    dst_host: '*',
    dst_ip: '*',
    ports: '',
    proto: '*',
    sub_types: '',
    description: '',
  })

  // Endpoint fields
  const [epFields, setEpFields] = useState({
    host: '*',
    category: 'persistence',
    sub_type: '*',
    process_name: '*',
    binary_path: '*',
    persistence_path: '*',
    user: '*',
    description: '',
  })

  // FRITZ!Box fields
  const [fbFields, setFbFields] = useState({
    category: 'device',
    sub_type: '*',
    hostname: '*',
    mac: '*',
    ip: '*',
    dst_ip: '*',
    port: '*',
    proto: '*',
    mapping_description: '*',
    raw_log_pattern: '*',
    time_window_utc: '',
    description: '',
  })

  useEffect(() => {
    if (!open) return
    const src = initialRule || {}
    setEnabled(src.enabled !== false)

    if (ruleType === 'flow') {
      setFlowFields({
        src_host: String(src.src_host || '*'),
        src_mac: String(src.src_mac || '*'),
        src_ip: String(src.src_ip || '*'),
        src_ports: toCsvList(src.src_ports),
        dst_host: String(src.dst_host || '*'),
        dst_ip: String(src.dst_ip || '*'),
        ports: toCsvList(src.ports),
        proto: String(src.proto || '*'),
        sub_types: toCsvList(src.sub_types),
        description: String(src.description || ''),
      })
    } else if (ruleType === 'endpoint') {
      setEpFields({
        host: String(src.host || '*'),
        category: String(src.category || 'persistence'),
        sub_type: String(src.sub_type || '*'),
        process_name: String(src.process_name || '*'),
        binary_path: String(src.binary_path || '*'),
        persistence_path: String(src.persistence_path || '*'),
        user: String(src.user || '*'),
        description: String(src.description || ''),
      })
    } else {
      setFbFields({
        category: String(src.category || 'device'),
        sub_type: String(src.sub_type || '*'),
        hostname: String(src.hostname || '*'),
        mac: String(src.mac || '*'),
        ip: String(src.ip || '*'),
        dst_ip: String(src.dst_ip || '*'),
        port: String(src.port || '*'),
        proto: String(src.proto || '*'),
        mapping_description: String(src.mapping_description || '*'),
        raw_log_pattern: String(src.raw_log_pattern || '*'),
        time_window_utc: String(src.time_window_utc || ''),
        description: String(src.description || ''),
      })
    }
  }, [open, ruleType, initialRule])

  const titlePrefix =
    mode === 'edit' ? 'Edit' : mode === 'review' ? 'Review & Adjust' : 'Add'
  const kindLabel =
    ruleType === 'flow'
      ? 'Known Flow Rule'
      : ruleType === 'endpoint'
        ? 'Endpoint Rule'
        : 'FRITZ!Box Rule'
  const subtitle =
    mode === 'review'
      ? 'Verify selectors, narrow wildcards if needed, and decide whether to activate immediately or save as a disabled draft.'
      : ruleType === 'flow'
        ? 'Prefer Hostname or MAC over dynamic IP so rules survive DHCP renewals.'
        : ruleType === 'endpoint'
          ? 'Suppress expected persistence, socket, or authentication activity on endpoint hosts.'
          : 'Suppress expected FRITZ!Box device, exposure, or scheduled WAN events.'

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (ruleType === 'flow') {
      onSave({
        enabled,
        src_host: flowFields.src_host.trim() || '*',
        src_mac: flowFields.src_mac.trim() || '*',
        src_ip: flowFields.src_ip.trim() || '*',
        src_ports: parseCsvList(flowFields.src_ports),
        dst_host: flowFields.dst_host.trim() || '*',
        dst_ip: flowFields.dst_ip.trim() || '*',
        ports: parseCsvList(flowFields.ports),
        proto: flowFields.proto.trim() || '*',
        sub_types: parseCsvList(flowFields.sub_types),
        description: flowFields.description.trim(),
      })
      return
    }
    if (ruleType === 'endpoint') {
      onSave({
        enabled,
        host: epFields.host.trim() || '*',
        category: epFields.category.trim() || '*',
        sub_type: epFields.sub_type.trim() || '*',
        process_name: epFields.process_name.trim() || '*',
        binary_path: epFields.binary_path.trim() || '*',
        persistence_path: epFields.persistence_path.trim() || '*',
        user: epFields.user.trim() || '*',
        description: epFields.description.trim(),
      })
      return
    }
    onSave({
      enabled,
      category: fbFields.category.trim() || '*',
      sub_type: fbFields.sub_type.trim() || '*',
      hostname: fbFields.hostname.trim() || '*',
      mac: fbFields.mac.trim() || '*',
      ip: fbFields.ip.trim() || '*',
      dst_ip: fbFields.dst_ip.trim() || '*',
      port: fbFields.port.trim() || '*',
      proto: fbFields.proto.trim() || '*',
      mapping_description: fbFields.mapping_description.trim() || '*',
      raw_log_pattern: fbFields.raw_log_pattern.trim() || '*',
      time_window_utc: fbFields.time_window_utc.trim(),
      description: fbFields.description.trim(),
    })
  }

  return (
    <ModalDialog
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      title={`${titlePrefix} ${kindLabel}`}
      description={subtitle}
    >
      <form className="space-y-3" onSubmit={handleSubmit}>
        {broadWarning && (
          <div className="flex items-start gap-2 rounded-[3px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn)]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{broadWarning}</span>
          </div>
        )}

        {ruleType === 'flow' && (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Source Hostname
                </label>
                <Input
                  value={flowFields.src_host}
                  onChange={(e) => setFlowFields((f) => ({ ...f, src_host: e.target.value }))}
                  placeholder="workstation-1 or *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Source MAC
                </label>
                <Input
                  value={flowFields.src_mac}
                  onChange={(e) => setFlowFields((f) => ({ ...f, src_mac: e.target.value }))}
                  placeholder="00:00:5e:00:53:10 or *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Source IP / CIDR
                </label>
                <Input
                  value={flowFields.src_ip}
                  onChange={(e) => setFlowFields((f) => ({ ...f, src_ip: e.target.value }))}
                  placeholder="192.168.1.50 or *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Source Ports (optional)
                </label>
                <Input
                  value={flowFields.src_ports}
                  onChange={(e) => setFlowFields((f) => ({ ...f, src_ports: e.target.value }))}
                  placeholder="6881 or leave empty"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Destination Hostname
                </label>
                <Input
                  value={flowFields.dst_host}
                  onChange={(e) => setFlowFields((f) => ({ ...f, dst_host: e.target.value }))}
                  placeholder="nas or *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Destination IP / CIDR
                </label>
                <Input
                  value={flowFields.dst_ip}
                  onChange={(e) => setFlowFields((f) => ({ ...f, dst_ip: e.target.value }))}
                  placeholder="198.51.100.10 or *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Destination Ports (comma-separated)
                </label>
                <Input
                  value={flowFields.ports}
                  onChange={(e) => setFlowFields((f) => ({ ...f, ports: e.target.value }))}
                  placeholder="8080,8443 or empty for *"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Protocol
                </label>
                <Select
                  value={flowFields.proto}
                  onChange={(e) => setFlowFields((f) => ({ ...f, proto: e.target.value }))}
                >
                  <option value="*">Any (*)</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="icmp">ICMP</option>
                </Select>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Sub-Types (optional comma-separated)
              </label>
              <Input
                value={flowFields.sub_types}
                onChange={(e) => setFlowFields((f) => ({ ...f, sub_types: e.target.value }))}
                placeholder="outbound_blocked,outbound_uncommon_port"
              />
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Description
              </label>
              <Input
                value={flowFields.description}
                onChange={(e) => setFlowFields((f) => ({ ...f, description: e.target.value }))}
                placeholder="Authorized telemetry or backup flow"
                required
              />
            </div>
          </>
        )}

        {ruleType === 'endpoint' && (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Host (glob or *)
                </label>
                <Input
                  value={epFields.host}
                  onChange={(e) => setEpFields((f) => ({ ...f, host: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Category
                </label>
                <Select
                  value={epFields.category}
                  onChange={(e) => setEpFields((f) => ({ ...f, category: e.target.value }))}
                >
                  <option value="persistence">persistence</option>
                  <option value="network_socket">network_socket</option>
                  <option value="auth">auth</option>
                  <option value="system">system</option>
                  <option value="*">Any (*)</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Sub-Type
                </label>
                <Input
                  value={epFields.sub_type}
                  onChange={(e) => setEpFields((f) => ({ ...f, sub_type: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  User
                </label>
                <Input
                  value={epFields.user}
                  onChange={(e) => setEpFields((f) => ({ ...f, user: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Process Name
                </label>
                <Input
                  value={epFields.process_name}
                  onChange={(e) => setEpFields((f) => ({ ...f, process_name: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Binary Path
                </label>
                <Input
                  value={epFields.binary_path}
                  onChange={(e) => setEpFields((f) => ({ ...f, binary_path: e.target.value }))}
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Persistence Path
              </label>
              <Input
                value={epFields.persistence_path}
                onChange={(e) => setEpFields((f) => ({ ...f, persistence_path: e.target.value }))}
              />
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Description
              </label>
              <Input
                value={epFields.description}
                onChange={(e) => setEpFields((f) => ({ ...f, description: e.target.value }))}
                placeholder="Authorized LaunchDaemon / updater"
                required
              />
            </div>
          </>
        )}

        {ruleType === 'fritzbox' && (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Category
                </label>
                <Select
                  value={fbFields.category}
                  onChange={(e) => setFbFields((f) => ({ ...f, category: e.target.value }))}
                >
                  <option value="device">device</option>
                  <option value="exposure">exposure</option>
                  <option value="wan">wan</option>
                  <option value="auth">auth</option>
                  <option value="traffic">traffic</option>
                  <option value="system">system</option>
                  <option value="*">Any (*)</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Sub-Type
                </label>
                <Input
                  value={fbFields.sub_type}
                  onChange={(e) => setFbFields((f) => ({ ...f, sub_type: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Hostname
                </label>
                <Input
                  value={fbFields.hostname}
                  onChange={(e) => setFbFields((f) => ({ ...f, hostname: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  MAC Address
                </label>
                <Input
                  value={fbFields.mac}
                  onChange={(e) => setFbFields((f) => ({ ...f, mac: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Source / Device IP
                </label>
                <Input
                  value={fbFields.ip}
                  onChange={(e) => setFbFields((f) => ({ ...f, ip: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Destination IP
                </label>
                <Input
                  value={fbFields.dst_ip}
                  onChange={(e) => setFbFields((f) => ({ ...f, dst_ip: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Port
                </label>
                <Input
                  value={fbFields.port}
                  onChange={(e) => setFbFields((f) => ({ ...f, port: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  Protocol
                </label>
                <Input
                  value={fbFields.proto}
                  onChange={(e) => setFbFields((f) => ({ ...f, proto: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  UTC Time Window (optional)
                </label>
                <Input
                  value={fbFields.time_window_utc}
                  onChange={(e) => setFbFields((f) => ({ ...f, time_window_utc: e.target.value }))}
                  placeholder="02:00-04:00"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Mapping Description Pattern
              </label>
              <Input
                value={fbFields.mapping_description}
                onChange={(e) =>
                  setFbFields((f) => ({ ...f, mapping_description: e.target.value }))
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                Description
              </label>
              <Input
                value={fbFields.description}
                onChange={(e) => setFbFields((f) => ({ ...f, description: e.target.value }))}
                placeholder="Nightly ISP reconnect or authorized host"
                required
              />
            </div>
          </>
        )}

        <div className="flex items-center justify-between rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] px-3 py-2">
          <div>
            <div className="text-[12.5px] font-medium">Active immediately (Enabled)</div>
            <div className="text-[11px] text-[var(--text-muted)]">
              Turn off to save as a disabled draft without suppressing events yet.
            </div>
          </div>
          <Switch
            checked={enabled}
            aria-label="Enable rule immediately"
            onCheckedChange={setEnabled}
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={isSaving}>
            {isSaving
              ? 'Saving...'
              : mode === 'edit'
                ? 'Save Changes'
                : mode === 'review'
                  ? 'Save Rule'
                  : 'Create Rule'}
          </Button>
        </div>
      </form>
    </ModalDialog>
  )
}
