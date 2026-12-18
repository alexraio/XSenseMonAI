import {
  Button,
  Input,
  KeyValueRow,
  KeyValueTable,
  Select,
  Switch,
} from '@/components/ui/Primitives'
import { type SettingsFormAccess } from '@/components/settings/types'

interface DetectionSettingsSectionProps {
  formAccess: SettingsFormAccess
}

export function DetectionSettingsSection({ formAccess }: DetectionSettingsSectionProps) {
  const { setVal, strVal, boolVal, numVal } = formAccess

  return (
    <div className="space-y-4">
      <h1 className="text-[15px] font-semibold">Detection Thresholds &amp; Lifecycle</h1>
      <KeyValueTable>
        <KeyValueRow label="Monitoring Lifecycle Mode" helpTopic="monitoring_mode">
          <Select
            value={strVal('monitoring_mode', 'auto')}
            onChange={(e) => setVal('monitoring_mode', e.target.value)}
            className="w-52"
          >
            <option value="auto">auto (Onboarding &rarr; Steady)</option>
            <option value="onboarding">onboarding (Full Tier 3)</option>
            <option value="steady">steady (Quiet Mode)</option>
          </Select>
        </KeyValueRow>
        <KeyValueRow label="Analysis Interval (minutes)">
          <Input
            type="number"
            min={1}
            value={numVal('analysis_interval_minutes', 15)}
            onChange={(e) => setVal('analysis_interval_minutes', Number(e.target.value))}
            className="w-28 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow label="Onboarding Duration (hours)">
          <Input
            type="number"
            min={0}
            value={numVal('onboarding_duration_hours', 48)}
            onChange={(e) => setVal('onboarding_duration_hours', Number(e.target.value))}
            className="w-28 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow label="WAN Block Hit Threshold" helpTopic="zero_token_thresholds">
          <Input
            type="number"
            min={1}
            value={numVal('wan_block_hit_threshold', 50)}
            onChange={(e) => setVal('wan_block_hit_threshold', Number(e.target.value))}
            className="w-28 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow label="WAN Port Scan Threshold">
          <Input
            type="number"
            min={1}
            value={numVal('wan_port_scan_threshold', 8)}
            onChange={(e) => setVal('wan_port_scan_threshold', Number(e.target.value))}
            className="w-28 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow label="Alert Dedup Cooldown (minutes)" helpTopic="zero_token_thresholds">
          <Input
            type="number"
            min={0}
            value={numVal('alert_dedup_ttl_minutes', 120)}
            onChange={(e) => setVal('alert_dedup_ttl_minutes', Number(e.target.value))}
            className="w-28 font-mono tabular-nums"
          />
        </KeyValueRow>
        <KeyValueRow
          label="Whitelisted Outbound Ports"
          helpTopic="whitelisted_outbound_ports"
          hint="Comma-separated outbound destination ports (1-65535) dropped early by Vector. Triggers Vector reload."
        >
          <Input
            value={strVal('whitelist_outbound_ports')}
            onChange={(e) => setVal('whitelist_outbound_ports', e.target.value)}
            placeholder="53,80,123,443,465,587,853,993,51820,1194"
            className="font-mono"
          />
        </KeyValueRow>
        <KeyValueRow
          label="Trusted External IPs / CIDRs"
          helpTopic="trusted_external_ips"
          hint="Comma-separated external IPs or CIDRs excluded across Tier 1, Tier 2, and Tier 3."
        >
          <Input
            value={strVal('whitelist_external_ips')}
            onChange={(e) => setVal('whitelist_external_ips', e.target.value)}
            placeholder="198.51.100.10,203.0.113.0/24"
            className="font-mono"
          />
        </KeyValueRow>
        {strVal('whitelist_internal_ips').trim() !== '' && (
          <KeyValueRow
            label="Legacy Internal IP Whitelist"
            hint="Legacy setting exempting allowed outbound traffic only. Prefer Known Flows rules and clear this value."
          >
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-[var(--bg-surface-hover)] px-2 py-1 font-mono text-[12px] text-[var(--text-primary)]">
                {strVal('whitelist_internal_ips')}
              </code>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => setVal('whitelist_internal_ips', '')}
              >
                Clear
              </Button>
            </div>
          </KeyValueRow>
        )}
        <KeyValueRow label="Endpoint Audit Correlation">
          <Switch
            checked={boolVal('enable_endpoint_audit', true)}
            onCheckedChange={(v) => setVal('enable_endpoint_audit', v)}
          />
        </KeyValueRow>
        <KeyValueRow label="Reverse DNS (PTR) Fallback">
          <Switch
            checked={boolVal('enable_ptr_fallback', true)}
            onCheckedChange={(v) => setVal('enable_ptr_fallback', v)}
          />
        </KeyValueRow>
      </KeyValueTable>
    </div>
  )
}
