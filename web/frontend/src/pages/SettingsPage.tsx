import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Bell,
  Cpu,
  Network,
  Server,
  ShieldCheck,
  Sliders,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AppShell, type SidebarItem } from '@/components/layout/AppShell'
import { AiSettingsSection } from '@/components/settings/AiSettingsSection'
import { DetectionSettingsSection } from '@/components/settings/DetectionSettingsSection'
import { NotificationsSettingsSection } from '@/components/settings/NotificationsSettingsSection'
import { PrivacyAuditSection } from '@/components/settings/PrivacyAuditSection'
import { RouterSettingsSection } from '@/components/settings/RouterSettingsSection'
import { SystemSettingsSection } from '@/components/settings/SystemSettingsSection'
import { type SectionId, type SettingsFormAccess } from '@/components/settings/types'
import {
  Badge,
  Button,
  Input,
  ModalDialog,
  StatusDot,
  TabsBar,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError } from '@/lib/api'

export function SettingsPage() {
  const navigate = useNavigate()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [section, setSection] = useState<SectionId>('router')
  const [form, setForm] = useState<Record<string, unknown>>({})
  const [secretModal, setSecretModal] = useState<{
    key: string
    label: string
    value: string
  } | null>(null)
  const [resetCounter, setResetCounter] = useState(0)
  const [discoveryHours, setDiscoveryHours] = useState(24)

  const { data: settingsData, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: api.getSettings,
  })

  const { data: statusData, refetch: refetchStatus } = useQuery({
    queryKey: ['system-status'],
    queryFn: api.getSystemStatus,
    refetchInterval: 5000,
  })

  const routerIsPfSense = String(form.router_source ?? 'pfsense') === 'pfsense'
  const {
    data: discoveredIfaces,
    isFetching: isScanningIfaces,
    refetch: refetchDiscoveredIfaces,
  } = useQuery({
    queryKey: ['discovered-pfsense-interfaces', discoveryHours],
    queryFn: () => api.getDiscoveredPfSenseInterfaces(discoveryHours),
    enabled: routerIsPfSense,
    refetchInterval: 30000,
  })

  useEffect(() => {
    if (settingsData?.settings) {
      setForm(settingsData.settings)
    }
  }, [settingsData])

  const saveMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.updateSettings(payload),
    onSuccess: (res) => {
      setForm(res.settings)
      void queryClient.invalidateQueries({ queryKey: ['settings'] })
      void queryClient.invalidateQueries({ queryKey: ['system-status'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
      void queryClient.invalidateQueries({ queryKey: ['discovered-pfsense-interfaces'] })
      void queryClient.invalidateQueries({ queryKey: ['chat-config'] })
      void queryClient.invalidateQueries({ queryKey: ['watchdog-status'] })
      pushToast(
        `Settings saved (config v${res.config_version}). Services hot-reloaded automatically.`,
        'ok',
      )
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save settings', 'error')
    },
  })

  const setVal = (key: string, value: unknown) => {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  const strVal = (key: string, fallback = '') => String(form[key] ?? fallback)
  const boolVal = (key: string, fallback = false) =>
    typeof form[key] === 'boolean' ? (form[key] as boolean) : fallback
  const numVal = (key: string, fallback = 0) => Number(form[key] ?? fallback)

  const formAccess: SettingsFormAccess = {
    setVal,
    patchForm: setForm,
    strVal,
    boolVal,
    numVal,
  }

  const openSecretModal = (key: string, label: string) => {
    setSecretModal({ key, label, value: '' })
  }

  const handleSaveCurrent = () => {
    const cleanPayload: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(form)) {
      if (k.startsWith('has_')) continue
      cleanPayload[k] = v
    }
    saveMutation.mutate(cleanPayload)
  }

  const handleReset = () => {
    if (settingsData?.settings) {
      setForm(settingsData.settings)
      setResetCounter((c) => c + 1)
    }
  }

  const handleSaveSecret = () => {
    if (!secretModal) return
    const payload =
      secretModal.value.trim() === ''
        ? { [`clear_${secretModal.key}`]: true }
        : { [secretModal.key]: secretModal.value.trim() }
    saveMutation.mutate(payload, {
      onSuccess: () => setSecretModal(null),
    })
  }

  const unconfiguredCount = discoveredIfaces?.unconfigured_count ?? 0
  const routerTabLabel =
    unconfiguredCount > 0 ? `Router & Network (${unconfiguredCount} new)` : 'Router & Network'

  const sidebarItems: SidebarItem[] = [
    {
      id: 'router',
      label: routerTabLabel,
      icon: <Network className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_router',
    },
    {
      id: 'ai',
      label: 'AI Engine',
      icon: <Cpu className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_ai',
    },
    {
      id: 'privacy',
      label: 'Privacy Audit',
      icon: <ShieldCheck className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_privacy',
    },
    {
      id: 'notifications',
      label: 'Notifications',
      icon: <Bell className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_notifications',
    },
    {
      id: 'detection',
      label: 'Detection & Lifecycle',
      icon: <Sliders className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_detection',
    },
    {
      id: 'system',
      label: 'System & TLS',
      icon: <Server className="h-3.5 w-3.5" />,
      tooltipTopic: 'settings_system',
    },
  ]

  const tabs = sidebarItems.map((i) => ({ id: i.id, label: i.label }))

  return (
    <AppShell
      sidebarTitle="Settings"
      sidebarItems={sidebarItems}
      activeSidebarId={section}
      onSelectSidebar={(id) => {
        setSection(id as SectionId)
      }}
    >
      <TabsBar
        tabs={tabs}
        activeId={section}
        onSelect={(id) => {
          setSection(id as SectionId)
        }}
      />

      <div className="max-w-4xl space-y-4 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info" className="font-mono">
              Config v{statusData?.config_version ?? settingsData?.config_version ?? 1}
            </Badge>
            {(statusData?.services || []).map((svc) => (
              <Badge key={svc.service} tone={svc.in_sync ? 'ok' : 'warn'}>
                <StatusDot status={svc.status} />
                <span className="font-mono">{svc.service}</span>
                <span>v{svc.applied_config_version}</span>
              </Badge>
            ))}
          </div>
          <Button size="sm" onClick={() => navigate('/wizard')}>
            Re-run Setup Wizard
          </Button>
        </div>

        {isLoading ? (
          <div className="py-12 text-center text-[var(--text-muted)]">Loading settings...</div>
        ) : (
          <>
            {section === 'router' && (
              <RouterSettingsSection
                formAccess={formAccess}
                onOpenSecretModal={openSecretModal}
                discoveredIfaces={discoveredIfaces}
                unconfiguredCount={unconfiguredCount}
                discoveryHours={discoveryHours}
                onDiscoveryHoursChange={setDiscoveryHours}
                isScanningIfaces={isScanningIfaces}
                onScanNow={() => void refetchDiscoveredIfaces()}
                isSaving={saveMutation.isPending}
                onSavePartial={(payload) => saveMutation.mutate(payload)}
              />
            )}

            {section === 'ai' && (
              <AiSettingsSection
                formAccess={formAccess}
                onOpenSecretModal={openSecretModal}
                resetCounter={resetCounter}
              />
            )}

            {section === 'privacy' && (
              <PrivacyAuditSection
                initialRetentionDays={numVal('privacy_audit_retention_days', 90)}
                onRetentionSaved={(days) => setVal('privacy_audit_retention_days', days)}
              />
            )}

            {section === 'notifications' && (
              <NotificationsSettingsSection
                formAccess={formAccess}
                onOpenSecretModal={openSecretModal}
                resetCounter={resetCounter}
              />
            )}

            {section === 'detection' && (
              <DetectionSettingsSection formAccess={formAccess} />
            )}

            {section === 'system' && (
              <SystemSettingsSection
                formAccess={formAccess}
                configVersion={statusData?.config_version ?? 1}
                tls={statusData?.tls}
                onRefetchStatus={() => void refetchStatus()}
                onOpenSecretModal={openSecretModal}
              />
            )}

            {section !== 'privacy' && (
              <div className="flex justify-end gap-2 pt-2">
                <Button onClick={handleReset} disabled={saveMutation.isPending}>
                  Reset
                </Button>
                <Button variant="primary" onClick={handleSaveCurrent} disabled={saveMutation.isPending}>
                  {saveMutation.isPending ? 'Saving...' : 'Save'}
                </Button>
              </div>
            )}
          </>
        )}
      </div>

      <ModalDialog
        open={Boolean(secretModal)}
        onOpenChange={(open) => {
          if (!open) setSecretModal(null)
        }}
        title={secretModal ? `Update ${secretModal.label}` : 'Update Secret'}
        description="Leave blank and save to clear this credential, or enter a new value."
      >
        {secretModal && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              handleSaveSecret()
            }}
            className="space-y-4"
          >
            <Input
              type="password"
              autoFocus
              value={secretModal.value}
              onChange={(e) =>
                setSecretModal((prev) => (prev ? { ...prev, value: e.target.value } : null))
              }
              placeholder="Enter new secret value"
              className="font-mono"
            />
            <div className="flex justify-end gap-2">
              <Button type="button" onClick={() => setSecretModal(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={saveMutation.isPending}>
                Save
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>
    </AppShell>
  )
}
