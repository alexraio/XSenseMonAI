import { AlertTriangle, Download, Eye, EyeOff, Lock, RotateCcw, ShieldCheck } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Badge, Button, Input, ModalDialog, useToast } from '@/components/ui/Primitives'
import {
  api,
  ApiError,
  type BackupRestoreResponse,
  type EncryptedBackupManifest,
} from '@/lib/api'

const MIN_PASSPHRASE_LENGTH = 12

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function EncryptedBackupExportModal({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { pushToast } = useToast()
  const [passphrase, setPassphrase] = useState('')
  const [confirmPassphrase, setConfirmPassphrase] = useState('')
  const [showPassphrase, setShowPassphrase] = useState(false)
  const [configOnly, setConfigOnly] = useState(false)
  const [error, setError] = useState('')
  const [exporting, setExporting] = useState(false)

  useEffect(() => {
    if (!open) {
      setPassphrase('')
      setConfirmPassphrase('')
      setShowPassphrase(false)
      setConfigOnly(false)
      setError('')
      setExporting(false)
    }
  }, [open])

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
      setError(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`)
      return
    }
    if (passphrase !== confirmPassphrase) {
      setError('Passphrases do not match.')
      return
    }

    setExporting(true)
    try {
      const mode = configOnly ? 'config_only' : 'full'
      const { blob, filename } = await api.downloadEncryptedBackup({ passphrase, mode })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = filename
      anchor.click()
      URL.revokeObjectURL(url)
      pushToast(`Encrypted ${mode === 'full' ? 'full' : 'config-only'} backup downloaded (${filename}).`, 'ok')
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create encrypted backup')
    } finally {
      setExporting(false)
    }
  }

  return (
    <ModalDialog
      open={open}
      onOpenChange={onOpenChange}
      title="Create Encrypted Backup (.xsb)"
      description="Export a portable AES-256-GCM encrypted snapshot of XSenseMon."
      size="lg"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="flex items-start gap-2.5 rounded-[3px] border border-[var(--border-default)] bg-[var(--bg-surface-alt)] px-3 py-2.5 text-[12px] text-[var(--text-secondary)]">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--status-ok)]" />
          <div>
            Secrets (LLM keys, Telegram token, SMTP password, FRITZ!Box credentials) are decrypted
            inside the AEAD envelope and re-encrypted with the destination host key on restore.{' '}
            <strong className="text-[var(--text-primary)]">.secret.key</strong> and active login
            sessions are never exported. Store your passphrase safely — it cannot be recovered.
          </div>
        </div>

        <div>
          <label htmlFor="xsb-export-pass" className="mb-1 block text-[12px] font-medium">
            Backup Passphrase (minimum {MIN_PASSPHRASE_LENGTH} characters)
          </label>
          <div className="relative">
            <Input
              id="xsb-export-pass"
              type={showPassphrase ? 'text' : 'password'}
              autoComplete="new-password"
              required
              minLength={MIN_PASSPHRASE_LENGTH}
              value={passphrase}
              onChange={(e) => {
                setPassphrase(e.target.value)
                setError('')
              }}
              placeholder="Enter strong encryption passphrase"
              className="pr-9 font-mono"
            />
            <button
              type="button"
              onClick={() => setShowPassphrase((v) => !v)}
              aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
              className="absolute right-2 top-1.5 rounded p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <div>
          <label htmlFor="xsb-export-confirm" className="mb-1 block text-[12px] font-medium">
            Confirm Passphrase
          </label>
          <Input
            id="xsb-export-confirm"
            type={showPassphrase ? 'text' : 'password'}
            autoComplete="new-password"
            required
            minLength={MIN_PASSPHRASE_LENGTH}
            value={confirmPassphrase}
            onChange={(e) => {
              setConfirmPassphrase(e.target.value)
              setError('')
            }}
            placeholder="Re-enter passphrase"
            className="font-mono"
          />
        </div>

        <label className="flex cursor-pointer items-start gap-2.5 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2.5 text-[12.5px]">
          <input
            type="checkbox"
            checked={configOnly}
            onChange={(e) => setConfigOnly(e.target.checked)}
            className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
          />
          <div>
            <div className="font-medium text-[var(--text-primary)]">
              Config-only backup (exclude AI reports, chat history, and audit logs)
            </div>
            <div className="text-[11.5px] text-[var(--text-secondary)]">
              Includes settings, encrypted secrets, users, API keys, suppression rules, and runtime
              device state for compact host migrations.
            </div>
          </div>
        </label>

        {error && (
          <div
            role="alert"
            className="rounded-[3px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12px] text-[var(--status-crit)]"
          >
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={exporting}>
            <Download className="h-3.5 w-3.5" />
            {exporting ? 'Encrypting...' : 'Download Encrypted Backup'}
          </Button>
        </div>
      </form>
    </ModalDialog>
  )
}

export function EncryptedBackupRestoreModal({
  open,
  onOpenChange,
  context,
  onRestored,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  context: 'settings' | 'bootstrap'
  onRestored: (res: BackupRestoreResponse) => void
}) {
  const [file, setFile] = useState<File | null>(null)
  const [passphrase, setPassphrase] = useState('')
  const [showPassphrase, setShowPassphrase] = useState(false)
  const [manifest, setManifest] = useState<EncryptedBackupManifest | null>(null)
  const [error, setError] = useState('')
  const [inspecting, setInspecting] = useState(false)
  const [restoring, setRestoring] = useState(false)

  useEffect(() => {
    if (!open) {
      setFile(null)
      setPassphrase('')
      setShowPassphrase(false)
      setManifest(null)
      setError('')
      setInspecting(false)
      setRestoring(false)
    }
  }, [open])

  const isBootstrap = context === 'bootstrap'

  const handleInspect = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    if (!file) {
      setError('Select an XSenseMon .xsb backup file first.')
      return
    }
    if (!passphrase) {
      setError('Enter the backup passphrase.')
      return
    }
    setInspecting(true)
    try {
      const res = await api.inspectEncryptedBackup(file, passphrase, isBootstrap)
      setManifest(res.manifest)
    } catch (err) {
      setManifest(null)
      setError(err instanceof ApiError ? err.message : 'Failed to decrypt backup archive')
    } finally {
      setInspecting(false)
    }
  }

  const handleConfirmRestore = async () => {
    if (!file || !passphrase || !manifest) return
    setError('')
    setRestoring(true)
    try {
      const res = await api.restoreEncryptedBackup(file, passphrase, isBootstrap)
      onRestored(res)
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Restore failed')
    } finally {
      setRestoring(false)
    }
  }

  return (
    <ModalDialog
      open={open}
      onOpenChange={onOpenChange}
      title={isBootstrap ? 'Restore from Encrypted Backup (.xsb)' : 'Restore Encrypted Backup (.xsb)'}
      description="Verify archive integrity and preview contents before applying an atomic restore."
      size="lg"
    >
      <div className="space-y-4">
        <form onSubmit={handleInspect} className="space-y-3">
          <div>
            <label htmlFor="xsb-restore-file" className="mb-1 block text-[12px] font-medium">
              Backup File (.xsb)
            </label>
            <input
              id="xsb-restore-file"
              type="file"
              accept=".xsb,application/octet-stream"
              onChange={(e) => {
                setFile(e.target.files?.[0] || null)
                setManifest(null)
                setError('')
              }}
              className="block w-full text-[12px] text-[var(--text-secondary)] file:mr-3 file:rounded-[3px] file:border file:border-[var(--border-default)] file:bg-[var(--bg-surface-alt)] file:px-2.5 file:py-1 file:text-[12px] file:font-medium file:text-[var(--text-primary)] hover:file:bg-[var(--bg-surface-hover)]"
            />
          </div>

          <div>
            <label htmlFor="xsb-restore-pass" className="mb-1 block text-[12px] font-medium">
              Backup Passphrase
            </label>
            <div className="relative">
              <Input
                id="xsb-restore-pass"
                type={showPassphrase ? 'text' : 'password'}
                autoComplete="off"
                value={passphrase}
                onChange={(e) => {
                  setPassphrase(e.target.value)
                  setManifest(null)
                  setError('')
                }}
                placeholder="Enter backup passphrase"
                className="pr-9 font-mono"
              />
              <button
                type="button"
                onClick={() => setShowPassphrase((v) => !v)}
                aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                className="absolute right-2 top-1.5 rounded p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {!manifest && (
            <div className="flex justify-end gap-2 pt-1">
              <Button type="button" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={!file || !passphrase || inspecting}>
                <Lock className="h-3.5 w-3.5" />
                {inspecting ? 'Verifying...' : 'Inspect & Verify'}
              </Button>
            </div>
          )}
        </form>

        {manifest && (
          <div className="space-y-3 border-t border-[var(--border-subtle)] pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Badge tone={manifest.mode === 'full' ? 'info' : 'neutral'}>
                  {manifest.mode === 'full' ? 'Full Backup' : 'Config-only'}
                </Badge>
                <Badge tone="neutral" className="font-mono">
                  {manifest.router_source}
                </Badge>
                <span className="text-[12px] text-[var(--text-secondary)] tabular-nums">
                  {formatBytes(manifest.archive_size_bytes)}
                </span>
              </div>
              <span className="text-[11.5px] text-[var(--text-muted)] tabular-nums">
                Created: {new Date(manifest.created_at).toLocaleString()}
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2 rounded-[3px] border border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] p-3 text-[12px]">
              <div>
                <span className="text-[var(--text-muted)]">Users:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.users}</strong>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">API Keys:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.api_keys}</strong>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">Rules:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.suppression_rules}</strong>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">State Blobs:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.state_blobs}</strong>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">AI Reports:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.ai_reports}</strong>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">Chat Sessions:</span>{' '}
                <strong className="tabular-nums">{manifest.counts.chat_sessions}</strong>
              </div>
            </div>

            <div className="flex items-start gap-2 rounded-[3px] border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                Restoring replaces all current settings, users, suppression rules, runtime state,
                and reports/chats/audit logs (a safety snapshot{' '}
                <span className="font-mono">pre_restore_backup.db</span> is saved locally first).
                Active login sessions will be invalidated and you will be redirected to sign in.
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <Button type="button" onClick={() => onOpenChange(false)} disabled={restoring}>
                Cancel
              </Button>
              <Button
                type="button"
                variant="danger"
                disabled={restoring}
                onClick={() => void handleConfirmRestore()}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {restoring ? 'Restoring...' : 'Confirm & Restore'}
              </Button>
            </div>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="rounded-[3px] border border-[var(--status-crit)]/40 bg-[var(--status-crit-soft)] px-3 py-2 text-[12px] text-[var(--status-crit)]"
          >
            {error}
          </div>
        )}
      </div>
    </ModalDialog>
  )
}
