import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, KeyRound, Plus, Trash2, User as UserIcon, Users } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { AppShell } from '@/components/layout/AppShell'
import {
  Badge,
  Button,
  DataTableWrapper,
  Input,
  KeyValueRow,
  KeyValueTable,
  ModalDialog,
  Select,
  TabsBar,
  useToast,
} from '@/components/ui/Primitives'
import { api, ApiError, type User } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useTheme, type ThemePreference } from '@/lib/theme'

const TIMEZONES = [
  'UTC',
  'Europe/Rome',
  'Europe/Berlin',
  'Europe/London',
  'America/New_York',
  'America/Los_Angeles',
  'Asia/Tokyo',
]

export function ProfilePage() {
  const { user, setUser } = useAuth()
  const { setPreference } = useTheme()
  const { pushToast } = useToast()
  const queryClient = useQueryClient()

  const [tab, setTab] = useState<'profile' | 'apikeys' | 'users'>('profile')
  const [timezone, setTimezone] = useState(user?.timezone || 'UTC')
  const [theme, setTheme] = useState<ThemePreference>(user?.theme || 'dark')
  const [emailModalOpen, setEmailModalOpen] = useState(false)
  const [emailInput, setEmailInput] = useState(user?.email || '')
  const [pwModalOpen, setPwModalOpen] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')

  const [newKeyName, setNewKeyName] = useState('')
  const [createdKeyToken, setCreatedKeyToken] = useState<string | null>(null)

  const [createUserOpen, setCreateUserOpen] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newUserPassword, setNewUserPassword] = useState('')
  const [newUserEmail, setNewUserEmail] = useState('')
  const [newUserRole, setNewUserRole] = useState<'admin' | 'readonly'>('readonly')

  const { data: apiKeysData } = useQuery({
    queryKey: ['api-keys'],
    queryFn: api.listApiKeys,
    enabled: tab === 'apikeys',
  })

  const { data: usersData } = useQuery({
    queryKey: ['admin-users'],
    queryFn: api.listUsers,
    enabled: tab === 'users' && user?.role === 'admin',
  })

  const saveProfile = useMutation({
    mutationFn: (payload: { email?: string; timezone?: string; theme?: ThemePreference }) =>
      api.patchMe(payload),
    onSuccess: (res) => {
      setUser(res.user)
      setPreference(res.user.theme)
      pushToast('Profile preferences saved.', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save profile', 'error')
    },
  })

  const changePassword = useMutation({
    mutationFn: () => api.changePassword({ current_password: currentPassword, new_password: newPassword }),
    onSuccess: () => {
      setPwModalOpen(false)
      setCurrentPassword('')
      setNewPassword('')
      pushToast('Password updated successfully.', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to change password', 'error')
    },
  })

  const createKey = useMutation({
    mutationFn: (name: string) => api.createApiKey(name),
    onSuccess: (res) => {
      setNewKeyName('')
      setCreatedKeyToken(res.api_key.api_key || null)
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
      pushToast('API key created. Copy it now—it will not be shown again.', 'info')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create API key', 'error')
    },
  })

  const revokeKey = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] })
      pushToast('API key revoked.', 'ok')
    },
  })

  const createUser = useMutation({
    mutationFn: (e: FormEvent) => {
      e.preventDefault()
      return api.createUser({
        username: newUsername,
        password: newUserPassword,
        email: newUserEmail,
        role: newUserRole,
        timezone: user?.timezone || 'UTC',
        theme: user?.theme || 'dark',
      })
    },
    onSuccess: () => {
      setCreateUserOpen(false)
      setNewUsername('')
      setNewUserPassword('')
      setNewUserEmail('')
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      pushToast('User account created.', 'ok')
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create user', 'error')
    },
  })

  const toggleUserRole = async (u: User) => {
    try {
      await api.updateUser(u.id, { role: u.role === 'admin' ? 'readonly' : 'admin' })
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      pushToast(`Updated role for ${u.username}.`, 'ok')
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to update role', 'error')
    }
  }

  const removeUser = async (u: User) => {
    try {
      await api.deleteUser(u.id)
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      pushToast(`Deleted user ${u.username}.`, 'ok')
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to delete user', 'error')
    }
  }

  const tabs = [
    { id: 'profile', label: 'Profile' },
    { id: 'apikeys', label: 'API Keys' },
    ...(user?.role === 'admin' ? [{ id: 'users', label: 'Users' }] : []),
  ]

  const sidebarItems = [
    { id: 'profile', label: 'Profile', icon: <UserIcon className="h-3.5 w-3.5" /> },
    { id: 'apikeys', label: 'API Keys', icon: <KeyRound className="h-3.5 w-3.5" /> },
    ...(user?.role === 'admin'
      ? [{ id: 'users', label: 'Users', icon: <Users className="h-3.5 w-3.5" /> }]
      : []),
  ]

  if (!user) return null

  return (
    <AppShell
      sidebarTitle="User Profile"
      sidebarItems={sidebarItems}
      activeSidebarId={tab}
      onSelectSidebar={(id) => setTab(id as 'profile' | 'apikeys' | 'users')}
    >
      <TabsBar
        tabs={tabs}
        activeId={tab}
        onSelect={(id) => setTab(id as 'profile' | 'apikeys' | 'users')}
      />

      <div className="max-w-4xl p-6">
        {tab === 'profile' && (
          <div>
            <h1 className="mb-3 text-[15px] font-semibold">User Info</h1>
            <KeyValueTable>
              <KeyValueRow label="Username">
                <span className="font-mono">{user.username}</span>
              </KeyValueRow>
              <KeyValueRow
                label="Password"
                action={
                  <Button size="sm" onClick={() => setPwModalOpen(true)}>
                    Change...
                  </Button>
                }
              >
                <span className="text-[var(--text-muted)]">••••••••••••</span>
              </KeyValueRow>
              <KeyValueRow
                label="Email"
                action={
                  <Button
                    size="sm"
                    onClick={() => {
                      setEmailInput(user.email)
                      setEmailModalOpen(true)
                    }}
                  >
                    Change...
                  </Button>
                }
              >
                <span>{user.email || <span className="text-[var(--text-muted)]">Not set</span>}</span>
              </KeyValueRow>
              <KeyValueRow label="Admin">
                <span className="font-mono">{user.role === 'admin' ? 'true' : 'false'}</span>
              </KeyValueRow>
              <KeyValueRow label="Readonly">
                <span className="font-mono">{user.role === 'readonly' ? 'true' : 'false'}</span>
              </KeyValueRow>
              <KeyValueRow label="Groups">
                <Badge tone={user.role === 'admin' ? 'info' : 'neutral'}>
                  {user.role === 'admin' ? 'Admin' : 'Readonly'}
                </Badge>
              </KeyValueRow>
              <KeyValueRow label="Timezone">
                <Select
                  value={timezone}
                  onChange={(e) => setTimezone(e.target.value)}
                  className="w-56"
                >
                  {(TIMEZONES.includes(timezone) ? TIMEZONES : [timezone, ...TIMEZONES]).map((tz) => (
                    <option key={tz} value={tz}>
                      {tz}
                    </option>
                  ))}
                </Select>
              </KeyValueRow>
              <KeyValueRow label="Theme">
                <Select
                  value={theme}
                  onChange={(e) => {
                    const next = e.target.value as ThemePreference
                    setTheme(next)
                    setPreference(next)
                  }}
                  className="w-44"
                >
                  <option value="dark">Dark</option>
                  <option value="light">Light</option>
                  <option value="system">System</option>
                </Select>
              </KeyValueRow>
            </KeyValueTable>

            <div className="mt-4 flex justify-end gap-2">
              <Button
                onClick={() => {
                  setTimezone(user.timezone)
                  setTheme(user.theme)
                  setPreference(user.theme)
                }}
              >
                Reset
              </Button>
              <Button
                variant="primary"
                disabled={saveProfile.isPending}
                onClick={() => saveProfile.mutate({ timezone, theme })}
              >
                Save
              </Button>
            </div>
          </div>
        )}

        {tab === 'apikeys' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-[15px] font-semibold">Personal API Keys</h1>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  Use Bearer tokens (<code className="font-mono">Authorization: Bearer xsm_...</code>) for scripts or Hermes integrations.
                </p>
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  const trimmed = newKeyName.trim()
                  if (!trimmed) {
                    pushToast('Enter a key label first.', 'info')
                    return
                  }
                  createKey.mutate(trimmed)
                }}
                className="flex items-center gap-2"
              >
                <Input
                  aria-label="API key label"
                  required
                  placeholder="Key label (e.g. hermes-cli)"
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                  className="w-52"
                />
                <Button type="submit" variant="primary" disabled={createKey.isPending}>
                  <Plus className="h-3.5 w-3.5" />
                  Generate Key
                </Button>
              </form>
            </div>

            {createdKeyToken && (
              <div className="flex items-center justify-between gap-3 rounded-[4px] border border-[var(--accent)]/50 bg-[var(--accent-soft)] p-3">
                <div className="min-w-0">
                  <div className="text-[12px] font-semibold text-[var(--text-primary)]">
                    Copy your new API key now (shown once):
                  </div>
                  <code className="mt-1 block break-all font-mono text-[12.5px]">
                    {createdKeyToken}
                  </code>
                </div>
                <Button
                  size="sm"
                  onClick={() => {
                    void navigator.clipboard.writeText(createdKeyToken)
                    pushToast('Copied API key to clipboard.', 'ok')
                  }}
                >
                  <Copy className="h-3.5 w-3.5" />
                  Copy
                </Button>
              </div>
            )}

            <DataTableWrapper label="API keys list">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-4 py-2 font-medium">Name</th>
                    <th className="px-4 py-2 font-medium">Prefix</th>
                    <th className="px-4 py-2 font-medium">Created</th>
                    <th className="px-4 py-2 font-medium">Last Used</th>
                    <th className="px-4 py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[13px]">
                  {(apiKeysData?.api_keys || []).map((k) => (
                    <tr key={k.id}>
                      <td className="px-4 py-2.5 font-medium">{k.name}</td>
                      <td className="px-4 py-2.5 font-mono text-[12px] text-[var(--text-secondary)]">
                        {k.prefix}...
                      </td>
                      <td className="px-4 py-2.5 tabular-nums text-[12px] text-[var(--text-secondary)]">
                        {new Date(k.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 tabular-nums text-[12px] text-[var(--text-secondary)]">
                        {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : 'Never'}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <Button size="sm" variant="danger" onClick={() => revokeKey.mutate(k.id)}>
                          <Trash2 className="h-3.5 w-3.5" />
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {(!apiKeysData || apiKeysData.api_keys.length === 0) && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-[var(--text-muted)]">
                        No API keys generated yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </DataTableWrapper>
          </div>
        )}

        {tab === 'users' && user.role === 'admin' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-[15px] font-semibold">Local Users</h1>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  Manage administrator and read-only dashboard operators.
                </p>
              </div>
              <Button variant="primary" onClick={() => setCreateUserOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                Add User
              </Button>
            </div>

            <DataTableWrapper label="Users table">
              <table>
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-alt)] text-left text-[12px] text-[var(--text-secondary)]">
                    <th className="px-4 py-2 font-medium">Username</th>
                    <th className="px-4 py-2 font-medium">Email</th>
                    <th className="px-4 py-2 font-medium">Role</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] text-[13px]">
                  {(usersData?.users || []).map((u) => (
                    <tr key={u.id}>
                      <td className="px-4 py-2.5 font-mono font-medium">{u.username}</td>
                      <td className="px-4 py-2.5 text-[var(--text-secondary)]">{u.email || '—'}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={u.role === 'admin' ? 'info' : 'neutral'}>{u.role}</Badge>
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge tone={u.is_active ? 'ok' : 'warn'}>
                          {u.is_active ? 'Active' : 'Disabled'}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 text-right space-x-2">
                        <Button size="sm" onClick={() => void toggleUserRole(u)}>
                          Toggle Role
                        </Button>
                        {u.id !== user.id && (
                          <Button size="sm" variant="danger" onClick={() => void removeUser(u)}>
                            Delete
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableWrapper>
          </div>
        )}
      </div>

      <ModalDialog open={emailModalOpen} onOpenChange={setEmailModalOpen} title="Change Email">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            saveProfile.mutate({ email: emailInput })
            setEmailModalOpen(false)
          }}
          className="space-y-4"
        >
          <div>
            <label htmlFor="profile-email-input" className="mb-1 block text-[12.5px] font-medium">
              Email address
            </label>
            <Input
              id="profile-email-input"
              type="email"
              value={emailInput}
              onChange={(e) => setEmailInput(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={() => setEmailModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary">
              Save
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog open={pwModalOpen} onOpenChange={setPwModalOpen} title="Change Password">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            changePassword.mutate()
          }}
          className="space-y-4"
        >
          <div>
            <label htmlFor="cur-pw" className="mb-1 block text-[12.5px] font-medium">
              Current Password
            </label>
            <Input
              id="cur-pw"
              type="password"
              autoComplete="current-password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="new-pw" className="mb-1 block text-[12.5px] font-medium">
              New Password (min 8 chars)
            </label>
            <Input
              id="new-pw"
              type="password"
              autoComplete="new-password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={() => setPwModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={changePassword.isPending}>
              Update Password
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog open={createUserOpen} onOpenChange={setCreateUserOpen} title="Add Local User">
        <form onSubmit={(e) => createUser.mutate(e)} className="space-y-3.5">
          <div>
            <label htmlFor="add-username" className="mb-1 block text-[12.5px] font-medium">
              Username
            </label>
            <Input
              id="add-username"
              required
              minLength={2}
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="add-pw" className="mb-1 block text-[12.5px] font-medium">
              Password
            </label>
            <Input
              id="add-pw"
              type="password"
              required
              minLength={8}
              value={newUserPassword}
              onChange={(e) => setNewUserPassword(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="add-email" className="mb-1 block text-[12.5px] font-medium">
              Email (optional)
            </label>
            <Input
              id="add-email"
              type="email"
              value={newUserEmail}
              onChange={(e) => setNewUserEmail(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="add-role" className="mb-1 block text-[12.5px] font-medium">
              Role
            </label>
            <Select
              id="add-role"
              value={newUserRole}
              onChange={(e) => setNewUserRole(e.target.value as 'admin' | 'readonly')}
              className="w-full"
            >
              <option value="readonly">Readonly</option>
              <option value="admin">Admin</option>
            </Select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" onClick={() => setCreateUserOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={createUser.isPending}>
              Create User
            </Button>
          </div>
        </form>
      </ModalDialog>
    </AppShell>
  )
}
