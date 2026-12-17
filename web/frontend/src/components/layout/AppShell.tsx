import { useQuery } from '@tanstack/react-query'
import {
  Bell,
  LogOut,
  Monitor,
  Moon,
  Settings,
  Shield,
  Sun,
  User as UserIcon,
} from 'lucide-react'
import { type ReactNode } from 'react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { NavTooltip } from '@/components/ui/HelpTooltip'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { type NavTooltipId } from '@/lib/helpContent'
import { useTheme } from '@/lib/theme'

export interface SidebarItem {
  id: string
  label: string
  icon?: ReactNode
  tooltipTopic?: NavTooltipId
  tooltip?: string
}

export function AppShell({
  sidebarTitle,
  sidebarItems,
  activeSidebarId,
  onSelectSidebar,
  children,
}: {
  sidebarTitle?: string
  sidebarItems?: SidebarItem[]
  activeSidebarId?: string
  onSelectSidebar?: (id: string) => void
  children: ReactNode
}) {
  const { user, logout } = useAuth()
  const { preference, resolved, setPreference } = useTheme()
  const navigate = useNavigate()

  const { data: reportsMeta } = useQuery({
    queryKey: ['reports-unread-badge'],
    queryFn: () => api.listReports({ limit: 1 }),
    refetchInterval: 30000,
    enabled: Boolean(user),
  })
  const unreadCount = reportsMeta?.unread_count ?? 0

  const cycleTheme = () => {
    const next = preference === 'dark' ? 'light' : preference === 'light' ? 'system' : 'dark'
    setPreference(next)
    if (user) {
      void api.patchMe({ theme: next }).catch(() => undefined)
    }
  }

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  const ThemeIcon = preference === 'system' ? Monitor : resolved === 'dark' ? Moon : Sun
  const themeLabel =
    preference === 'system'
      ? `Theme: System (${resolved})`
      : preference === 'dark'
        ? 'Theme: Dark'
        : 'Theme: Light'

  return (
    <div className="flex min-h-screen flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <header className="sticky top-0 z-40 flex h-12 shrink-0 items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-topbar)] px-3 sm:px-4">
        <div className="flex min-w-0 items-center gap-3 lg:gap-5">
          <Link
            to="/dashboard"
            className="flex shrink-0 items-center gap-2 text-[var(--text-primary)] no-underline"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[3px] bg-[var(--accent-soft)] text-[var(--accent)]">
              <Shield className="h-4 w-4" />
            </span>
            <span className="leading-tight">
              <span className="block text-[13.5px] font-semibold tracking-wider uppercase whitespace-nowrap">
                XSenseMon
              </span>
              <span className="hidden lg:block text-[10px] text-[var(--text-muted)] whitespace-nowrap">
                Network &amp; Endpoint Monitor
              </span>
            </span>
          </Link>

          <nav aria-label="Primary navigation" className="xsm-nav-group flex items-center gap-0.5 sm:gap-1 overflow-x-auto">
            <NavTooltip topic="nav_dashboard">
              <NavLink
                to="/dashboard"
                className={({ isActive }) =>
                  `whitespace-nowrap rounded-[3px] px-2 sm:px-2.5 py-1.5 text-[12.5px] sm:text-[13px] font-medium transition-colors ${
                    isActive
                      ? 'bg-[var(--bg-surface-alt)] text-[var(--text-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                Dashboard
              </NavLink>
            </NavTooltip>
            <NavTooltip topic="nav_network">
              <NavLink
                to="/network"
                className={({ isActive }) =>
                  `whitespace-nowrap rounded-[3px] px-2 sm:px-2.5 py-1.5 text-[12.5px] sm:text-[13px] font-medium transition-colors ${
                    isActive
                      ? 'bg-[var(--bg-surface-alt)] text-[var(--text-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                Network
              </NavLink>
            </NavTooltip>
            <NavTooltip topic="nav_reports">
              <NavLink
                to="/reports"
                className={({ isActive }) =>
                  `whitespace-nowrap rounded-[3px] px-2 sm:px-2.5 py-1.5 text-[12.5px] sm:text-[13px] font-medium transition-colors ${
                    isActive
                      ? 'bg-[var(--bg-surface-alt)] text-[var(--text-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                Reports
              </NavLink>
            </NavTooltip>
            <NavTooltip topic="nav_rules">
              <NavLink
                to="/rules"
                className={({ isActive }) =>
                  `whitespace-nowrap rounded-[3px] px-2 sm:px-2.5 py-1.5 text-[12.5px] sm:text-[13px] font-medium transition-colors ${
                    isActive
                      ? 'bg-[var(--bg-surface-alt)] text-[var(--text-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                Rules
              </NavLink>
            </NavTooltip>
            {user?.role === 'admin' && (
              <NavTooltip topic="nav_settings">
                <NavLink
                  to="/settings"
                  className={({ isActive }) =>
                    `whitespace-nowrap rounded-[3px] px-2 sm:px-2.5 py-1.5 text-[12.5px] sm:text-[13px] font-medium transition-colors ${
                      isActive
                        ? 'bg-[var(--bg-surface-alt)] text-[var(--text-primary)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                    }`
                  }
                >
                  Settings
                </NavLink>
              </NavTooltip>
            )}
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <Link
            to="/reports?unread=true"
            title="Unread security reports"
            aria-label={`Unread security reports (${unreadCount})`}
            className="relative flex h-8 w-8 items-center justify-center rounded-[3px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]"
          >
            <Bell className="h-4 w-4" />
            {unreadCount > 0 && (
              <span className="tabular-nums absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--status-crit)] px-1 text-[10px] font-semibold text-white">
                {unreadCount > 99 ? '99+' : unreadCount}
              </span>
            )}
          </Link>

          <button
            type="button"
            onClick={cycleTheme}
            title={themeLabel}
            aria-label={themeLabel}
            className="flex h-8 items-center gap-1.5 rounded-[3px] px-2 text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <ThemeIcon className="h-4 w-4" />
            <span className="hidden md:inline capitalize">{preference}</span>
          </button>

          {user?.role === 'admin' && (
            <Link
              to="/settings"
              title="System settings"
              aria-label="System settings"
              className="hidden sm:flex h-8 w-8 items-center justify-center rounded-[3px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]"
            >
              <Settings className="h-4 w-4" />
            </Link>
          )}

          <NavLink
            to="/profile"
            title="User profile"
            aria-label="User profile"
            className={({ isActive }) =>
              `flex h-8 items-center gap-1.5 rounded-[3px] px-2 text-[12.5px] font-medium transition-colors ${
                isActive
                  ? 'bg-[var(--accent)] text-[var(--accent-contrast)]'
                  : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
              }`
            }
          >
            <UserIcon className="h-4 w-4" />
            <span className="hidden lg:inline">{user?.username}</span>
          </NavLink>

          <button
            type="button"
            onClick={handleLogout}
            title="Sign out"
            aria-label="Sign out"
            className="flex h-8 w-8 items-center justify-center rounded-[3px] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--status-crit)] cursor-pointer"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        {sidebarItems && sidebarItems.length > 0 && (
          <aside className="hidden w-56 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] p-3 md:block">
            {sidebarTitle && (
              <div className="px-2.5 pb-2 text-[12px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                {sidebarTitle}
              </div>
            )}
            <nav className="xsm-nav-group flex flex-col gap-0.5">
              {sidebarItems.map((item) => {
                const active = item.id === activeSidebarId
                return (
                  <NavTooltip
                    key={item.id}
                    topic={item.tooltipTopic}
                    text={item.tooltip}
                    side="right"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectSidebar?.(item.id)}
                      className={`flex items-center gap-2 rounded-[3px] px-2.5 py-1.5 text-left text-[13px] transition-colors cursor-pointer ${
                        active
                          ? 'bg-[var(--bg-surface)] font-medium text-[var(--text-primary)] border border-[var(--border-subtle)]'
                          : 'text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {item.icon}
                      <span>{item.label}</span>
                    </button>
                  </NavTooltip>
                )
              })}
            </nav>
          </aside>
        )}
        <main className="min-w-0 flex-1 overflow-y-auto">{children}</main>
      </div>
    </div>
  )
}
