import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { type ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { ChatWidget } from '@/components/chat/ChatWidget'
import { ToastProvider } from '@/components/ui/Primitives'
import { AuthProvider, useAuth } from '@/lib/auth'
import { ThemeProvider } from '@/lib/theme'
import { BootstrapPage } from '@/pages/BootstrapPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'
import { NetworkPage } from '@/pages/NetworkPage'
import { ProfilePage } from '@/pages/ProfilePage'
import { ReportsPage } from '@/pages/ReportsPage'
import { RulesPage } from '@/pages/RulesPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { WizardPage } from '@/pages/WizardPage'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 5000,
    },
  },
})

function LoadingScreen() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] text-[13px] text-[var(--text-secondary)]">
      Loading XSenseMon...
    </div>
  )
}

function ProtectedRoute({
  children,
  adminOnly = false,
}: {
  children: ReactNode
  adminOnly?: boolean
}) {
  const { loading, bootstrap, user } = useAuth()
  if (loading) return <LoadingScreen />
  if (bootstrap?.needs_bootstrap) return <Navigate to="/bootstrap" replace />
  if (!user) return <Navigate to="/login" replace />
  if (adminOnly && user.role !== 'admin') return <Navigate to="/dashboard" replace />
  return <>{children}</>
}

function RootRedirect() {
  const { loading, bootstrap, user } = useAuth()
  if (loading) return <LoadingScreen />
  if (bootstrap?.needs_bootstrap) return <Navigate to="/bootstrap" replace />
  if (!user) return <Navigate to="/login" replace />
  if (!bootstrap?.setup_completed && user.role === 'admin') return <Navigate to="/wizard" replace />
  return <Navigate to="/dashboard" replace />
}

function BootstrapGate() {
  const { loading, bootstrap } = useAuth()
  if (loading) return <LoadingScreen />
  if (!bootstrap?.needs_bootstrap) return <Navigate to="/login" replace />
  return <BootstrapPage />
}

function LoginGate() {
  const { loading, bootstrap, user } = useAuth()
  if (loading) return <LoadingScreen />
  if (bootstrap?.needs_bootstrap) return <Navigate to="/bootstrap" replace />
  if (user) return <Navigate to={bootstrap?.setup_completed ? '/dashboard' : '/wizard'} replace />
  return <LoginPage />
}

function AuthenticatedChatOverlay() {
  const { user, bootstrap } = useAuth()
  const location = useLocation()
  if (!user || bootstrap?.needs_bootstrap) return null
  if (['/login', '/bootstrap', '/wizard'].includes(location.pathname)) return null
  return <ChatWidget />
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <ToastProvider>
          <AuthProvider>
            <BrowserRouter>
              <Routes>
                <Route path="/" element={<RootRedirect />} />
                <Route path="/bootstrap" element={<BootstrapGate />} />
                <Route path="/login" element={<LoginGate />} />
                <Route
                  path="/wizard"
                  element={
                    <ProtectedRoute adminOnly>
                      <WizardPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/dashboard"
                  element={
                    <ProtectedRoute>
                      <DashboardPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/network"
                  element={
                    <ProtectedRoute>
                      <NetworkPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/reports"
                  element={
                    <ProtectedRoute>
                      <ReportsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/rules"
                  element={
                    <ProtectedRoute>
                      <RulesPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/settings"
                  element={
                    <ProtectedRoute adminOnly>
                      <SettingsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/profile"
                  element={
                    <ProtectedRoute>
                      <ProfilePage />
                    </ProtectedRoute>
                  }
                />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
              <AuthenticatedChatOverlay />
            </BrowserRouter>
          </AuthProvider>
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>
  )
}
