import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { api, ApiError, type BootstrapStatus, type User } from './api'
import { useTheme } from './theme'

interface AuthContextValue {
  loading: boolean
  bootstrap: BootstrapStatus | null
  user: User | null
  refresh: () => Promise<void>
  setUser: (u: User | null) => void
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true)
  const [bootstrap, setBootstrap] = useState<BootstrapStatus | null>(null)
  const [user, setUser] = useState<User | null>(null)
  const hasLoadedRef = useRef(false)
  const { setPreference } = useTheme()

  const refresh = useCallback(async () => {
    if (!hasLoadedRef.current) {
      setLoading(true)
    }
    try {
      const bs = await api.getBootstrapStatus()
      setBootstrap(bs)
      if (bs.needs_bootstrap) {
        setUser(null)
      } else {
        try {
          const me = await api.getMe()
          setUser(me.user)
          if (me.user.theme) {
            setPreference(me.user.theme)
          }
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            setUser(null)
          }
        }
      }
    } finally {
      hasLoadedRef.current = true
      setLoading(false)
    }
  }, [setPreference])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } finally {
      setUser(null)
    }
  }, [])

  const value = useMemo(
    () => ({ loading, bootstrap, user, refresh, setUser, logout }),
    [loading, bootstrap, user, refresh, logout],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
