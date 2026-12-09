import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, errorText } from './api'
import type { User } from './types'

export const MIN_PASSWORD_LENGTH = 15
const MAX_PASSWORD_LENGTH = 128

export function passwordLengthError(password: string, minimum = 1) {
  const length = Array.from(password).length
  if (length < minimum) return `Пароль должен содержать минимум ${minimum} символов.`
  if (length > MAX_PASSWORD_LENGTH) return `Пароль должен содержать максимум ${MAX_PASSWORD_LENGTH} символов.`
}

interface AuthState {
  user: User | null
  loading: boolean
  error: string | undefined
  setUser: (user: User | null) => void
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, updateUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  useEffect(() => {
    const controller = new AbortController()
    api<{ user: User | null }>('/auth/session', 'GET', undefined, controller.signal)
      .then(({ user: sessionUser }) => { if (!controller.signal.aborted) updateUser(sessionUser) })
      .catch((cause) => { if (!controller.signal.aborted) setError(errorText(cause)) })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [])
  function setUser(user: User | null) {
    updateUser(user)
    setError(undefined)
  }
  return <AuthContext.Provider value={{ user, loading, error, setUser }}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const state = useContext(AuthContext)
  if (!state) throw new Error('AuthProvider отсутствует')
  return state
}
