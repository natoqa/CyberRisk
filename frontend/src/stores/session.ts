import { create } from 'zustand'
import type { Profile } from '../services/api'

export type Theme = Profile['theme']

interface Session {
  user: Profile | null
  ready: boolean
  theme: Theme
  loginOpen: boolean
  setUser: (user: Profile | null) => void
  setTheme: (theme: Theme) => void
  showLogin: (value: boolean) => void
}

function initialTheme(): Theme {
  const value = localStorage.getItem('cyberrisk-theme')
  return value === 'dark' || value === 'light' ? value : 'system'
}

export const useSession = create<Session>((set) => ({
  user: null, ready: false, theme: initialTheme(), loginOpen: false,
  setUser: (user) => set((state) => ({ user, ready: true, theme: user?.theme ?? state.theme })),
  setTheme: (theme) => { localStorage.setItem('cyberrisk-theme', theme); set({ theme }) },
  showLogin: (loginOpen) => set({ loginOpen }),
}))

export function usePermission(permission: string) {
  return useSession((state) => Boolean(state.user?.permissions.includes(permission)))
}
