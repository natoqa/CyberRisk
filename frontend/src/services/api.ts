const API = import.meta.env.VITE_API_URL ?? '/api/v1'
let accessToken: string | undefined
let rotating: Promise<boolean> | undefined

export interface Profile {
  id: string
  name: string
  email: string
  roles: string[]
  permissions: string[]
  language: 'es' | 'en'
  theme: 'light' | 'dark' | 'system'
}

export class ApiError extends Error {
  constructor(public status: number, public details: unknown, code: string) { super(code) }
}

async function call<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  headers.set('X-CyberRisk-Client', 'web')
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const response = await fetch(API + path, { ...options, headers, credentials: 'include',
    signal: options.signal ?? AbortSignal.timeout(90000) })
  if (!response.ok) {
    const data = await response.json().catch(() => undefined)
    throw new ApiError(response.status, data?.details, data?.error ?? 'SERVICE_UNAVAILABLE')
  }
  if (response.status === 204) return undefined as T
  return await response.json() as T
}

async function refresh(): Promise<boolean> {
  if (!rotating) {
    rotating = call<{ access_token: string }>('/auth/refresh', { method: 'POST' })
      .then(({ access_token }) => { accessToken = access_token; return true })
      .catch(() => { accessToken = undefined; return false })
      .finally(() => { rotating = undefined })
  }
  return rotating
}

export async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const tokenAtStart = accessToken
  try {
    return await call(path, options)
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 401 && tokenAtStart)) throw error
    if (accessToken !== tokenAtStart && accessToken || await refresh()) return call(path, options)
    throw error
  }
}

export async function loadProfile(): Promise<Profile | null> {
  try {
    if (!accessToken && !await refresh()) return null
    return await api<Profile>('/auth/me')
  } catch {
    return null
  }
}

export async function login(email: string, password: string) {
  const result = await call<{ access_token: string }>('/auth/login', json({ email, password }))
  accessToken = result.access_token
  return await call<Profile>('/auth/me')
}

export async function logout() {
  await call('/auth/logout', { method: 'POST' })
  accessToken = undefined
}

export function json(value: unknown, method = 'POST'): RequestInit {
  return { method, body: JSON.stringify(value) }
}

export function downloadFile(filename: string, data: Blob) {
  const url = URL.createObjectURL(data)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function downloadApi(path: string, filename: string) {
  const headers = new Headers({ 'X-CyberRisk-Client': 'web' })
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
  let response = await fetch(API + path, { headers, credentials: 'include' })
  if (response.status === 401 && accessToken && await refresh()) {
    headers.set('Authorization', `Bearer ${accessToken}`)
    response = await fetch(API + path, { headers, credentials: 'include' })
  }
  if (!response.ok) throw new ApiError(response.status, null, 'EXPORT_FAILED')
  downloadFile(filename, await response.blob())
}

export function downloadJson(filename: string, data: unknown) {
  downloadFile(filename, new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
}
