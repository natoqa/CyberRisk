import { lazy, Suspense, useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { zodResolver } from '@hookform/resolvers/zod'
import { useForm } from 'react-hook-form'
import { Navigate, NavLink, Route, Routes, useNavigate } from 'react-router-dom'
import { z } from 'zod'
import { Globe2, LogOut, Moon, Search, ShieldCheck, Sun, MessagesSquare, UserRound } from 'lucide-react'
import { Busy, Failure, Gate, Modal } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, json, loadProfile, login, logout, type Profile } from '../services/api'
import { useSession, type Theme } from '../stores/session'
import { Overview } from '../features/Overview'
const PolicyLab = lazy(() => import('../features/PolicyLab').then((m) => ({ default: m.PolicyLab })))
const Research = lazy(() => import('../features/Research').then((m) => ({ default: m.Research })))
const Assets = lazy(() => import('../features/Inventory').then((m) => ({ default: m.Assets })))
const Vulnerabilities = lazy(() => import('../features/Inventory').then((m) => ({ default: m.Vulnerabilities })))
const Operations = lazy(() => import('../features/Operations').then((m) => ({ default: m.Operations })))
const Sources = lazy(() => import('../features/Operations').then((m) => ({ default: m.Sources })))
const Users = lazy(() => import('../features/Operations').then((m) => ({ default: m.Users })))
const Assistant = lazy(() => import('../features/Assistant').then((m) => ({ default: m.Assistant })))

const sections = [
  ['overview', '/'], ['vulnerabilities', '/vulnerabilities'], ['assets', '/assets'],
  ['policy', '/policy-lab'], ['operations', '/operations'], ['research', '/research'],
] as const

const loginSchema = z.object({ email: z.email(), password: z.string().min(1).max(256) })

function LoginDialog() {
  const { copy, t, changeLanguage } = useCopy()
  const { loginOpen, showLogin, setUser } = useSession()
  const queryClient = useQueryClient()
  const form = useForm<z.infer<typeof loginSchema>>({ resolver: zodResolver(loginSchema), defaultValues: { email: '', password: '' } })
  const mutation = useMutation({
    mutationFn: (data: z.infer<typeof loginSchema>) => login(data.email, data.password),
    onSuccess: (user) => {
      queryClient.clear()
      setUser(user)
      changeLanguage(user.language)
      showLogin(false)
      form.reset()
    },
  })
  return <Modal open={loginOpen} onOpenChange={showLogin} title={t('signIn')}
    description={copy('Entra con la cuenta de tu organización.', 'Use your organization’s account.')}>
    <form className="form-stack" onSubmit={form.handleSubmit((data) => mutation.mutate(data))}>
      <label>{copy('Correo electrónico', 'Email')}<input type="email" required autoComplete="username" {...form.register('email')} /></label>
      <label>{copy('Contraseña', 'Password')}<input type="password" required autoComplete="current-password" {...form.register('password')} /></label>
      {Object.keys(form.formState.errors).length > 0 && <p role="alert">{t('errors.VALIDATION_FAILED')}</p>}
      <Failure error={mutation.error} />
      <button className="button primary" disabled={mutation.isPending}>{t('signIn')}</button>
    </form>
  </Modal>
}

function CommandPalette({ open, setOpen }: { open: boolean; setOpen: (value: boolean) => void }) {
  const { t, copy } = useCopy()
  const [query, setQuery] = useState('')
  const navigate = useNavigate()
  const matches = [...sections, ['assistant', '/assistant'] as const]
    .filter(([label]) => t(label).toLowerCase().includes(query.toLowerCase()))
  const go = (path: string) => { navigate(path); setQuery(''); setOpen(false) }
  return <Modal open={open} onOpenChange={setOpen} title={t('search')}
    description={copy('Escribe un espacio o un identificador CVE.', 'Type a workspace name or a CVE identifier.')}>
    <form className="command" onSubmit={(event) => {
      event.preventDefault()
      if (/^CVE-/i.test(query)) go('/vulnerabilities?q=' + encodeURIComponent(query))
      else if (matches.length) go(matches[0][1])
    }}>
      <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder={t('search')} aria-label={t('search')} />
      {matches.map(([label, path]) => <button type="button" className="command-item" key={path} onClick={() => go(path)}>{t(label)}</button>)}
      {/^(cve[- ]?)/i.test(query) && <button className="command-item" type="submit">{copy('Buscar', 'Search')} {query}</button>}
    </form>
  </Modal>
}

function Preferences() {
  const { copy, t, language, changeLanguage } = useCopy()
  const { user, setUser, theme, setTheme, showLogin } = useSession()
  const [open, setOpen] = useState(false)
  const queryClient = useQueryClient()
  const [name, setName] = useState("")
  const update = useMutation({
    mutationFn: (values: { language: Profile['language']; theme: Theme; name?: string }) => api<Profile>('/auth/me', json(values, 'PATCH')),
    onSuccess: setUser,
  })
  const signOut = useMutation({ mutationFn: logout, onSuccess: () => { queryClient.clear(); setUser(null); setOpen(false) } })
  function pickLocale(next: 'es' | 'en') {
    changeLanguage(next)
    if (user) update.mutate({ language: next, theme })
  }
  function pickTheme(next: Theme) {
    setTheme(next)
    if (user) update.mutate({ language, theme: next })
  }
  return <div className="utility">
    <button className="icon-button" onClick={() => pickLocale(language === 'es' ? 'en' : 'es')} aria-label={copy('Cambiar a inglés', 'Switch to Spanish')}><Globe2 size={18} /><span className="locale">{language.toUpperCase()}</span></button>
    <button className="icon-button" onClick={() => pickTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={copy('Cambiar tema', 'Change theme')}>{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button>
    {user
      ? <button className="avatar" onClick={() => { setName(user.name); setOpen(true) }} aria-label={copy('Preferencias de cuenta', 'Account preferences')}>{user.name.slice(0, 1).toUpperCase()}</button>
      : <><button className="button small login-text" onClick={() => showLogin(true)}>{t('signIn')}</button><button className="icon-button login-icon" onClick={() => showLogin(true)} aria-label={t('signIn')}><UserRound size={18} /></button></>}
    <Modal open={open} onOpenChange={setOpen} title={copy('Preferencias', 'Preferences')} description={user?.email ?? ''}>
      <div className="form-stack">
        {user && <form className="form-stack" onSubmit={(e) => { e.preventDefault(); update.mutate({ name, language, theme }) }}><label>{copy('Nombre', 'Name')}<input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label><button className="button" disabled={!name.trim() || name.trim() === user.name || update.isPending}>{copy('Guardar nombre', 'Save name')}</button></form>}
        <label>{copy('Idioma', 'Language')}<select value={language} onChange={(e) => pickLocale(e.target.value as 'es' | 'en')}><option value="es">Español</option><option value="en">English</option></select></label>
        <label>{copy('Tema', 'Theme')}<select value={theme} onChange={(e) => pickTheme(e.target.value as Theme)}><option value="system">{copy('Sistema', 'System')}</option><option value="light">{copy('Claro', 'Light')}</option><option value="dark">{copy('Oscuro', 'Dark')}</option></select></label>
        {user?.permissions.includes('users:write') && <NavLink className="button" to="/users" onClick={() => setOpen(false)}>{copy('Administrar usuarios', 'Manage users')}</NavLink>}
        <button className="button" disabled={signOut.isPending} onClick={() => signOut.mutate()}><LogOut size={16} /> {copy('Cerrar sesión', 'Sign out')}</button>
        <Failure error={signOut.error ?? update.error} />
      </div>
    </Modal>
  </div>
}

export function App() {
  const { t, copy, language, changeLanguage } = useCopy()
  const { setUser, theme, user } = useSession()
  const [palette, setPalette] = useState(false)
  useEffect(() => {
    let mounted = true
    void loadProfile().then((profile) => {
      if (mounted) {
        setUser(profile)
        if (profile) changeLanguage(profile.language)
      }
    })
    return () => { mounted = false }
  // Restore the session once per application mount.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [setUser])
  useEffect(() => {
    const preference = matchMedia('(prefers-color-scheme: dark)')
    const apply = () => { document.documentElement.dataset.theme = theme === 'system' ? (preference.matches ? 'dark' : 'light') : theme }
    apply()
    preference.addEventListener('change', apply)
    return () => preference.removeEventListener('change', apply)
  }, [theme])
  useEffect(() => { document.documentElement.lang = language }, [language])
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPalette((open) => !open)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  return <>
    <a className="skip-link" href="#main">{copy('Ir al contenido', 'Skip to content')}</a>
    <header className="app-header">
      <div className="topbar">
        <NavLink className="brand" to="/" aria-label="CyberRisk Intelligence">
          <span className="brand-icon"><ShieldCheck size={23} /></span>
          <span><strong>CyberRisk</strong><small>Intelligence</small></span>
        </NavLink>
        <div className="header-right">
          <button className="search-button" aria-label={t('search')} onClick={() => setPalette(true)}><Search size={16} /><span>{copy('Buscar', 'Search')}</span><kbd>Ctrl K</kbd></button>
          {user?.permissions.includes('assistant:use') && <NavLink className="icon-button" to="/assistant" aria-label={t('assistant')}><MessagesSquare size={19} /></NavLink>}
          <Preferences />
        </div>
      </div>
      <nav className="workspace-nav" aria-label={copy('Espacios de trabajo', 'Workspaces')}>
        {sections.map(([label, path]) => <NavLink key={path} to={path} end={path === '/'}>{t(label)}</NavLink>)}
      </nav>
    </header>
    <main id="main" className="workspace">
      <Suspense fallback={<Busy />}><Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/policy-lab" element={<PolicyLab />} />
        <Route path="/research" element={<Research />} />
        <Route path="/assets" element={<Gate permission="inventory:read"><Assets /></Gate>} />
        <Route path="/vulnerabilities" element={<Gate permission="inventory:read"><Vulnerabilities /></Gate>} />
        <Route path="/operations" element={<Gate permission="operations:read"><Operations /></Gate>} />
        <Route path="/sources" element={<Gate permission="inventory:read"><Sources /></Gate>} />
        <Route path="/assistant" element={<Gate permission="assistant:use"><Assistant /></Gate>} />
        <Route path="/users" element={<Gate permission="users:write"><Users /></Gate>} />
        <Route path="*" element={<Navigate replace to="/" />} />
      </Routes></Suspense>
    </main>
    <footer className="app-footer"><span>CyberRisk Intelligence</span><span>{copy('Priorización defensiva y verificación formal', 'Defensive prioritization and formal verification')}</span></footer>
    <LoginDialog />
    <CommandPalette open={palette} setOpen={setPalette} />
  </>
}
