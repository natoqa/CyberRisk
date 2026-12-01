/// <reference types="vite/client" />
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import './locales/i18n'
import './styles/app.css'
import { App } from './app/App'

const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15000 } } })

createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={client}>
  <BrowserRouter><App /></BrowserRouter>
</QueryClientProvider></StrictMode>)
