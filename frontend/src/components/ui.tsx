import { useMemo, type ReactNode } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table'
import { AlertCircle, ChevronLeft, ChevronRight, LockKeyhole, X } from 'lucide-react'
import { useCopy } from '../locales/i18n'
import { ApiError } from '../services/api'
import { useSession } from '../stores/session'

export function PageHead({ label, title, description, actions }: {
  label?: string; title: string; description?: string; actions?: ReactNode
}) {
  return <div className="page-head">
    <div>{label && <p className="section-label">{label}</p>}<h1>{title}</h1>{description && <p className="subtitle">{description}</p>}</div>
    {actions && <div className="page-actions">{actions}</div>}
  </div>
}

export function Panel({ title, detail, children, actions, className = '' }: {
  title: string; detail?: string; children: ReactNode; actions?: ReactNode; className?: string
}) {
  return <section className={`panel ${className}`}>
    <header className="panel-head"><div><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{actions}</header>
    {children}
  </section>
}

export function Badge({ value, category = false }: { value: string | null | undefined; category?: boolean }) {
  const { t } = useCopy()
  const code = value ?? 'UNKNOWN'
  return <span className={`badge tone-${code.toLowerCase()}`}>{t(`${category ? 'priority' : 'state'}.${code}`, { defaultValue: code })}</span>
}

export function Failure({ error }: { error: unknown }) {
  const { t, copy } = useCopy()
  if (error == null) return null
  const code = error instanceof ApiError ? error.message : 'SERVICE_UNAVAILABLE'
  return <div className="notice danger" role="alert"><AlertCircle size={17} aria-hidden />
    {t('errors.' + code, { defaultValue: copy('La operación no pudo completarse', 'The operation could not be completed') + ' · ' + code })}
  </div>
}

export function Busy() {
  const { copy } = useCopy()
  return <p className="muted status" role="status"><span className="loading-dot" />{copy('Consultando el servicio…', 'Connecting to the service…')}</p>
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>
}

export function Gate({ permission, children }: { permission: string; children: ReactNode }) {
  const { copy, t } = useCopy()
  const { user, ready, showLogin } = useSession()
  if (!ready) return <Busy />
  if (user?.permissions.includes(permission)) return children
  return <div className="access-panel">
    <div className="access-icon"><LockKeyhole size={27} /></div>
    <h1>{copy('Acceso al espacio de trabajo', 'Workspace access')}</h1>
    <p>{user ? t('errors.PERMISSION_DENIED') : t('errors.AUTHENTICATION_REQUIRED')}</p>
    {!user && <button className="button primary" onClick={() => showLogin(true)}>{t('signIn')}</button>}
  </div>
}

export function Modal({ open, onOpenChange, title, description, children, wide = false }: {
  open: boolean; onOpenChange: (value: boolean) => void; title: string; description: string;
  children: ReactNode; wide?: boolean
}) {
  const { copy } = useCopy()
  return <Dialog.Root open={open} onOpenChange={onOpenChange}>
    <Dialog.Portal>
      <Dialog.Overlay className="modal-overlay" />
      <Dialog.Content className={`modal ${wide ? 'wide' : ''}`}>
        <Dialog.Title>{title}</Dialog.Title>
        <Dialog.Description className="muted">{description}</Dialog.Description>
        <Dialog.Close className="icon-button modal-close" aria-label={copy('Cerrar', 'Close')}><X size={19} /></Dialog.Close>
        {children}
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>
}

export function DataTable<T>({ rows, columns, empty }: {
  rows: T[]; columns: ColumnDef<T>[]; empty: string
}) {
  const data = useMemo(() => rows, [rows])
  const table = useReactTable({ data, columns, getCoreRowModel: getCoreRowModel() })
  return <div className="table-wrap"><table>
    <thead>{table.getHeaderGroups().map((group) => <tr key={group.id}>{group.headers.map((h) =>
      <th scope="col" key={h.id}>{h.isPlaceholder ? null : flexRender(h.column.columnDef.header, h.getContext())}</th>)}</tr>)}</thead>
    <tbody>{table.getRowModel().rows.map((row) => <tr key={row.id}>{row.getVisibleCells().map((cell) =>
      <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>)}</tr>)}</tbody>
  </table>{!rows.length && <Empty>{empty}</Empty>}</div>
}

export function Paginator({ total, offset, limit, onChange }: {
  total: number; offset: number; limit: number; onChange: (value: number) => void
}) {
  const { copy, number } = useCopy()
  return <div className="pagination"><span>{total ? number(offset + 1) + '–' + number(Math.min(total, offset + limit)) : '0'} / {number(total)}</span>
    <button className="icon-button" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))} aria-label={copy('Anterior', 'Previous')}><ChevronLeft size={17} /></button>
    <button className="icon-button" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)} aria-label={copy('Siguiente', 'Next')}><ChevronRight size={17} /></button>
  </div>
}
