import { useState } from 'react'
import * as Tabs from '@radix-ui/react-tabs'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Download, Plus, RefreshCw } from 'lucide-react'
import { Badge, Busy, DataTable, Empty, Failure, Modal, PageHead, Panel, Paginator } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, downloadApi, json } from '../services/api'
import { usePermission } from '../stores/session'
import type { Page } from './Inventory'

interface Operation { id: string; created_at: string; status: string; association_id: string }
interface Ticket extends Operation {
  title: string; priority: string; description: string; assignee: string; due_date: string | null; evidence: string
  comments?: { id: string; body: string; created_at: string }[]
  history?: { id: string; created_at: string; changes: Record<string, unknown> }[]
}
interface Alert extends Operation { kind: string; reasons: string[]; assessment_id: string }
interface Assessment extends Operation { priority: string; alert: string; result: { score: string[] | null }; policy_version_id: string }
interface AuditRow {
  id: string; action: string; module: string; outcome: string; created_at: string; actor_id: string | null
}
interface Source { id: string; name: string; label: string; last_success: string | null; synchronized_mode: string | null }
interface Run { id: string; source_id: string; status: string; created_at: string; mode: string; count: number; error: string | null }
interface User { id: string; name: string; email: string; enabled: boolean; roles: string[] }
const roles = ['ADMIN', 'ANALYST', 'AUDITOR', 'RESEARCHER', 'DEMO']
const ticketStates = ['PENDING', 'ANALYSIS', 'REMEDIATION', 'VERIFICATION', 'RESOLVED', 'REOPENED']
const priorities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

function TicketEditor({ item, close }: { item?: Ticket; close: () => void }) {
  const { copy, t } = useCopy()
  const client = useQueryClient()
  const save = useMutation({
    mutationFn: (data: Record<string, FormDataEntryValue | null>) => api(item ? '/tickets/' + item.id : '/tickets',
      json(data, item ? 'PATCH' : 'POST')),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ['operations'] }); void client.invalidateQueries({ queryKey: ['overview'] }); close() },
  })
  return <form className="form-grid" onSubmit={(event) => {
    event.preventDefault()
    const data: Record<string, FormDataEntryValue | null> = Object.fromEntries(new FormData(event.currentTarget))
    if (!data.due_date) data.due_date = null
    save.mutate(data)
  }}>
    {!item && <label className="span">{copy('UUID de asociación activo–CVE', 'Asset–CVE association UUID')}<input name="association_id" required minLength={36} maxLength={36} /></label>}
    <label className="span">{copy('Título', 'Title')}<input required name="title" maxLength={160} defaultValue={item?.title} /></label>
    <label>{copy('Responsable', 'Assignee')}<input name="assignee" maxLength={120} defaultValue={item?.assignee} /></label>
    <label>{copy('Fecha límite', 'Due date')}<input type="date" name="due_date" defaultValue={item?.due_date ?? ''} /></label>
    <label>{copy('Prioridad', 'Priority')}<select name="priority" defaultValue={item?.priority ?? 'UNKNOWN'}>{priorities.map((p) => <option value={p} key={p}>{t('priority.' + p)}</option>)}</select></label>
    {item && <label>{copy('Estado', 'Status')}<select name="status" defaultValue={item.status}>{ticketStates.map((s) => <option key={s} value={s}>{t('state.' + s)}</option>)}</select></label>}
    <label className="span">{copy('Descripción', 'Description')}<textarea name="description" maxLength={6000} defaultValue={item?.description} /></label>
    <label className="span">{copy('Evidencia', 'Evidence')}<textarea name="evidence" maxLength={6000} defaultValue={item?.evidence} /></label>
    <div className="span"><Failure error={save.error} /><button className="button primary" disabled={save.isPending}>{copy('Guardar ticket', 'Save ticket')}</button></div>
  </form>
}

function Tickets() {
  const { copy, date, t } = useCopy()
  const canWrite = usePermission('operations:write')
  const client = useQueryClient()
  const [status, setStatus] = useState('')
  const [offset, setOffset] = useState(0)
  const [current, setCurrent] = useState<string | null>(null)
  const [newTicket, setNewTicket] = useState(false)
  const [editing, setEditing] = useState(false)
  const list = useQuery({ queryKey: ['operations', 'tickets', status, offset], queryFn: () =>
    api<Page<Ticket>>('/tickets?' + new URLSearchParams({ limit: '25', offset: String(offset), ...(status ? { status } : {}) })) })
  const detail = useQuery({ queryKey: ['operations', 'tickets', current], enabled: Boolean(current),
    queryFn: () => api<Ticket>('/tickets/' + current) })
  const comment = useMutation({
    mutationFn: (body: string) => api('/tickets/' + current + '/comments', json({ body })),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ['operations', 'tickets', current] }) },
  })
  const columns: ColumnDef<Ticket>[] = [
    { accessorKey: 'title', header: copy('Ticket', 'Ticket'), cell: ({ row }) => <button className="table-link" onClick={() => { setEditing(false); setCurrent(row.original.id) }}>{row.original.title}</button> },
    { accessorKey: 'status', header: copy('Estado', 'Status'), cell: ({ row }) => <Badge value={row.original.status} /> },
    { accessorKey: 'priority', header: copy('Prioridad', 'Priority'), cell: ({ row }) => <Badge value={row.original.priority} category /> },
    { accessorKey: 'assignee', header: copy('Responsable', 'Assignee') },
    { accessorKey: 'due_date', header: copy('Fecha límite', 'Due date'), cell: ({ row }) => date(row.original.due_date) },
  ]
  return <Panel title={copy('Tickets de remediación', 'Remediation tickets')}
    actions={canWrite && <button className="button primary" onClick={() => setNewTicket(true)}><Plus size={16} />{copy('Nuevo ticket', 'New ticket')}</button>}>
    <div className="toolbar"><select value={status} aria-label={copy('Filtrar estado', 'Filter status')} onChange={(e) => { setStatus(e.target.value); setOffset(0) }}>
      <option value="">{copy('Todos los estados', 'All statuses')}</option>{ticketStates.map((s) => <option key={s} value={s}>{t('state.' + s)}</option>)}</select></div>
    {list.isPending && <Busy />}<Failure error={list.error} />
    {list.data && <><DataTable columns={columns} rows={list.data.items} empty={copy('Sin tickets para este filtro.', 'No tickets match this filter.')} />
      <Paginator total={list.data.total} limit={25} offset={offset} onChange={setOffset} /></>}
    <Modal open={newTicket} onOpenChange={setNewTicket} title={copy('Nuevo ticket', 'New ticket')} description={copy('Registra un seguimiento de remediación.', 'Create a remediation follow-up.')} wide>
      <TicketEditor close={() => setNewTicket(false)} />
    </Modal>
    <Modal open={current !== null} onOpenChange={(open) => { if (!open) setCurrent(null) }} title={detail.data?.title ?? copy('Ticket', 'Ticket')}
      description={detail.data?.association_id ?? ''} wide>
      {detail.isPending && <Busy />}<Failure error={detail.error ?? comment.error} />
      {detail.data && <div className="grid-stack">
        {editing ? <TicketEditor item={detail.data} close={() => setEditing(false)} /> : <>
          <div className="inline"><Badge value={detail.data.status} /><Badge value={detail.data.priority} category />
            {canWrite && <button className="button" onClick={() => setEditing(true)}>{copy('Editar ticket', 'Edit ticket')}</button>}</div>
          <p className="article">{detail.data.description}</p>
          <p className="article">{detail.data.evidence}</p>
          <details><summary>{copy('Historial', 'History')}</summary>{detail.data.history?.map((row) => <div key={row.id}><p className="muted">{date(row.created_at)}</p><pre className="code-block">{JSON.stringify(row.changes, null, 2)}</pre></div>)}</details>
          <h3>{copy('Comentarios', 'Comments')}</h3>
          {detail.data.comments?.map((row) => <div className="notice" key={row.id}>{row.body} <small>{date(row.created_at)}</small></div>)}
          {canWrite && <form className="form-stack" onSubmit={(event) => {
            event.preventDefault(); const form = event.currentTarget
            comment.mutate(String(new FormData(form).get('body')), { onSuccess: () => form.reset() })
          }}>
            <label>{copy('Añadir comentario', 'Add comment')}<textarea name="body" required maxLength={4000} /></label>
            <button className="button" disabled={comment.isPending}>{copy('Guardar comentario', 'Save comment')}</button>
          </form>}
        </>}
      </div>}
    </Modal>
  </Panel>
}

function Alerts() {
  const { copy, date, t } = useCopy()
  const canWrite = usePermission('operations:write')
  const client = useQueryClient()
  const [kind, setKind] = useState('')
  const [offset, setOffset] = useState(0)
  const [current, setCurrent] = useState<Alert | null>(null)
  const list = useQuery({ queryKey: ['operations', 'alerts', kind, offset], queryFn: () =>
    api<Page<Alert>>('/alerts?' + new URLSearchParams({ limit: '25', offset: String(offset), ...(kind ? { kind } : {}) })) })
  const update = useMutation({ mutationFn: (status: string) => api('/alerts/' + current?.id, json({ status }, 'PATCH')),
    onSuccess: () => { setCurrent(null); void client.invalidateQueries({ queryKey: ['operations'] }); void client.invalidateQueries({ queryKey: ['overview'] }) } })
  const columns: ColumnDef<Alert>[] = [
    { accessorKey: 'kind', header: copy('Tipo', 'Type'), cell: ({ row }) => <button className="table-link" onClick={() => setCurrent(row.original)}><Badge value={row.original.kind} /></button> },
    { accessorKey: 'status', header: copy('Estado', 'Status'), cell: ({ row }) => <Badge value={row.original.status} /> },
    { accessorKey: 'association_id', header: copy('Asociación', 'Association'), cell: ({ row }) => <code>{row.original.association_id}</code> },
    { accessorKey: 'created_at', header: copy('Fecha', 'Date'), cell: ({ row }) => date(row.original.created_at) },
  ]
  return <Panel title={copy('Alertas y revisiones', 'Alerts and reviews')}>
    <div className="toolbar"><select value={kind} aria-label={copy('Tipo de alerta', 'Alert type')} onChange={(e) => { setKind(e.target.value); setOffset(0) }}>
      <option value="">{copy('Todos los tipos', 'All types')}</option><option value="CONFIRMED">{t('state.CONFIRMED')}</option><option value="REVIEW">{t('state.REVIEW')}</option>
    </select></div>
    {list.isPending && <Busy />}<Failure error={list.error} />
    {list.data && <><DataTable columns={columns} rows={list.data.items} empty={copy('Sin alertas para este filtro.', 'No alerts match this filter.')} />
      <Paginator total={list.data.total} limit={25} offset={offset} onChange={setOffset} /></>}
    <Modal open={current !== null} onOpenChange={(open) => { if (!open) setCurrent(null) }} title={copy('Detalle de alerta', 'Alert details')} description={current?.assessment_id ?? ''}>
      {current && <div className="grid-stack">
        <div className="inline"><Badge value={current.kind} /><Badge value={current.status} /></div>
        <ul className="list-clean">{current.reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>
        {canWrite && <form className="form-stack" onSubmit={(event) => { event.preventDefault(); update.mutate(String(new FormData(event.currentTarget).get('status'))) }}>
          <label>{copy('Estado', 'Status')}<select name="status" defaultValue={current.status}>{['PENDING', 'ACKNOWLEDGED', 'CLOSED'].map((s) => <option value={s} key={s}>{t('state.' + s)}</option>)}</select></label>
          <Failure error={update.error} /><button className="button primary" disabled={update.isPending}>{copy('Guardar estado', 'Save status')}</button>
        </form>}
      </div>}
    </Modal>
  </Panel>
}

function Assessments() {
  const { copy, date } = useCopy()
  const [offset, setOffset] = useState(0)
  const [item, setItem] = useState<Assessment | null>(null)
  const query = useQuery({ queryKey: ['operations', 'assessments', offset], queryFn: () => api<Page<Assessment>>('/risk/assessments?limit=25&offset=' + offset) })
  const columns: ColumnDef<Assessment>[] = [
    { accessorKey: 'id', header: copy('Evaluación', 'Assessment'), cell: ({ row }) => <button className="table-link mono" onClick={() => setItem(row.original)}>{row.original.id}</button> },
    { accessorKey: 'priority', header: copy('Prioridad', 'Priority'), cell: ({ row }) => <Badge value={row.original.priority} category /> },
    { accessorKey: 'alert', header: copy('Alerta', 'Alert'), cell: ({ row }) => <Badge value={row.original.alert} /> },
    { accessorKey: 'created_at', header: copy('Fecha', 'Date'), cell: ({ row }) => date(row.original.created_at) },
  ]
  return <Panel title={copy('Evaluaciones históricas', 'Assessment history')}>
    {query.isPending && <Busy />}<Failure error={query.error} />
    {query.data && <><DataTable columns={columns} rows={query.data.items} empty={copy('No hay evaluaciones guardadas.', 'No saved assessments.')} />
      <Paginator total={query.data.total} limit={25} offset={offset} onChange={setOffset} /></>}
    <Modal open={item !== null} onOpenChange={(open) => { if (!open) setItem(null) }} wide title={copy('Evaluación y procedencia', 'Assessment and provenance')} description={item?.id ?? ''}>
      <pre className="code-block">{JSON.stringify(item, null, 2)}</pre>
    </Modal>
  </Panel>
}

function AuditLog() {
  const { copy, date } = useCopy()
  const [q, search] = useState('')
  const [offset, setOffset] = useState(0)
  const [id, setId] = useState<string | null>(null)
  const query = useQuery({ queryKey: ['operations', 'audit', q, offset], queryFn: () =>
    api<Page<AuditRow>>('/audit-logs?' + new URLSearchParams({ limit: '25', offset: String(offset), q })) })
  const detail = useQuery({ queryKey: ['operations', 'audit', id], enabled: Boolean(id),
    queryFn: () => api<AuditRow>('/audit-logs/' + id) })
  const download = useMutation({ mutationFn: () => downloadApi('/audit-logs/export?q=' + encodeURIComponent(q), 'audit-logs.csv') })
  const columns: ColumnDef<AuditRow>[] = [
    { accessorKey: 'action', header: copy('Acción', 'Action'), cell: ({ row }) => <button className="table-link" onClick={() => setId(row.original.id)}>{row.original.action}</button> },
    { accessorKey: 'module', header: copy('Módulo', 'Module') },
    { accessorKey: 'outcome', header: copy('Resultado', 'Outcome'), cell: ({ row }) => <Badge value={row.original.outcome} /> },
    { accessorKey: 'created_at', header: copy('Fecha', 'Date'), cell: ({ row }) => date(row.original.created_at) },
  ]
  return <Panel title={copy('Bitácora de auditoría', 'Audit log')}
    actions={<button className="button" disabled={download.isPending} onClick={() => download.mutate()}><Download size={16} /> CSV</button>}>
    <div className="toolbar"><input value={q} aria-label={copy('Buscar acción', 'Search action')} placeholder={copy('Buscar acción', 'Search action')} onChange={(e) => { search(e.target.value); setOffset(0) }} /></div>
    {query.isPending && <Busy />}<Failure error={query.error ?? download.error} />
    {query.data && <><DataTable columns={columns} rows={query.data.items} empty={copy('Sin eventos para esta consulta.', 'No events match this query.')} />
      <Paginator total={query.data.total} limit={25} offset={offset} onChange={setOffset} /></>}
    <Modal open={id !== null} onOpenChange={(open) => { if (!open) setId(null) }} wide title={copy('Evento de auditoría', 'Audit event')} description={id ?? ''}>
      {detail.isPending && <Busy />}<Failure error={detail.error} />
      {detail.data && <pre className="code-block">{JSON.stringify(detail.data, null, 2)}</pre>}
    </Modal>
  </Panel>
}

export function Operations() {
  const { copy, t } = useCopy()
  const audit = usePermission('audit:read')
  return <>
    <PageHead title={t('operations')} description={copy('Supervisa alertas, remediación y decisiones históricas.', 'Monitor alerts, remediation and historical decisions.')} />
    <Tabs.Root defaultValue="alerts">
      <Tabs.List className="tabs" aria-label={t('operations')}>
        <Tabs.Trigger value="alerts">{copy('Alertas', 'Alerts')}</Tabs.Trigger>
        <Tabs.Trigger value="tickets">Tickets</Tabs.Trigger>
        <Tabs.Trigger value="assessments">{copy('Evaluaciones', 'Assessments')}</Tabs.Trigger>
        {audit && <Tabs.Trigger value="audit">{copy('Bitácora', 'Audit log')}</Tabs.Trigger>}
      </Tabs.List>
      <Tabs.Content value="alerts"><Alerts /></Tabs.Content>
      <Tabs.Content value="tickets"><Tickets /></Tabs.Content>
      <Tabs.Content value="assessments"><Assessments /></Tabs.Content>
      {audit && <Tabs.Content value="audit"><AuditLog /></Tabs.Content>}
    </Tabs.Root>
  </>
}

export function Sources() {
  const { copy, date } = useCopy()
  const sync = usePermission('sources:sync')
  const client = useQueryClient()
  const [offset, turn] = useState(0)
  const sources = useQuery({ queryKey: ['sources'], queryFn: () => api<{ mode: string; items: Source[] }>('/sources') })
  const runs = useQuery({ queryKey: ['sync-runs', offset], queryFn: () => api<Page<Run>>('/sync-runs?limit=25&offset=' + offset) })
  const refresh = useMutation({ mutationFn: (name: string) => api('/sources/' + name + '/sync', { method: 'POST' }),
    onSettled: () => {
      for (const key of ['sources', 'sync-runs', 'overview', 'vulnerabilities']) void client.invalidateQueries({ queryKey: [key] })
    } })
  const columns: ColumnDef<Run>[] = [
    { accessorKey: 'source_id', header: copy('Fuente', 'Source'), cell: ({ row }) => sources.data?.items.find((s) => s.id === row.original.source_id)?.label ?? '—' },
    { accessorKey: 'status', header: copy('Estado', 'Status'), cell: ({ row }) => <Badge value={row.original.status} /> },
    { accessorKey: 'mode', header: copy('Modo', 'Mode') },
    { accessorKey: 'count', header: copy('Registros', 'Records') },
    { accessorKey: 'created_at', header: copy('Fecha', 'Date'), cell: ({ row }) => date(row.original.created_at) },
    { accessorKey: 'error', header: copy('Detalle', 'Details') },
  ]
  return <div className="grid-stack">
    <PageHead title={copy('Fuentes de inteligencia', 'Intelligence sources')} description={copy('Actualiza las señales y consulta el historial de sincronización.', 'Refresh signals and review sync history.')} />
    <Panel title={copy('Estado de fuentes', 'Source status')} detail={sources.data?.mode === 'offline'
      ? copy('Modo offline con datos sintéticos de demostración.', 'Offline mode with synthetic demonstration data.')
      : copy('La sincronización consulta los proveedores oficiales.', 'Sync queries the official providers.')}>
      {sources.isPending && <Busy />}<Failure error={sources.error ?? refresh.error} />
      <dl className="value-list">{sources.data?.items.map((s) => <div key={s.id}><dt>{s.label}</dt>
        <dd className="inline">{s.last_success ? [date(s.last_success), s.synchronized_mode].join(' · ') : copy('Sin sincronizar', 'Pending sync')}
          {sync && <button className="button" disabled={refresh.isPending} onClick={() => refresh.mutate(s.name)}><RefreshCw size={14} />{copy('Sincronizar', 'Sync')}</button>}</dd></div>)}</dl>
    </Panel>
    <Panel title={copy('Historial de sincronización', 'Sync history')}>
      {runs.isPending && <Busy />}<Failure error={runs.error} />
      {runs.data && <><DataTable columns={columns} rows={runs.data.items} empty={copy('Ninguna sincronización registrada.', 'No sync runs recorded.')} />
        <Paginator total={runs.data.total} limit={25} offset={offset} onChange={turn} /></>}
    </Panel>
  </div>
}

export function Users() {
  const { copy } = useCopy()
  const client = useQueryClient()
  const [editor, setEditor] = useState<User | 'new' | null>(null)
  const [offset, setOffset] = useState(0)
  const query = useQuery({ queryKey: ['users', offset], queryFn: () => api<User[]>('/users?limit=25&offset=' + offset) })
  const save = useMutation({ mutationFn: (data: Record<string, FormDataEntryValue | boolean>) =>
    api(editor && editor !== 'new' ? '/users/' + editor.id : '/users', json(data, editor && editor !== 'new' ? 'PATCH' : 'POST')),
    onSuccess: () => { setEditor(null); void client.invalidateQueries({ queryKey: ['users'] }) } })
  const columns: ColumnDef<User>[] = [
    { accessorKey: 'name', header: copy('Nombre', 'Name'), cell: ({ row }) => <button className="table-link" onClick={() => { save.reset(); setEditor(row.original) }}>{row.original.name}</button> },
    { accessorKey: 'email', header: copy('Correo', 'Email') },
    { accessorKey: 'roles', header: copy('Roles', 'Roles'), cell: ({ row }) => row.original.roles.join(', ') },
    { accessorKey: 'enabled', header: copy('Estado', 'Status'), cell: ({ row }) => row.original.enabled ? copy('Habilitada', 'Enabled') : copy('Suspendida', 'Disabled') },
  ]
  return <>
    <PageHead title={copy('Administración de usuarios', 'User administration')}
      actions={<button className="button primary" onClick={() => { save.reset(); setEditor('new') }}><Plus size={16} />{copy('Crear usuario', 'Create user')}</button>} />
    <Panel title={copy('Cuentas y roles', 'Accounts and roles')}>
      {query.isPending && <Busy />}<Failure error={query.error} />
      {query.data ? <>
        <DataTable columns={columns} rows={query.data} empty={copy('No hay cuentas en esta página.', 'No accounts on this page.')} />
        <div className="pagination"><button className="button" disabled={!offset} onClick={() => setOffset((n) => Math.max(0, n - 25))}>{copy('Anterior', 'Previous')}</button>
          <button className="button" disabled={query.data.length < 25} onClick={() => setOffset((n) => n + 25)}>{copy('Siguiente', 'Next')}</button></div>
      </> : !query.isPending && <Empty>{copy('Las cuentas no están disponibles.', 'Accounts are unavailable.')}</Empty>}
    </Panel>
    <Modal open={editor !== null} onOpenChange={(open) => { if (!open) setEditor(null) }} title={editor === 'new' ? copy('Crear usuario', 'Create user') : copy('Cambiar acceso', 'Update access')}
      description={editor && editor !== 'new' ? editor.email : copy('Asigna un rol a la cuenta nueva.', 'Assign a role to the new account.')}>
      <form className="form-stack" onSubmit={(event) => {
        event.preventDefault()
        const data: Record<string, FormDataEntryValue | boolean> = Object.fromEntries(new FormData(event.currentTarget))
        if (editor && editor !== 'new') data.enabled = data.enabled === 'on'
        save.mutate(data)
      }}>
        {editor === 'new' ? <>
          <label>{copy('Nombre', 'Name')}<input required name="name" maxLength={120} /></label>
          <label>{copy('Correo', 'Email')}<input required name="email" type="email" /></label>
          <label>{copy('Contraseña', 'Password')}<input required name="password" type="password" minLength={12} maxLength={256} autoComplete="new-password" /></label>
        </> : <label className="check"><input type="checkbox" name="enabled" defaultChecked={editor?.enabled} />{copy('Cuenta habilitada', 'Account enabled')}</label>}
        <label>{copy('Rol', 'Role')}<select name="role" defaultValue={editor && editor !== 'new' ? editor.roles[0] : 'ANALYST'}>
          {roles.map((role) => <option key={role}>{role}</option>)}</select></label>
        <Failure error={save.error} /><button className="button primary" disabled={save.isPending}>{copy('Guardar', 'Save')}</button>
      </form>
    </Modal>
  </>
}
