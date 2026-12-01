import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Download, Plus, Upload } from 'lucide-react'
import type { ColumnDef } from '@tanstack/react-table'
import { Badge, Busy, DataTable, Failure, Modal, PageHead, Panel, Paginator } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, downloadApi, json } from '../services/api'
import { usePermission } from '../stores/session'

export interface Page<T> { items: T[]; total: number; offset: number; limit: number }
interface Asset {
  id: string; name: string; identifier: string; kind: string; operating_system: string; department: string
  owner: string; status: string; description: string; criticality: number; software?: { product: string; version: string }[]
}
interface Link {
  id: string; cve_id?: string; evidence: string; asset_name?: string
  latest_assessment?: { priority: string; alert: string; result: { score: string[] | null } }
}
interface AssetDetail extends Asset { vulnerabilities: Link[] }
interface Signal { value: string; source: string; observed_at: string | null; created_at: string; metadata_json: Record<string, string | string[]> }
interface Vulnerability {
  id: string; cve_id: string; description: string; published_at: string | null; modified_at: string | null
  signals: Record<'CVSS' | 'EPSS' | 'KEV', Signal | undefined>; synthetic: boolean;
  products: string[]; references: { url: string; name?: string }[]
  associations?: Link[]
}
const pageLimit = 25

function readAsset(form: HTMLFormElement) {
  const fields = new FormData(form)
  const values = Object.fromEntries(fields)
  const software = String(values.software ?? '').split('\n').filter((line) => line.trim()).map((line) => {
    const [product, version = ''] = line.split('|', 2)
    return { product: product.trim(), version: version.trim() }
  })
  return { ...values, criticality: Number(values.criticality), software }
}

function AssetEditor({ asset, close }: { asset?: AssetDetail; close: () => void }) {
  const { copy } = useCopy()
  const queryClient = useQueryClient()
  const save = useMutation({
    mutationFn: (data: ReturnType<typeof readAsset>) => api(asset ? '/assets/' + asset.id : '/assets', json(data, asset ? 'PATCH' : 'POST')),
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey: ['assets'] }); void queryClient.invalidateQueries({ queryKey: ['overview'] }); close() },
  })
  const handle = (event: FormEvent<HTMLFormElement>) => { event.preventDefault(); save.mutate(readAsset(event.currentTarget)) }
  return <form className="form-grid" onSubmit={handle}>
    <label>{copy('Identificador', 'Identifier')}<input required name="identifier" maxLength={80} defaultValue={asset?.identifier} /></label>
    <label>{copy('Nombre', 'Name')}<input required name="name" maxLength={160} defaultValue={asset?.name} /></label>
    <label>{copy('Tipo', 'Type')}<input required name="kind" maxLength={60} defaultValue={asset?.kind} /></label>
    <label>{copy('Sistema operativo', 'Operating system')}<input name="operating_system" maxLength={160} defaultValue={asset?.operating_system} /></label>
    <label>{copy('Responsable', 'Owner')}<input name="owner" maxLength={120} defaultValue={asset?.owner} /></label>
    <label>{copy('Departamento', 'Department')}<input name="department" maxLength={120} defaultValue={asset?.department} /></label>
    <label>{copy('Criticidad', 'Criticality')}<select name="criticality" defaultValue={asset?.criticality ?? 3}>{[1, 2, 3, 4, 5].map((c) => <option key={c}>{c}</option>)}</select></label>
    <label>{copy('Estado', 'Status')}<select name="status" defaultValue={asset?.status ?? 'ACTIVE'}><option value="ACTIVE">{copy('Activo', 'Active')}</option><option value="MAINTENANCE">{copy('Mantenimiento', 'Maintenance')}</option><option value="RETIRED">{copy('Retirado', 'Retired')}</option></select></label>
    <label className="span">{copy('Software, un producto | versión por línea', 'Software, one product | version per line')}<textarea name="software" rows={3} defaultValue={asset?.software?.map((p) => p.product + ' | ' + p.version).join('\n')} /></label>
    <label className="span">{copy('Descripción', 'Description')}<textarea name="description" maxLength={6000} defaultValue={asset?.description} /></label>
    <div className="span"><Failure error={save.error} /><button className="button primary" disabled={save.isPending}>{copy('Guardar activo', 'Save asset')}</button></div>
  </form>
}

function AssetAssociation({ id, onChange }: { id: string; onChange: () => void }) {
  const { copy } = useCopy()
  const [open, setOpen] = useState(false)
  const action = useMutation({ mutationFn: (body: Record<string, FormDataEntryValue>) =>
    api('/assets/' + id + '/vulnerabilities', json(body)),
    onSuccess: () => { setOpen(false); onChange() },
  })
  return <><button className="button" onClick={() => setOpen((value) => !value)}>{copy('Asociar CVE', 'Link CVE')}</button>
    {open && <form className="form-stack space-top" onSubmit={(event) => {
      event.preventDefault(); action.mutate(Object.fromEntries(new FormData(event.currentTarget)))
    }}>
      <label>CVE<input name="cve_id" required pattern="[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,14}" placeholder="CVE-YYYY-NNNN" /></label>
      <label>{copy('Evidencia confirmada', 'Confirmed evidence')}<textarea name="evidence" required maxLength={3000} /></label>
      <Failure error={action.error} />
      <button className="button primary" disabled={action.isPending}>{copy('Guardar asociación', 'Save association')}</button>
    </form>}
  </>
}

export function Assets() {
  const { copy } = useCopy()
  const canWrite = usePermission('inventory:write')
  const canEvaluate = usePermission('risk:write')
  const client = useQueryClient()
  const [q, search] = useState('')
  const [criticality, setCriticality] = useState('')
  const [offset, move] = useState(0)
  const [selected, setSelected] = useState<string | null>(null)
  const [editor, setEditor] = useState<'new' | 'edit' | null>(null)
  const [archive, setArchive] = useState(false)
  const query = useQuery({ queryKey: ['assets', q, criticality, offset], queryFn: () =>
    api<Page<Asset>>('/assets?' + new URLSearchParams({ q, offset: String(offset),
      limit: String(pageLimit), ...(criticality ? { criticality } : {}) })) })
  const detail = useQuery({ queryKey: ['assets', selected], enabled: Boolean(selected),
    queryFn: () => api<AssetDetail>('/assets/' + selected) })
  const refresh = () => { void client.invalidateQueries({ queryKey: ['assets'] }); void client.invalidateQueries({ queryKey: ['overview'] }) }
  const assess = useMutation({ mutationFn: (association_id: string) =>
    api<{ result: { score: string[] | null; conclusive_priority: string | null }; alert: string }>('/risk/evaluate', json({ association_id })),
    onSuccess: () => { refresh(); void client.invalidateQueries({ queryKey: ['operations'] }) },
  })
  const retire = useMutation({ mutationFn: () => api('/assets/' + selected, { method: 'DELETE' }),
    onSuccess: () => { setSelected(null); setArchive(false); refresh() } })
  const columns: ColumnDef<Asset>[] = [
    { accessorKey: 'name', header: copy('Activo', 'Asset'), cell: ({ row }) => <button className="table-link" onClick={() => { assess.reset(); setArchive(false); setSelected(row.original.id) }}>{row.original.name}</button> },
    { accessorKey: 'identifier', header: copy('Identificador', 'Identifier'), cell: ({ row }) => <code>{row.original.identifier}</code> },
    { accessorKey: 'kind', header: copy('Tipo', 'Type') },
    { accessorKey: 'department', header: copy('Departamento', 'Department') },
    { accessorKey: 'criticality', header: copy('Criticidad', 'Criticality') },
    { accessorKey: 'status', header: copy('Estado', 'State'), cell: ({ row }) => <Badge value={row.original.status} /> },
  ]
  return <>
    <PageHead title={copy('Inventario de activos', 'Asset inventory')}
      description={copy('Gestiona criticidad, software y asociaciones con evidencia.', 'Manage criticality, software and evidence-backed associations.')}
      actions={canWrite && <button className="button primary" onClick={() => setEditor('new')}><Plus size={16} />{copy('Registrar activo', 'Register asset')}</button>} />
    <Panel title={copy('Activos registrados', 'Registered assets')}>
      <div className="toolbar">
        <input placeholder={copy('Buscar activos…', 'Search assets…')} aria-label={copy('Buscar activos', 'Search assets')} value={q} onChange={(event) => { search(event.target.value); move(0) }} />
        <select aria-label={copy('Filtrar por criticidad', 'Filter by criticality')} value={criticality} onChange={(event) => { setCriticality(event.target.value); move(0) }}>
          <option value="">{copy('Todas las criticidades', 'All criticalities')}</option>{[1, 2, 3, 4, 5].map((x) => <option key={x}>{x}</option>)}</select>
      </div>
      {query.isPending && <Busy />}<Failure error={query.error} />
      {query.data && <>
        <DataTable rows={query.data.items} columns={columns} empty={copy('No hay activos para esta consulta.', 'No assets match this query.')} />
        <Paginator total={query.data.total} offset={offset} limit={pageLimit} onChange={move} />
      </>}
    </Panel>
    <Modal open={selected !== null && editor === null} onOpenChange={(open) => { if (!open) setSelected(null) }} wide
      title={detail.data?.name ?? copy('Activo', 'Asset')} description={detail.data?.identifier ?? ''}>
      {detail.isPending && <Busy />}<Failure error={detail.error} />
      {detail.data && <div className="form-stack">
        <p className="article">{detail.data.description}</p>
        <dl className="value-list">
          <div><dt>{copy('Responsable', 'Owner')}</dt><dd>{detail.data.owner || '—'}</dd></div>
          <div><dt>{copy('Criticidad', 'Criticality')}</dt><dd>{detail.data.criticality}</dd></div>
          <div><dt>{copy('Software', 'Software')}</dt><dd>{detail.data.software?.map((p) => [p.product, p.version].filter(Boolean).join(' ')).join(', ') || '—'}</dd></div>
        </dl>
        <h3>{copy('Asociaciones activo–CVE', 'Asset–CVE associations')}</h3>
        {detail.data.vulnerabilities.map((link) => <div className="inline" key={link.id}>
          <code>{link.cve_id}</code><span className="muted">{link.evidence}</span>
          {canEvaluate && <button className="button" disabled={assess.isPending} onClick={() => assess.mutate(link.id)}>{copy('Evaluar', 'Assess')}</button>}
        </div>)}
        {assess.data && <div className="notice"><Badge value={assess.data.result.conclusive_priority} category />
          <Badge value={assess.data.alert} /><code>{assess.data.result.score?.join(' – ') ?? '—'}</code></div>}
        <Failure error={assess.error ?? retire.error} />
        {canWrite && <div className="inline">
          <button className="button" onClick={() => setEditor('edit')}>{copy('Editar', 'Edit')}</button>
          <button className="button" onClick={() => setArchive((value) => !value)}>{copy('Archivar', 'Archive')}</button>
        </div>}
        {canWrite && archive && <div className="notice"><span>{copy('Confirma el archivado de este activo.', 'Confirm archiving this asset.')}</span><button className="button" disabled={retire.isPending} onClick={() => retire.mutate()}>{copy('Confirmar', 'Confirm')}</button></div>}
        {canWrite && <AssetAssociation id={detail.data.id} onChange={refresh} />}
      </div>}
    </Modal>
    <Modal open={editor !== null} onOpenChange={(open) => { if (!open) setEditor(null) }} wide
      title={editor === 'new' ? copy('Registrar activo', 'Register asset') : copy('Editar activo', 'Edit asset')}
      description={copy('La criticidad es un entero entre 1 y 5.', 'Criticality is an integer from 1 to 5.')}>
      <AssetEditor key={editor} asset={editor === 'edit' ? detail.data : undefined} close={() => setEditor(null)} />
    </Modal>
  </>
}

function safeUrl(value: string) {
  try {
    const url = new URL(value)
    return ['https:', 'http:'].includes(url.protocol) ? url.href : null
  } catch {
    return null
  }
}

export function Vulnerabilities() {
  const { copy, date } = useCopy()
  const write = usePermission('inventory:write')
  const client = useQueryClient()
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const [offset, move] = useState(0)
  const [synthetic, demo] = useState(false)
  const [sort, setSort] = useState('cve')
  const [cvss, setCvss] = useState('')
  const [epss, setEpss] = useState('')
  const filters = { ...(cvss ? { min_cvss: cvss } : {}), ...(epss ? { min_epss: epss } : {}) }
  const [selected, select] = useState<string | null>(null)
  const [editor, edit] = useState<'new' | 'import' | null>(null)
  const [result, setResult] = useState<string | null>(null)
  const query = useQuery({ queryKey: ['vulnerabilities', q, sort, synthetic, offset, cvss, epss], queryFn: () =>
    api<Page<Vulnerability>>('/vulnerabilities?' + new URLSearchParams({ q, sort, synthetic: String(synthetic), offset: String(offset), limit: String(pageLimit), ...filters })) })
  const detail = useQuery({ queryKey: ['vulnerability', selected], enabled: selected !== null, queryFn: () => api<Vulnerability>('/vulnerabilities/' + selected) })
  const modify = useMutation({
    mutationFn: async (form: HTMLFormElement) => {
      const value = new FormData(form)
      if (editor === 'new') {
        await api('/vulnerabilities', json(Object.fromEntries(value)))
        return copy('CVE registrado.', 'CVE registered.')
      }
      const file = value.get('file')
      if (!(file instanceof File)) throw new Error('FILE_REQUIRED')
      const data = await api<{ created: number; existing: number }>('/vulnerabilities/import',
        { method: 'POST', body: file, headers: { 'Content-Type': 'text/csv' } })
      return `${data.created} ${copy('nuevos', 'created')} · ${data.existing} ${copy('existentes', 'existing')}`
    },
    onSuccess: (message) => { void client.invalidateQueries({ queryKey: ['vulnerabilities'] }); setResult(message); edit(null) },
  })
  const exportFile = useMutation({ mutationFn: () => downloadApi('/vulnerabilities/export?' +
    new URLSearchParams({ q, synthetic: String(synthetic), ...filters }), 'vulnerabilities.csv') })
  const kevStatus = (signal: Signal | undefined) => signal?.value === '1'
    ? <Badge value="CONFIRMED" /> : signal?.value === '0' ? <Badge value="RULED_OUT" /> : <Badge value="INDETERMINATE" />
  const columns: ColumnDef<Vulnerability>[] = [
    { accessorKey: 'cve_id', header: 'CVE', cell: ({ row }) => <button className="table-link mono" onClick={() => select(row.original.cve_id)}>{row.original.cve_id}</button> },
    { accessorKey: 'description', header: copy('Descripción', 'Description'), cell: ({ row }) => <span className="truncate-cell" title={row.original.description}>{row.original.description || '—'}</span> },
    { id: 'cvss', header: 'CVSS', cell: ({ row }) => <code>{row.original.signals.CVSS?.value ?? '—'}</code> },
    { id: 'epss', header: 'EPSS', cell: ({ row }) => <code>{row.original.signals.EPSS?.value ?? '—'}</code> },
    { id: 'kev', header: 'KEV', cell: ({ row }) => kevStatus(row.original.signals.KEV) },
    { accessorKey: 'published_at', header: copy('Publicación', 'Published'), cell: ({ row }) => date(row.original.published_at) },
  ]
  return <>
    <PageHead label={copy('Inteligencia de amenazas', 'Threat intelligence')} title="Vulnerability Radar"
      description={copy('Explora CVE y consulta señales con su procedencia e historial.', 'Explore CVEs and review signals with provenance and history.')}
      actions={<>
        <button className="button" disabled={exportFile.isPending} onClick={() => exportFile.mutate()}><Download size={16} /> CSV</button>
        {write && <><button className="button" onClick={() => { modify.reset(); edit('import') }}><Upload size={16} />{copy('Importar CSV', 'Import CSV')}</button>
          <button className="button primary" onClick={() => { modify.reset(); edit('new') }}><Plus size={16} />{copy('Registrar CVE', 'Register CVE')}</button></>}
      </>} />
    <Failure error={exportFile.error} />
    {result && <p className="notice" role="status">{result}</p>}
    <Panel title={copy('Catálogo de vulnerabilidades', 'Vulnerability catalog')}>
      <div className="toolbar">
        <input value={q} aria-label={copy('Buscar por CVE o descripción', 'Search by CVE or description')} placeholder={copy('Buscar CVE…', 'Search CVEs…')} maxLength={120}
          onChange={(event) => { setParams(event.target.value ? { q: event.target.value } : {}, { replace: true }); move(0) }} />
        <select value={sort} aria-label={copy('Ordenamiento', 'Sort')} onChange={(event) => { setSort(event.target.value); move(0) }}><option value="cve">CVE</option>
          <option value="published">{copy('Publicación reciente', 'Most recently published')}</option>
          <option value="cvss">CVSS ↓</option><option value="epss">EPSS ↓</option></select>
        <input value={cvss} aria-label={copy('CVSS mínimo', 'Minimum CVSS')} placeholder={copy('CVSS mínimo', 'Minimum CVSS')} inputMode="decimal" type="number" min="0" max="10" step="0.1" onChange={(e) => { setCvss(e.target.value); move(0) }} />
        <input value={epss} aria-label={copy('EPSS mínimo', 'Minimum EPSS')} placeholder={copy('EPSS mínimo', 'Minimum EPSS')} inputMode="decimal" type="number" min="0" max="1" step="0.01" onChange={(e) => { setEpss(e.target.value); move(0) }} />
        <select value={String(synthetic)} aria-label={copy('Datos', 'Data')} onChange={(event) => { demo(event.target.value === 'true'); move(0) }}>
          <option value="false">{copy('Catálogo operativo', 'Operational catalog')}</option>
          <option value="true">{copy('Demostración sintética', 'Synthetic demo')}</option>
        </select>
      </div>
      {query.isPending && <Busy />}<Failure error={query.error} />
      {query.data && <><DataTable rows={query.data.items} columns={columns} empty={copy('Sin CVE para los filtros seleccionados.', 'No CVEs match these filters.')} /><Paginator total={query.data.total} offset={offset} limit={pageLimit} onChange={move} /></>}
    </Panel>
    <Modal open={selected !== null} onOpenChange={(open) => { if (!open) select(null) }} wide
      title={selected ?? 'CVE'} description={detail.data?.synthetic ? copy('Registro sintético de demostración', 'Synthetic demonstration record') : copy('Señales y asociaciones verificadas', 'Verified signals and associations')}>
      {detail.isPending && <Busy />}<Failure error={detail.error} />
      {detail.data && <div className="grid-stack">
        <p className="article">{detail.data.description}</p>
        <div className="table-wrap"><table><thead><tr><th>{copy('Señal', 'Signal')}</th><th>{copy('Valor', 'Value')}</th><th>{copy('Fuente', 'Source')}</th><th>{copy('Observación', 'Observation')}</th></tr></thead>
          <tbody>{(['CVSS', 'EPSS', 'KEV'] as const).map((key) => {
            const signal = detail.data!.signals[key]
            return <tr key={key}><td>{key}</td><td className="mono">{key === 'KEV' ? kevStatus(signal) : signal?.value ?? '—'}</td>
              <td>{signal?.source ?? '—'}</td><td>{date(signal?.observed_at ?? signal?.created_at)}</td></tr>
          })}</tbody></table></div>
        {detail.data.signals.EPSS?.metadata_json.percentile && <p className="article">{copy('Percentil EPSS', 'EPSS percentile')} · <code>{detail.data.signals.EPSS.metadata_json.percentile}</code></p>}
        {detail.data.signals.KEV?.metadata_json.date_added && <p className="article">{copy('Incorporación al catálogo KEV', 'Added to KEV catalog')} · <code>{detail.data.signals.KEV.metadata_json.date_added}</code></p>}
        {detail.data.signals.CVSS?.metadata_json.vector && <p className="article"><code>{detail.data.signals.CVSS.metadata_json.vector}</code></p>}
        <p className="article">{copy('Publicación', 'Published')} {date(detail.data.published_at)} · {copy('Modificación', 'Modified')} {date(detail.data.modified_at)}</p>
        {detail.data.products.length > 0 && <p className="article">{copy('Productos declarados', 'Listed products')} · {detail.data.products.join(', ')}</p>}
        {detail.data.references.map((ref) => { const href = safeUrl(ref.url); return href && <a className="external" key={href} href={href} target="_blank" rel="noreferrer">{ref.name ?? href}</a> })}
        <h3>{copy('Activos asociados', 'Linked assets')}</h3>
        {detail.data.associations?.map((row) => <div className="inline" key={row.id}><span>{row.asset_name}</span><span className="muted">{row.evidence}</span>
          {row.latest_assessment && <><Badge value={row.latest_assessment.priority} category /><Badge value={row.latest_assessment.alert} /><code>{row.latest_assessment.result.score?.join(' – ')}</code></>}</div>)}
      </div>}
    </Modal>
    <Modal open={editor !== null} onOpenChange={(open) => { if (!open) edit(null) }}
      title={editor === 'new' ? copy('Registrar CVE', 'Register CVE') : copy('Importar CSV', 'Import CSV')}
      description={editor === 'new' ? copy('Introduce un identificador CVE válido.', 'Enter a valid CVE identifier.') : copy('Formato UTF‑8 con encabezados cve_id,description. Tamaño máximo 512 KiB.', 'UTF-8 format with cve_id,description headers. Maximum size 512 KiB.')}>
      <form className="form-stack" onSubmit={(event) => { event.preventDefault(); modify.mutate(event.currentTarget) }}>
        {editor === 'new' ? <>
          <label>CVE<input name="cve_id" required pattern="[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,14}" /></label>
          <label>{copy('Descripción', 'Description')}<textarea name="description" maxLength={6000} /></label>
        </> : <label>{copy('Archivo CSV', 'CSV file')}<input type="file" name="file" accept=".csv,text/csv" required /></label>}
        <Failure error={modify.error} /><button className="button primary" disabled={modify.isPending}>{copy('Guardar', 'Save')}</button>
      </form>
    </Modal>
  </>
}
