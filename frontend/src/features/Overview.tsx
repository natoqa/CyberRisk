import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Boxes, CircleAlert, Database, Fingerprint, FlaskConical, GitCompareArrows, Layers3, ListChecks, ScanLine, ShieldCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Badge, Busy, Empty, Failure, PageHead, Panel } from '../components/ui'
import { Chart } from '../components/Chart'
import { useCopy } from '../locales/i18n'
import { api, json } from '../services/api'
import { usePermission } from '../stores/session'

const priorities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
const chartColors = { CRITICAL: '#bd4b5b', HIGH: '#d88035', MEDIUM: '#cca948', LOW: '#339a75', UNKNOWN: '#8a96a5' }

interface Source { id: string; name: string; label: string; last_success: string | null; synchronized_mode: string | null }
interface Operational {
  assets: number; associations: number; linked_unique_cves: number; priorities: Record<string, number>
  pending_alerts: number; pending_reviews: number; open_tickets: number; known_exploited: number; incomplete: number
  versions_with_audit_defects: number; assessment_timeline: { date: string; count: number }[]
  exposure_by_asset: { asset: string; count: number }[]; signal_distributions: { epss: number[]; cvss: number[] };
  sources: Source[]; active_policy: { name: string; number: number } | null
}
interface Baseline { result: { states: number; original: Record<string, number>; nominal: Record<string, number>; transitions: Record<string, number> } }
interface Formal {
  audit: { oracle_agrees: boolean; reachability: { max_non_kev: string }; robustness: {
    L: string; B: string; optimal_threshold: string; slack: string;
  } }
}
interface Oracle { result: { instances: number; agreements: number } }

export function Metric({ label, value, icon: Icon, caption }: {
  label: string; value: string; icon: LucideIcon; caption: string
}) {
  return <div className="metric">
    <div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={18} aria-hidden /></span></div>
    <strong>{value}</strong><small>{caption}</small>
  </div>
}

function SampleOverview() {
  const { copy, t, number } = useCopy()
  const base = useQuery({ queryKey: ['public', 'baseline'], queryFn: () => api<Baseline>('/public/experiments/baseline') })
  const formal = useQuery({ queryKey: ['public', 'robust'], queryFn: () => api<Formal>('/public/simulate', json({ preset: 'robust' })) })
  const oracle = useQuery({ queryKey: ['public', 'oracle'], queryFn: () => api<Oracle>('/public/experiments/oracle') })
  const results = base.data?.result
  const robust = formal.data?.audit.robustness
  const verifier = oracle.data?.result
  const series = results ? [
    { name: copy('Original · 55', 'Original · 55'), value: results.original },
    { name: copy('Nominal · 40', 'Nominal · 40'), value: results.nominal },
  ] : []
  const metric = (n: number | undefined) => n === undefined ? '—' : number(n)
  return <>
    <PageHead label={copy('Centro de operaciones', 'Operations center')} title={copy('Resumen de riesgos', 'Risk overview')}
      description={copy('Explora la evidencia científica y las decisiones de priorización del laboratorio.', 'Explore scientific evidence and policy decisions from the lab.')}
      actions={<Link className="button primary" to="/policy-lab"><FlaskConical size={17} />{copy('Abrir Policy Lab', 'Open Policy Lab')}</Link>} />
    <div className="mode-note"><FlaskConical size={16} /><strong>{copy('Laboratorio público', 'Public lab')}</strong><span>{copy('Resultados calculados a partir del espacio sintético del artículo.', 'Results computed from the article’s synthetic design space.')}</span></div>
    <div className="metric-grid">
      <Metric label={copy('Estados evaluados', 'States evaluated')} value={metric(results?.states)} icon={Layers3} caption={copy('Cuadrícula determinista', 'Deterministic grid')} />
      <Metric label={copy('Cambios de prioridad', 'Priority changes')} value={metric(results?.transitions['MEDIUM→HIGH'])} icon={GitCompareArrows} caption={copy('Media → Alta con t = 40', 'Medium → High at t = 40')} />
      <Metric label={copy('Verificación racional', 'Rational verification')} value={verifier ? number(verifier.agreements) + '/' + number(verifier.instances) : '—'} icon={ShieldCheck} caption={copy('Coincidencias con Fourier–Motzkin', 'Fourier–Motzkin agreements')} />
      <Metric label={copy('Umbral robusto', 'Robust threshold')} value={robust ? number(Number(robust.optimal_threshold), { maximumFractionDigits: 3 }) : '—'} icon={Fingerprint} caption={copy('Máxima holgura con pesos ±10 %', 'Maximum slack at ±10% weights')} />
    </div>
    <Failure error={base.error ?? formal.error ?? oracle.error} />
    <div className="overview-grid">
      <Panel title={copy('Distribución de prioridades', 'Priority distribution')}
        detail={copy('Cambios en las categorías al ajustar el umbral Alta.', 'Category changes after adjusting the High threshold.')}
        actions={<Link className="text-link" to="/research">{t('research')}</Link>}>
        {base.isPending && <Busy />}
        {results && <>
          <Chart label={copy('Comparación de categorías en la política original y nominal', 'Category comparison for original and nominal policies')}
            option={{ legend: { bottom: 5 }, grid: { top: 20, bottom: 57, left: 64, right: 23 },
              tooltip: { trigger: 'axis' }, xAxis: { type: 'category', data: priorities.map((p) => t('priority.' + p)) },
              yAxis: { type: 'value' }, series: series.map((row, index) => ({ type: 'bar', name: row.name,
                barMaxWidth: 34, itemStyle: { color: index ? '#0D9488' : '#8fa3b1', borderRadius: [3, 3, 0, 0] },
                data: priorities.map((key) => row.value[key]) })) }} />
          <div className="chart-values">{priorities.map((p) => <div key={p}><span>{t('priority.' + p)}</span><strong>{number(results.original[p])} / {number(results.nominal[p])}</strong></div>)}</div>
        </>}
      </Panel>
      <Panel title={copy('Control formal', 'Formal checks')} detail={copy('Propiedades de la política documentada', 'Properties of the documented policy')}>
        <div className="checklist">
          <div><span className="check-icon warning"><CircleAlert size={20} /></span><div><strong>{copy('Alta inalcanzable en la original', 'High unreachable in original')}</strong><p>{copy('El índice no‑KEV alcanza como máximo', 'The maximum non-KEV score is')} {formal.data?.audit.reachability.max_non_kev ?? '—'}.</p></div></div>
          <div><span className="check-icon"><ShieldCheck size={20} /></span><div><strong>{copy('Intervalo robusto para Alta', 'Robust interval for High')}</strong><p className="mono">{robust ? `[${number(Number(robust.L))}; ${number(Number(robust.B))})` : '—'}</p></div></div>
          <div><span className="check-icon"><ListChecks size={20} /></span><div><strong>{copy('Umbral de máxima holgura', 'Maximum-slack threshold')}</strong><p>{robust ? number(Number(robust.slack), { maximumFractionDigits: 3 }) : '—'} {copy('puntos de margen', 'points of slack')}</p></div></div>
        </div>
        <Link className="button panel-link" to="/policy-lab">{copy('Inspeccionar la política', 'Inspect the policy')}</Link>
      </Panel>
    </div>
    <Panel title={copy('Espacios de trabajo', 'Workspaces')}>
      <div className="workspace-links">
        <Link to="/vulnerabilities"><ScanLine size={20} /><span><strong>{t('vulnerabilities')}</strong><small>{copy('Catálogo, señales y procedencia', 'Catalog, signals and provenance')}</small></span></Link>
        <Link to="/assets"><Boxes size={20} /><span><strong>{t('assets')}</strong><small>{copy('Inventario y asociaciones activo–CVE', 'Inventory and asset–CVE associations')}</small></span></Link>
        <Link to="/research"><Database size={20} /><span><strong>{t('research')}</strong><small>{copy('Experimentos y datos reproducibles', 'Reproducible experiments and data')}</small></span></Link>
      </div>
    </Panel>
  </>
}

function WorkOverview() {
  const { copy, t, number, date } = useCopy()
  const query = useQuery({ queryKey: ['overview'], queryFn: () => api<Operational>('/overview') })
  const data = query.data
  return <>
    <PageHead label={copy('Centro de operaciones', 'Operations center')} title={copy('Resumen de riesgos', 'Risk overview')}
      description={copy('Prioridades, alertas y exposición por asociación activo–CVE.', 'Priorities, alerts and exposure across asset–CVE associations.')}
      actions={<Link className="button primary" to="/policy-lab"><FlaskConical size={17} />{copy('Abrir Policy Lab', 'Open Policy Lab')}</Link>} />
    {query.isPending && <Busy />}
    <Failure error={query.error} />
    {data && <>
      <div className="metric-grid">
        <Metric label={copy('Activos registrados', 'Registered assets')} value={number(data.assets)} icon={Boxes} caption={copy('Inventario vigente', 'Current inventory')} />
        <Metric label={copy('Asociaciones activo–CVE', 'Asset–CVE associations')} value={number(data.associations)} icon={Layers3} caption={number(data.linked_unique_cves) + copy(' CVE únicos asociados', ' unique linked CVEs')} />
        <Metric label={copy('Alertas confirmadas pendientes', 'Pending confirmed alerts')} value={number(data.pending_alerts)} icon={CircleAlert} caption={number(data.pending_reviews) + copy(' pendientes de revisión', ' awaiting review')} />
        <Metric label={copy('Tickets abiertos', 'Open tickets')} value={number(data.open_tickets)} icon={ListChecks} caption={copy('Operaciones de remediación', 'Remediation operations')} />
      </div>
      <div className="overview-grid">
        <Panel title={copy('Prioridad por asociación', 'Priority by association')} detail={copy('Última evaluación disponible', 'Most recent available assessment')}>
          {Object.values(data.priorities).some(Boolean) ? <Chart label={copy('Conteo por prioridad', 'Priority counts')} option={{
            grid: { top: 20, bottom: 44, left: 45, right: 18 }, tooltip: { trigger: 'axis' },
            xAxis: { type: 'category', data: Object.keys(chartColors).map((p) => t('priority.' + p)) }, yAxis: { type: 'value', minInterval: 1 },
            series: [{ type: 'bar', barMaxWidth: 42, data: Object.entries(chartColors).map(([p, color]) =>
              ({ value: data.priorities[p], itemStyle: { color, borderRadius: [3, 3, 0, 0] } })) }],
          }} /> : <Empty>{copy('Las evaluaciones guardadas aparecerán aquí.', 'Saved assessments will appear here.')}</Empty>}
          <div className="chart-values">{Object.keys(chartColors).map((label) => <div key={label}><Badge value={label} category /><strong>{number(data.priorities[label])}</strong></div>)}</div>
        </Panel>
        <Panel title={copy('Estado operativo', 'Operational status')}>
          <dl className="value-list">
            <div><dt>{copy('Política activa', 'Active policy')}</dt><dd>{data.active_policy ? data.active_policy.name + ' · v' + data.active_policy.number : copy('Pendiente de activación', 'Pending activation')}</dd></div>
            <div><dt>{copy('Con explotación conocida', 'With known exploitation')}</dt><dd>{number(data.known_exploited)}</dd></div>
            <div><dt>{copy('Señales incompletas', 'Incomplete signals')}</dt><dd>{number(data.incomplete)}</dd></div>
            <div><dt>{copy('Versiones con defectos', 'Versions with audit defects')}</dt><dd>{number(data.versions_with_audit_defects)}</dd></div>
          </dl>
          <Link className="button panel-link" to="/sources">{copy('Ver fuentes', 'View sources')}</Link>
        </Panel>
      </div>
      <div className="overview-grid">
        <Panel title={copy('Evaluaciones por fecha', 'Assessments by date')}>
          {data.assessment_timeline.length ? <Chart height={210} label={copy('Evolución de evaluaciones', 'Assessment history')} option={{
            grid: { top: 16, bottom: 38, left: 40, right: 18 }, tooltip: { trigger: 'axis' },
            xAxis: { type: 'category', data: data.assessment_timeline.map((r) => date(r.date)) }, yAxis: { type: 'value', minInterval: 1 },
            series: [{ type: 'line', smooth: false, data: data.assessment_timeline.map((r) => r.count) }],
          }} /> : <Empty>{copy('Todavía no hay evaluaciones registradas.', 'No assessments have been recorded.')}</Empty>}
        </Panel>
        <Panel title={copy('Fuentes de inteligencia', 'Intelligence sources')}>
          <dl className="value-list">{data.sources.map((source) => <div key={source.id}><dt>{source.label}</dt>
            <dd>{source.last_success ? [date(source.last_success), source.synchronized_mode].filter(Boolean).join(' · ') : copy('Sin sincronizar', 'Pending sync')}</dd></div>)}</dl>
        </Panel>
      </div>
      <OperationalCharts data={data} />
    </>}
  </>
}

function OperationalCharts({ data }: { data: Operational }) {
  const { copy } = useCopy()
  const exposure = [...data.exposure_by_asset].reverse()
  const showHistogram = (kind: 'epss' | 'cvss') => {
    const counts = data.signal_distributions[kind]
    const steps = kind === 'epss' ? ['[0; 0.2)', '[0.2; 0.4)', '[0.4; 0.6)', '[0.6; 0.8)', '[0.8; 1]']
      : ['[0; 2)', '[2; 4)', '[4; 6)', '[6; 8)', '[8; 10]']
    const label = kind.toUpperCase()
    return <Panel title={label} detail={copy('Distribución de la última evaluación por asociación.', 'Distribution of the latest assessment per association.')}>
      {counts.some(Boolean) ? <>
        <Chart height={225} label={copy('Distribución de ', 'Distribution of ') + label} option={{
          grid: { top: 18, bottom: 57, left: 40, right: 16 }, tooltip: { trigger: 'axis' },
          xAxis: { type: 'category', data: steps, axisLabel: { rotate: 22 } }, yAxis: { type: 'value', minInterval: 1 },
          series: [{ type: 'bar', barMaxWidth: 38, data: counts }],
        }} />
        <div className="chart-values">{counts.map((count, index) => <div key={index}><span>{steps[index]}</span><strong>{count}</strong></div>)}</div>
      </> : <Empty>{copy('No hay señales registradas en las evaluaciones.', 'No recorded signals in these assessments.')}</Empty>}
    </Panel>
  }
  return <>
    <div className="overview-grid">{showHistogram('cvss')}{showHistogram('epss')}</div>
    <Panel title={copy('Exposición por activo', 'Exposure by asset')} detail={copy('Hasta 12 activos con más asociaciones confirmadas.', 'Up to 12 assets with the most confirmed associations.')}>
      {exposure.length ? <Chart height={Math.max(160, 50 + exposure.length * 26)} label={copy('Asociaciones por activo', 'Associations by asset')}
        option={{ grid: { top: 12, bottom: 27, left: 160, right: 26 }, tooltip: { trigger: 'axis' },
          xAxis: { type: 'value', minInterval: 1 }, yAxis: { type: 'category', axisLabel: { width: 135, overflow: 'truncate' }, data: exposure.map((row) => row.asset) },
          series: [{ type: 'bar', barMaxWidth: 18, data: exposure.map((row) => row.count) }],
        }} /> : <Empty>{copy('No hay asociaciones activo–CVE registradas.', 'No asset–CVE associations have been recorded.')}</Empty>}
    </Panel>
  </>
}

export function Overview() {
  const hasInventory = usePermission('inventory:read')
  return hasInventory ? <WorkOverview /> : <SampleOverview />
}
