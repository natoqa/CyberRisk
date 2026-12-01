import { useEffect, useState } from 'react'
import * as Tabs from '@radix-ui/react-tabs'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, FlaskConical, ShieldCheck } from 'lucide-react'
import { Chart, decimal } from '../components/Chart'
import { Badge, Busy, Empty, Failure, Modal, PageHead, Panel } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, ApiError, downloadJson, json } from '../services/api'
import { usePermission } from '../stores/session'

type Preset = 'original' | 'nominal' | 'robust'
const presets = ['original', 'nominal', 'robust'] as const
const weights = ['kev', 'epss', 'cvss', 'criticality'] as const
const thresholds = ['medium', 'high', 'critical', 'alert', 'cap', 'vmax', 'rho'] as const
type ExactField = typeof weights[number] | typeof thresholds[number]
type Config = Record<ExactField, string> & { levels: number[] }
type Interval = { lower: string; upper: string; lower_closed: boolean; upper_closed: boolean }
interface Decision { score: string; priority: string; alert: boolean; contributions: Record<string, string> }
interface Witness { k: number; e: string; v: string; c: number; decision: Decision }
interface Audit {
  reachability: { intervals_raw: [string, string][]; gaps_open: [string, string][]; unreachable: string[];
    reachable: string[]; max_non_kev: string; non_kev: string[]; witnesses: Record<string, Witness> }
  consistency: { consistent: boolean; upper_supremum_raw: string; counterexample: Witness | null }
  robustness: { applicable: boolean; L?: string; B?: string; optimal_threshold?: string; slack?: string;
    positive_interval?: Interval | null; reachable_interval?: Interval | null; reasons?: string[] }
  oracle_agrees: boolean
  coverage: Record<string, string>
  activation_objections: string[]
}
interface Simulation {
  decision: Decision | null; policy: Config; audit: Audit
  evaluation: { score: [string, string] | null; possible_priorities: string[]; alert: string;
    missing: string[]; requires_review: string[]; joint: [string, boolean][] | null }
}
interface Version { id: string; number: number; state: string; config: Config }
interface Policy { id: string; name: string; versions: Version[] }
interface Region { points: [string, string, string][]; alert: string; vmax: string }
interface ResearchCompare {
  threshold: string; audit: Audit; distribution: Record<string, number>;
  transitions_from_original: Record<string, number>;
}
const interval = (range?: Interval | null) => range ? (range.lower_closed ? '[' : '(') +
  range.lower + '; ' + range.upper + (range.upper_closed ? ']' : ')') : '∅'

function useLabels() {
  const { copy, t } = useCopy()
  return {
    preset: { original: copy('Original · t = 55', 'Original · t = 55'),
      nominal: copy('Nominal · t = 40', 'Nominal · t = 40'),
      robust: copy('Robusta · t = 43,125', 'Robust · t = 43.125') },
    field: { kev: copy('Peso KEV', 'KEV weight'), epss: copy('Peso EPSS', 'EPSS weight'),
      cvss: copy('Peso CVSS', 'CVSS weight'), criticality: copy('Peso criticidad', 'Criticality weight'),
      medium: t('priority.MEDIUM'), high: t('priority.HIGH'), critical: t('priority.CRITICAL'),
      alert: copy('Umbral de alerta', 'Alert threshold'), cap: copy('Tope del índice', 'Score cap'),
      vmax: copy('CVSS máximo', 'Maximum CVSS'), rho: copy('Perturbación relativa (ρ)', 'Relative perturbation (ρ)') },
    objection: {
      UNREACHABLE_PRIORITIES: copy('Categorías inalcanzables', 'Unreachable priorities'),
      ALERT_CONTRADICTION: copy('Alta o Crítica sin alerta', 'High or Critical without alert'),
      ORACLE_DISAGREEMENT: copy('Discrepancia con el oráculo', 'Oracle discrepancy'),
      ROBUSTNESS_REQUIREMENT_FAILED: copy('Umbral fuera del intervalo robusto', 'Threshold outside the robust interval'),
      DISCONNECTED_NON_KEV_DOMAIN: copy('Dominio no‑KEV desconectado', 'Disconnected non-KEV domain'),
      MEDIUM_OUTSIDE_REQUIRED_INTERIOR: copy('El umbral Media queda fuera del dominio requerido', 'Medium threshold falls outside the required domain'),
      MAXIMUM_REACHES_CRITICAL_THRESHOLD: copy('El máximo no‑KEV alcanza el umbral Crítica', 'The non-KEV maximum reaches the Critical threshold'),
    } as Record<string, string>,
  }
}

function Fields({ value, set }: { value: Config; set: (config: Config) => void }) {
  const { copy } = useCopy()
  const { field } = useLabels()
  return <div className="form-grid">
    {[...weights, ...thresholds].map((key) => <label key={key}>{field[key]}
      <input className="mono" value={value[key]} onChange={(e) => set({ ...value, [key]: e.target.value })} required /></label>)}
    <fieldset className="span"><legend>{copy('Criticidades permitidas', 'Allowed criticalities')}</legend>
      <div className="inline">{[1, 2, 3, 4, 5].map((c) => <label className="check" key={c}><input type="checkbox"
        checked={value.levels.includes(c)} onChange={(e) => set({ ...value, levels: e.target.checked ? [...value.levels, c].sort() : value.levels.filter((x) => x !== c) })} />{c}</label>)}</div>
    </fieldset>
  </div>
}

function AuditResult({ result }: { result: Audit }) {
  const { copy, t, number } = useCopy()
  const { objection } = useLabels()
  const { reachability: reach, consistency, robustness: robust } = result
  const witness = consistency.counterexample
  return <div className="grid-stack">
    <Panel title={copy('Auditoría formal', 'Formal audit')} actions={<span className="badge tone-certain"><ShieldCheck size={13} style={{ display: 'inline' }} /> {result.oracle_agrees ? copy('Oráculo concordante', 'Oracle agreement') : copy('Discrepancia', 'Disagreement')}</span>}>
      <dl className="value-list">
        <div><dt>{copy('Unión no‑KEV', 'Non-KEV union')}</dt><dd className="mono">{reach.intervals_raw.map(([a, b]) => `[${a}; ${b}]`).join(' ∪ ')}</dd></div>
        <div><dt>{copy('Huecos abiertos', 'Open gaps')}</dt><dd className="mono">{reach.gaps_open.map(([a, b]) => `(${a}; ${b})`).join(' ∪ ') || '∅'}</dd></div>
        <div><dt>{copy('Categorías alcanzables', 'Reachable categories')}</dt><dd className="inline">{reach.reachable.map((p) => <Badge key={p} value={p} category />)}</dd></div>
        <div><dt>{copy('Categorías inalcanzables', 'Unreachable categories')}</dt><dd>{reach.unreachable.map((p) => t('priority.' + p)).join(', ') || '∅'}</dd></div>
        <div><dt>{copy('Supremo sin alerta', 'No-alert supremum')} (U)</dt><dd className="mono">{consistency.upper_supremum_raw}</dd></div>
        <div><dt>{copy('Alta o Crítica implica alerta', 'High or Critical implies alert')}</dt><dd>{consistency.consistent ? copy('Se cumple', 'Holds') : copy('Contradicción', 'Contradiction')}</dd></div>
      </dl>
      <div className="panel-body">
        {result.activation_objections.map((item) => <p className="notice danger" key={item}>{objection[item] ?? item}</p>)}
        {witness && <p className="notice danger"><span>{copy('Contraejemplo', 'Counterexample')} <code>K={witness.k}, E={witness.e}, V={witness.v}, C={witness.c}, R={witness.decision.score}</code> · <Badge value={witness.decision.priority} category /> · {copy('Sin alerta', 'No alert')}</span></p>}
        <details><summary>{copy('Testigos y cobertura geométrica', 'Witnesses and geometric coverage')}</summary>
          <dl className="value-list">{Object.entries(result.coverage).map(([key, share]) => <div key={key}><dt>{t('priority.' + key)}</dt>
            <dd>{number(decimal(share), { style: 'percent', maximumFractionDigits: 2 })} · <code>{share}</code></dd></div>)}</dl>
          <ul className="list-clean">{Object.entries(reach.witnesses).map(([key, entry]) => <li key={key}>{t('priority.' + key)} <code>K={entry.k}, E={entry.e}, V={entry.v}, C={entry.c}, R={entry.decision.score}</code></li>)}</ul>
        </details>
      </div>
    </Panel>
    <Panel title={copy('Síntesis robusta', 'Robust synthesis')} detail={copy('Alcanzabilidad y cobertura geométrica para toda la caja de pesos.', 'Reachability and geometric coverage across the weight box.')}>
      {robust.applicable ? <dl className="value-list">
        <div><dt>L / B</dt><dd className="mono">{robust.L} / {robust.B}</dd></div>
        <div><dt>{copy('Con cobertura positiva', 'With positive coverage')}</dt><dd className="mono">{interval(robust.positive_interval)}</dd></div>
        <div><dt>{copy('Con alcanzabilidad', 'With reachability')}</dt><dd className="mono">{interval(robust.reachable_interval)}</dd></div>
        <div><dt>{copy('Máxima holgura', 'Maximum slack')}</dt><dd className="mono">{robust.optimal_threshold ?? '—'}{robust.slack && ' ± ' + robust.slack}</dd></div>
      </dl> : <ul className="list-clean panel-body">{robust.reasons?.map((reason) => <li key={reason}>{objection[reason] ?? reason}</li>)}</ul>}
    </Panel>
  </div>
}

function Simulator() {
  const { copy, t } = useCopy()
  const { preset: labels } = useLabels()
  const [preset, setPreset] = useState<Preset>('nominal')
  const [config, setConfig] = useState<Config | undefined>()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<Config | undefined>()
  const [k, setK] = useState('0')
  const [e, setE] = useState('0.6')
  const [v, setV] = useState('10')
  const [c, setC] = useState('5')
  const [missingE, setMissingE] = useState(false)
  const [missingV, setMissingV] = useState(false)
  const [mapOpen, setMapOpen] = useState(false)
  const fields = useQuery({ queryKey: ['presets'], queryFn: () => api<Record<Preset, Config>>('/public/presets') })
  const input = JSON.stringify({ preset, config, k: k === '' ? null : Number(k),
    e: missingE || !e ? null : e, v: missingV || !v ? null : v, c: c === '' ? null : Number(c) })
  const [stableInput, setStableInput] = useState(input)
  useEffect(() => { const id = setTimeout(() => setStableInput(input), 260); return () => clearTimeout(id) }, [input])
  const evaluation = useQuery({ queryKey: ['simulate', stableInput],
    queryFn: () => api<Simulation>('/public/simulate', { method: 'POST', body: stableInput }) })
  const levels = (config ?? fields.data?.[preset])?.levels ?? [1, 2, 3, 4, 5]
  const vmax = decimal((config ?? fields.data?.[preset])?.vmax ?? '10')
  const map = useQuery({ queryKey: ['map', preset, config, k, c], enabled: mapOpen && k !== '' && c !== '',
    queryFn: () => api<Region>('/public/regions', json({ preset, config, k: Number(k), c: Number(c) })) })
  const output = evaluation.data
  const result = output?.evaluation
  const score = result?.score
  const color: Record<string, string> = { LOW: '#269572', MEDIUM: '#bd8f29', HIGH: '#d3642c', CRITICAL: '#bd465a' }
  return <div className="lab-grid">
    <Panel title={copy('Entradas del simulador', 'Simulator inputs')} detail={copy('Evaluación exacta en el motor Python.', 'Exact evaluation in the Python engine.')}>
      <div className="form-stack panel-body">
        <label>{copy('Política', 'Policy')}<select value={preset} onChange={(event) => {
          const next = event.target.value as Preset; setPreset(next); setConfig(undefined)
          if (v && decimal(v) > 10) setV('10')
          if (c && !((fields.data?.[next].levels ?? [1, 2, 3, 4, 5]).includes(Number(c)))) setC('5')
        }}>{presets.map((key) => <option key={key} value={key}>{labels[key]}</option>)}</select></label>
        <div className="form-grid">
          <label>KEV<select value={k} onChange={(event) => setK(event.target.value)}><option value="0">{copy('Ausencia confirmada', 'Confirmed absent')}</option><option value="1">{copy('Presente', 'Present')}</option><option value="">{copy('Desconocido', 'Unknown')}</option></select></label>
          <label>{copy('Criticidad', 'Criticality')}<select value={c} onChange={(event) => setC(event.target.value)}>{levels.map((level) => <option key={level} value={level}>{level}</option>)}<option value="">{copy('Desconocida', 'Unknown')}</option></select></label>
        </div>
        <label>EPSS<input value={e} disabled={missingE} onChange={(event) => setE(event.target.value)} inputMode="decimal" /></label>
        <input aria-label="EPSS" type="range" min="0" max="1" step="0.01" value={decimal(e)} disabled={missingE} onChange={(event) => setE(event.target.value)} />
        <label className="check"><input type="checkbox" checked={missingE} onChange={(event) => setMissingE(event.target.checked)} />{copy('EPSS ausente', 'Missing EPSS')}</label>
        <label>CVSS<input value={v} disabled={missingV} onChange={(event) => setV(event.target.value)} inputMode="decimal" /></label>
        <input aria-label="CVSS" type="range" min="0" max={vmax} step="0.1" value={decimal(v)} disabled={missingV} onChange={(event) => setV(event.target.value)} />
        <label className="check"><input type="checkbox" checked={missingV} onChange={(event) => setMissingV(event.target.checked)} />{copy('CVSS ausente', 'Missing CVSS')}</label>
        <div className="input-actions">
          <button className="button" disabled={!fields.data} onClick={() => { setDraft(config ?? fields.data?.[preset]); setEditing(true) }}>{copy('Editar política', 'Edit policy')}</button>
          <button className="button" onClick={() => setMapOpen((value) => !value)}>{mapOpen ? copy('Ocultar mapa', 'Hide map') : copy('Ver mapa', 'View map')}</button>
        </div>
        <Failure error={fields.error} />
      </div>
    </Panel>
    <div className="grid-stack">
      <Panel title={copy('Decisión de priorización', 'Prioritization decision')}
        actions={output && <button className="icon-button" aria-label={copy('Descargar evaluación', 'Download assessment')} onClick={() => downloadJson('policy-simulation.json', output)}><Download size={16} /></button>}>
        {evaluation.isPending && <Busy />}
        <div className="panel-body">
          <Failure error={evaluation.error} />
          {result && <>
            <div className="result-line">
              <strong className="result-score">{score ? score[0] === score[1] ? score[0] : `[${score[0]}; ${score[1]}]` : '—'}</strong>
              {result.possible_priorities.map((label) => <Badge key={label} value={label} category />)}
              <Badge value={result.alert} />
            </div>
            <p className="article space-top">{copy('Índice ordinal de política. Las señales y la alerta se muestran por separado.', 'Ordinal policy index. Signals and alert status are shown separately.')}</p>
            {result.missing.length > 0 && <p className="notice">{copy('Señales pendientes', 'Missing inputs')} · {result.missing.join(', ')}</p>}
            {result.joint && <details className="space-top"><summary>{copy('Combinaciones conjuntamente factibles', 'Jointly feasible combinations')}</summary>
              <ul className="list-clean">{result.joint.map(([label, flagged]) => <li key={label + String(flagged)}>{t('priority.' + label)} · {flagged ? copy('Con alerta', 'With alert') : copy('Sin alerta', 'Without alert')}</li>)}</ul>
            </details>}
            {output.decision && <details className="space-top"><summary>{copy('Contribuciones de las señales', 'Signal contributions')}</summary>
              <dl className="value-list">{Object.entries(output.decision.contributions).map(([key, amount]) => <div key={key}><dt>{key.toUpperCase()}</dt><dd className="mono">{amount}</dd></div>)}</dl>
            </details>}
          </>}
        </div>
      </Panel>
      {mapOpen && <Panel title={copy('Regiones EPSS–CVSS', 'EPSS–CVSS regions')} detail={copy('Malla de muestra con categorías calculadas por la API. La línea discontinua indica el umbral EPSS.', 'Sample grid with API-computed categories. The dashed line marks the EPSS alert threshold.')}>
        <Failure error={map.error} />
        {map.data && <Chart label={copy('Mapa de prioridad y alerta', 'Priority and alert map')} height={310} option={{
          grid: { top: 20, bottom: 63, left: 57, right: 28 }, tooltip: { trigger: 'item' }, legend: { bottom: 0 },
          xAxis: { name: 'EPSS', type: 'value', min: 0, max: 1, nameLocation: 'middle', nameGap: 24 },
          yAxis: { name: 'CVSS', type: 'value', min: 0, max: decimal(map.data.vmax), nameLocation: 'middle', nameGap: 32 },
          series: Object.keys(color).map((label, index) => ({ type: 'scatter', name: t('priority.' + label), symbol: ['circle','diamond','rect','triangle'][index],
            symbolSize: 6, itemStyle: { color: color[label] }, data: map.data!.points.filter((p) => p[2] === label).map(([x, y]) => [decimal(x), decimal(y)]),
            ...(index === 0 ? { markLine: { silent: true, symbol: 'none', data: [{ xAxis: decimal(map.data!.alert) }] } } : {}) })),
        }} />}
      </Panel>}
      {output && <AuditResult result={output.audit} />}
    </div>
    <Modal open={editing} onOpenChange={setEditing} title={copy('Editar política', 'Edit policy')}
      description={copy('Usa decimales con punto o fracciones exactas p/q.', 'Enter decimal values with a dot or exact p/q fractions.')} wide>
      {draft && <form className="form-stack" onSubmit={(event) => {
        event.preventDefault(); setConfig(draft); setEditing(false)
        if (c && !draft.levels.includes(Number(c))) setC(draft.levels[0] ? String(draft.levels[0]) : '')
        if (decimal(v) > decimal(draft.vmax)) setV(draft.vmax)
      }}>
        <Fields value={draft} set={setDraft} />
        <label>{copy('Ajustar perturbación', 'Adjust perturbation')}<input type="range" min="0" max="0.5" step="0.01" value={decimal(draft.rho)} onChange={(event) => setDraft({ ...draft, rho: event.target.value })} /></label>
        <button className="button primary">{copy('Aplicar al simulador', 'Apply to simulator')}</button>
      </form>}
    </Modal>
  </div>
}

function Comparison() {
  const { copy, t, number } = useCopy()
  const labels = useLabels()
  const query = useQuery({ queryKey: ['policy-comparison'], queryFn: () => api<Record<Preset, ResearchCompare>>('/public/compare') })
  const keys = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
  return <div className="grid-stack">
    {query.isPending && <Busy />}<Failure error={query.error} />
    {query.data && <Panel title={copy('Comparación de políticas', 'Policy comparison')}
      detail={copy('Conteos de la cuadrícula sintética, incluida la precedencia KEV.', 'Synthetic-grid counts including KEV precedence.')}
      actions={<button className="icon-button" aria-label={copy('Descargar comparación', 'Download comparison')} onClick={() => downloadJson('policy-comparison.json', query.data)}><Download size={16} /></button>}>
      <Chart label={copy('Distribución comparada', 'Comparative distribution')} option={{
        grid: { top: 19, bottom: 66, left: 62, right: 24 }, legend: { bottom: 4 }, tooltip: { trigger: 'axis' },
        xAxis: { type: 'category', data: keys.map((key) => t('priority.' + key)) }, yAxis: { type: 'value' },
        series: presets.map((preset) => ({ type: 'bar', name: labels.preset[preset], barMaxWidth: 36,
          data: keys.map((key) => query.data![preset].distribution[key]) })),
      }} />
      <div className="table-wrap"><table><thead><tr><th>{copy('Política', 'Policy')}</th>
        <th>{copy('Umbral Alta', 'High threshold')}</th><th>{copy('Alta', 'High')}</th>
        <th>{copy('Media → Alta', 'Medium → High')}</th><th>{copy('Coherencia', 'Consistency')}</th>
        <th>{copy('Cobertura geométrica Alta', 'High geometric coverage')}</th></tr></thead>
        <tbody>{presets.map((preset) => {
          const data = query.data![preset]
          return <tr key={preset}><td>{labels.preset[preset]}</td><td className="mono">{data.threshold}</td>
            <td>{number(data.distribution.HIGH)}</td><td>{number(data.transitions_from_original['MEDIUM→HIGH'] ?? 0)}</td>
            <td>{data.audit.consistency.consistent ? copy('Correcta', 'Holds') : copy('Contradicción', 'Contradiction')}</td>
            <td>{number(decimal(data.audit.coverage.HIGH), { style: 'percent', maximumFractionDigits: 3 })}</td></tr>
        })}</tbody></table></div>
    </Panel>}
  </div>
}

function RecordedComparison() {
  const { copy, t } = useCopy()
  const [baseline, setBaseline] = useState('')
  const [candidate, setCandidate] = useState('')
  const query = useQuery({ queryKey: ['policies'], queryFn: () => api<{ items: Policy[] }>('/policies') })
  const choices = query.data?.items.flatMap((policy) => policy.versions.map((version) => ({
    id: version.id, label: policy.name + ' · v' + version.number,
  }))) ?? []
  const action = useMutation({
    mutationFn: () => api<{ impact: { evaluated_associations: number; truncated: boolean; policies: Record<string, {
      classifications: Record<string, number>; transitions: Record<string, number>; outside_policy_domain: number
    }> } }>('/policies/compare', json({ versions: [baseline, candidate], presets: [], include_asset_impact: true })),
  })
  const report = action.data?.impact
  const select = (label: string, value: string, set: (id: string) => void) => <label>{label}<select required value={value} onChange={(e) => { set(e.target.value); action.reset() }}>
    <option value="">{copy('Seleccionar', 'Select')}</option>{choices.map((version) => <option key={version.id} value={version.id}>{version.label}</option>)}
  </select></label>
  return <Panel title={copy('Impacto previo a la activación', 'Pre-activation impact')}
    detail={copy('Reclasifica las entradas históricas más recientes sin alterar las evaluaciones guardadas.', 'Reclassify the latest historical inputs and preserve the stored assessments.')}>
    <form className="form-grid panel-body" onSubmit={(e) => { e.preventDefault(); action.mutate() }}>
      {select(copy('Versión de referencia', 'Reference version'), baseline, setBaseline)}
      {select(copy('Versión candidata', 'Candidate version'), candidate, setCandidate)}
      <div className="span inline"><button className="button primary" disabled={!baseline || !candidate || baseline === candidate || action.isPending}>{copy('Calcular impacto', 'Calculate impact')}</button>
        {report && <button className="button" type="button" onClick={() => downloadJson('policy-impact.json', action.data)}><Download size={15} /> JSON</button>}</div>
    </form>
    <div className="panel-body"><Failure error={query.error ?? action.error} />
      {report && <><p className="article">{report.evaluated_associations} {copy('asociaciones con evaluación reciente', 'associations with a recent assessment')}</p>
        {report.truncated && <p className="notice">{copy('Se compararon hasta 3000 asociaciones.', 'Up to 3000 associations were compared.')}</p>}
        {Object.entries(report.policies).map(([key, item]) => <details className="space-top" key={key}>
          <summary>{choices.find((version) => version.id === key)?.label ?? key}</summary>
          <dl className="value-list">{Object.entries(item.transitions).map(([transition, count]) => {
            const [before, after] = transition.split('→')
            return <div key={transition}><dt>{t('priority.' + before)} → {t('priority.' + after)}</dt><dd>{count}</dd></div>
          })}
          <div><dt>{copy('Fuera del dominio de esta versión', 'Outside this version’s domain')}</dt><dd>{item.outside_policy_domain}</dd></div></dl>
        </details>)}</>}
    </div>
  </Panel>
}

function Versions() {
  const { copy } = useCopy()
  const canWrite = usePermission('policies:write')
  const canApprove = usePermission('policies:approve')
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['policies'], queryFn: () => api<{ items: Policy[] }>('/policies') })
  const fields = useQuery({ queryKey: ['presets'], queryFn: () => api<Record<Preset, Config>>('/public/presets') })
  const [editor, setEditor] = useState<Policy | 'new' | null>(null)
  const [name, setName] = useState('')
  const [config, setConfig] = useState<Config | null>(null)
  const [report, setReport] = useState<Audit | null>(null)
  const mutation = useMutation({
    mutationFn: ({ path, data }: { path: string; data?: unknown }) =>
      api<Audit | Version>(path, data === undefined ? { method: 'POST' } : json(data)),
    onSuccess: (response) => {
      if ('reachability' in response) setReport(response)
      setEditor(null)
      void queryClient.invalidateQueries({ queryKey: ['policies'] })
      void queryClient.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (error) => {
      if (error instanceof ApiError && error.details && typeof error.details === 'object' && 'audit' in error.details) {
        setReport(error.details.audit as Audit)
      }
    },
  })
  return <div className="grid-stack">
    <Panel title={copy('Versiones de política', 'Policy versions')}
      actions={canWrite && <button className="button primary" disabled={!fields.data} onClick={() => { setName(''); setConfig(fields.data!.nominal); setEditor('new') }}>{copy('Nueva política', 'New policy')}</button>}>
      {query.isPending && <Busy />}<div className="panel-body"><Failure error={query.error ?? mutation.error} /></div>
      {query.data?.items.length === 0 && <Empty>{copy('No hay políticas', 'No policies')}</Empty>}
      {query.data?.items.map((policy) => <div className="panel-body" key={policy.id}>
        <div className="inline"><strong>{policy.name}</strong>{canWrite && <button className="button" onClick={() => {
          setConfig(policy.versions[0]?.config ?? fields.data?.nominal ?? null); setEditor(policy)
        }}>{copy('Nueva versión', 'New version')}</button>}</div>
        <div className="table-wrap space-top"><table><thead><tr><th>{copy('Versión', 'Version')}</th><th>{copy('Estado', 'State')}</th><th>{copy('Acciones', 'Actions')}</th></tr></thead>
          <tbody>{policy.versions.map((version) => {
            const run = (action: string) => mutation.mutate({ path: `/policies/${policy.id}/${action}?version=${version.number}` })
            return <tr key={version.id}><td className="mono">v{version.number} · t={version.config.high}</td><td><Badge value={version.state} /></td><td>
              <div className="inline"><button className="button" disabled={mutation.isPending} onClick={() => run('audit')}>{copy('Auditar', 'Audit')}</button>
                {canWrite && version.state === 'DRAFT' && <button className="button" disabled={mutation.isPending} onClick={() => run('review')}>{copy('Enviar a revisión', 'Submit for review')}</button>}
                {canApprove && version.state === 'IN_REVIEW' && <button className="button" disabled={mutation.isPending} onClick={() => run('approve')}>{copy('Aprobar', 'Approve')}</button>}
                {canApprove && version.state === 'APPROVED' && <button className="button primary" disabled={mutation.isPending} onClick={() => run('activate')}>{copy('Activar', 'Activate')}</button>}
              </div></td></tr>
          })}</tbody></table></div>
      </div>)}
    </Panel>
    {report && <AuditResult result={report} />}
    <Modal open={editor !== null} onOpenChange={(open) => { if (!open) setEditor(null) }} wide
      title={editor === 'new' ? copy('Nueva política', 'New policy') : copy('Nueva versión', 'New version')}
      description={copy('Guarda una configuración exacta en estado Borrador.', 'Save an exact configuration in Draft state.')}>
      {config && <form className="form-stack" onSubmit={(event) => {
        event.preventDefault()
        if (editor === 'new') mutation.mutate({ path: '/policies', data: { name, config } })
        else if (editor) mutation.mutate({ path: `/policies/${editor.id}/versions`, data: config })
      }}>
        {editor === 'new' && <label>{copy('Nombre', 'Name')}<input required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} /></label>}
        <Fields value={config} set={setConfig} />
        <Failure error={mutation.error} />
        <button className="button primary" disabled={mutation.isPending}>{copy('Guardar borrador', 'Save draft')}</button>
      </form>}
    </Modal>
  </div>
}

export function PolicyLab() {
  const { copy } = useCopy()
  const canRead = usePermission('policies:read')
  return <>
    <PageHead label={copy('Verificación formal', 'Formal verification')} title="Policy Lab"
      description={copy('Verifica alcanzabilidad, coherencia de alertas y robustez de umbrales con aritmética racional.', 'Verify reachability, alert consistency and threshold robustness with rational arithmetic.')}
      actions={<FlaskConical size={25} className="muted" aria-hidden />} />
    <Tabs.Root defaultValue="simulator">
      <Tabs.List className="tabs" aria-label="Policy Lab">
        <Tabs.Trigger value="simulator">{copy('Simulador', 'Simulator')}</Tabs.Trigger>
        <Tabs.Trigger value="compare">{copy('Comparar políticas', 'Compare policies')}</Tabs.Trigger>
        {canRead && <Tabs.Trigger value="versions">{copy('Versiones', 'Versions')}</Tabs.Trigger>}
      </Tabs.List>
      <Tabs.Content value="simulator"><Simulator /></Tabs.Content>
      <Tabs.Content value="compare"><div className="grid-stack"><Comparison />{canRead && <RecordedComparison />}</div></Tabs.Content>
      {canRead && <Tabs.Content value="versions"><Versions /></Tabs.Content>}
    </Tabs.Root>
  </>
}
