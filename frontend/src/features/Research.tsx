import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Download, Play } from 'lucide-react'
import { Chart, decimal } from '../components/Chart'
import { Busy, Empty, Failure, PageHead, Panel } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, downloadApi, downloadFile, downloadJson } from '../services/api'
import { usePermission } from '../stores/session'

type Slug = 'baseline' | 'factorial' | 'boundaries' | 'oracle' | 'missing' | 'sensitivity'
interface Experiment { id?: string; slug: Slug; engine_version: string; duration_ms: number; result: unknown }
interface Weighted { threshold: string; measure: string; coverage: string; high_mass: number; total_mass: number }
interface Sensitivity { weighted_coverage: Weighted[]; robustness: { rho: string; L: string; B: string; optimal_threshold?: string }[] }

function csvValue(value: unknown) {
  return '"' + (typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '')).replaceAll('"', '""') + '"'
}

function csv(data: unknown, slug: string) {
  const rows: Record<string, unknown>[] = Array.isArray(data) ? data : [{ result: data }]
  const fields = rows.length ? Object.keys(rows[0]) : []
  downloadFile(slug + '.csv', new Blob([fields.map(csvValue).join(',') + '\n' +
    rows.map((row) => fields.map((key) => csvValue(row[key])).join(',')).join('\n')], { type: 'text/csv' }))
}

function SensitivityCharts({ result }: { result: Sensitivity }) {
  const { copy, number } = useCopy()
  const names: Record<string, string> = {
    uniform: copy('Uniforme', 'Uniform'), low_epss: copy('EPSS bajo', 'Low EPSS'), high_epss: copy('EPSS alto', 'High EPSS'),
    high_criticality: copy('Criticidad alta', 'High criticality'), positive_dependence: copy('Dependencia positiva', 'Positive dependence'),
    negative_dependence: copy('Dependencia negativa', 'Negative dependence'),
  }
  const groups = [...new Set(result.weighted_coverage.map((row) => row.measure))]
  return <div className="grid-stack">
    <Panel title={copy('Cobertura discreta ponderada de Alta', 'Weighted discrete High coverage')}
      detail={copy('Fracciones exactas de seis medidas de diseño sobre la cuadrícula no‑KEV.', 'Exact fractions for six design measures on the non-KEV grid.')}>
      <Chart height={345} label={copy('Cobertura frente al umbral', 'Coverage versus threshold')} option={{
        grid: { top: 17, bottom: 90, left: 65, right: 24 }, legend: { bottom: 0 }, tooltip: { trigger: 'axis' },
        xAxis: { type: 'value', min: 35, max: 51, name: 't' }, yAxis: { type: 'value', axisLabel: { formatter: '{value} %' } },
        series: groups.map((group) => ({ name: names[group], type: 'line', symbol: 'circle',
          data: result.weighted_coverage.filter((row) => row.measure === group).map((row) => [decimal(row.threshold), decimal(row.coverage) * 100]) })),
      }} />
      <div className="table-wrap"><table><thead><tr><th>{copy('Medida', 'Measure')}</th><th>t</th><th>{copy('Masa Alta / total', 'High mass / total')}</th><th>{copy('Cobertura', 'Coverage')}</th></tr></thead>
        <tbody>{result.weighted_coverage.filter((r) => r.threshold === '40').map((row) =>
          <tr key={row.measure}><td>{names[row.measure]}</td><td>{row.threshold}</td><td className="mono">{row.high_mass}/{row.total_mass}</td>
            <td>{number(decimal(row.coverage), { style: 'percent', maximumFractionDigits: 2 })}</td></tr>)}</tbody></table></div>
    </Panel>
    <Panel title={copy('Sensibilidad de la caja de pesos', 'Weight-box sensitivity')}>
      <Chart label={copy('Cotas L y B y máximo de holgura', 'Bounds L and B and maximum slack')} option={{
        grid: { top: 17, bottom: 64, left: 58, right: 30 }, legend: { bottom: 5 }, tooltip: { trigger: 'axis' },
        xAxis: { type: 'value', name: 'ρ (%)' }, yAxis: { type: 'value', min: 33, max: 52 },
        series: ['L', 'B', 't*'].map((series) => ({ name: series, type: 'line', data: result.robustness.map((row) =>
          [decimal(row.rho) * 100, decimal(series === 'L' ? row.L : series === 'B' ? row.B : row.optimal_threshold) || null]) })),
      }} />
    </Panel>
  </div>
}

export function Research() {
  const { copy, number } = useCopy()
  const authenticated = usePermission('research:run')
  const [selected, setSelected] = useState<Slug>('baseline')
  const [resultsOpen, setResultsOpen] = useState(false)
  const experiment = useMutation({
    mutationFn: (slug: Slug) => authenticated
      ? api<Experiment>('/experiments/' + slug + '/run', { method: 'POST' })
      : api<Experiment>('/public/experiments/' + slug),
  })
  const exportRun = useMutation({ mutationFn: (id: string) => downloadApi('/experiment-runs/' + id + '/export', 'experiment-' + id + '.csv') })
  const catalog = useQuery({ queryKey: ['experiment-catalog'], queryFn: () =>
    api<{ items: Slug[]; engine_version: string }>('/public/experiments') })
  const dataset = useQuery({ queryKey: ['datasets-public'], queryFn: () =>
    api<{ items: { file: string; count: number; area: string; sha256: string }[] }>('/public/datasets') })
  const names: Record<Slug, string> = {
    baseline: copy('Política original y nominal', 'Original and nominal policies'),
    factorial: copy('Enumeración factorial', 'Factorial enumeration'),
    boundaries: copy('Casos de frontera', 'Boundary cases'),
    oracle: copy('Oráculo Fourier–Motzkin', 'Fourier–Motzkin oracle'),
    missing: copy('Señales ausentes', 'Missing signals'),
    sensitivity: copy('Sensibilidad y cobertura', 'Sensitivity and coverage'),
  }
  const result = experiment.data
  const lab = import.meta.env.VITE_SCIENTIFIC_LAB_URL
  return <div className="grid-stack">
    <PageHead label={copy('Investigación y reproducibilidad', 'Research and reproducibility')}
      title={copy('Laboratorio científico', 'Scientific lab')}
      description={copy('Reproduce los seis experimentos deterministas del artículo V7 y descarga los resultados exactos.', 'Reproduce six deterministic experiments from article V7 and download the exact results.')}
      actions={lab && <a className="button" href={lab}>{copy('Abrir Streamlit', 'Open Streamlit')}</a>} />
    <Panel title={copy('Experimentos reproducibles', 'Reproducible experiments')}
      detail={copy('Los estados sintéticos representan el espacio de diseño del modelo.', 'Synthetic states represent the model’s design space.')}>
      <div className="toolbar">
        <select value={selected} onChange={(e) => setSelected(e.target.value as Slug)} aria-label={copy('Experimento', 'Experiment')}>
          {(catalog.data?.items ?? Object.keys(names) as Slug[]).map((key) => <option value={key} key={key}>{names[key]}</option>)}
        </select>
        <button className="button primary" onClick={() => experiment.mutate(selected)} disabled={experiment.isPending}><Play size={15} />{copy('Ejecutar experimento', 'Run experiment')}</button>
      </div>
      <div className="panel-body"><Failure error={catalog.error ?? experiment.error ?? exportRun.error} />
        {experiment.isPending && <Busy />}
        {result && <>
          <div className="inline"><strong>{names[result.slug]}</strong><span className="badge">v{result.engine_version}</span>
            <span className="mono muted">{number(result.duration_ms)} ms</span>
            <button className="button" onClick={() => downloadJson(result.slug + '.json', result)}><Download size={15} /> JSON</button>
            <button className="button" onClick={() => result.id ? exportRun.mutate(result.id) : csv(result.result, result.slug)}><Download size={15} /> CSV</button>
          </div>
          <div className="space-top"><button className="button" type="button" aria-expanded={resultsOpen} onClick={() => setResultsOpen((value) => !value)}>{copy('Resultados exactos', 'Exact results')}</button>{resultsOpen && <pre className="code-block">{JSON.stringify(result.result, null, 2)}</pre>}</div>
        </>}
      </div>
    </Panel>
    {result?.slug === 'sensitivity' && <SensitivityCharts result={result.result as Sensitivity} />}
    <Panel title={copy('Datasets públicos', 'Public datasets')} detail={copy('Procedencia, registros y huella SHA-256 en el manifiesto de cada archivo.', 'Provenance, row counts and SHA-256 are recorded in the manifest.')}>
      {dataset.isPending && <Busy />}<Failure error={dataset.error} />
      {!dataset.isPending && dataset.data?.items.length === 0 && <Empty>{copy('Aún no hay archivos generados.', 'No files have been generated yet.')}</Empty>}
      <dl className="value-list">{dataset.data?.items.map((item) => <div key={item.file}><dt className="mono">{item.file}</dt>
        <dd className="inline"><span>{number(item.count)} · {item.area === 'synthetic' ? copy('Sintético', 'Synthetic') : copy('Público', 'Public')}</span>
          <a className="button" href={'/api/v1/public/datasets/' + encodeURIComponent(item.file)}><Download size={15} />{copy('Descargar', 'Download')}</a>
        </dd></div>)}</dl>
    </Panel>
    <Panel title={copy('Artículo de referencia', 'Reference article')}>
      <p className="article panel-body">{copy('Verificación formal y síntesis robusta de umbrales en políticas aditivas de priorización de vulnerabilidades', 'Formal Verification and Robust Threshold Synthesis for Additive Vulnerability Prioritization Policies')}. Ericson Renato Quiñones Arriaga · Ernesto David Guevara Sánchez. Universidad Nacional de Trujillo. V7.</p>
    </Panel>
  </div>
}
