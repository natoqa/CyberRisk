import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import { BarChart, LineChart, HeatmapChart, PieChart, ScatterChart } from 'echarts/charts'
import { GridComponent, LegendComponent, TooltipComponent, VisualMapComponent,
  MarkLineComponent, AriaComponent, DatasetComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import type { EChartsCoreOption } from 'echarts/core'
import { useSession } from '../stores/session'

echarts.use([BarChart, LineChart, HeatmapChart, PieChart, ScatterChart, GridComponent, LegendComponent,
  TooltipComponent, VisualMapComponent, MarkLineComponent, AriaComponent, DatasetComponent, CanvasRenderer])

export function decimal(value: string | null | undefined) {
  if (!value) return 0
  const [numerator, denominator] = value.split('/')
  return Number(numerator) / (denominator === undefined ? 1 : Number(denominator))
}

export function Chart({ option, label, height = 280 }: {
  option: EChartsCoreOption; label: string; height?: number
}) {
  const node = useRef<HTMLDivElement>(null)
  const theme = useSession((state) => state.theme)
  useEffect(() => {
    if (!node.current) return
    const el = node.current
    const media = matchMedia('(prefers-color-scheme: dark)')
    const chart = echarts.init(el)
    const draw = () => {
      const styles = getComputedStyle(el)
      const dim = styles.getPropertyValue('--muted').trim()
      const title = styles.getPropertyValue('--text').trim()
      const line = styles.getPropertyValue('--line').trim()
      const panel = styles.getPropertyValue('--surface').trim()
      const axis = { axisLabel: { color: dim }, axisLine: { lineStyle: { color: line } },
        splitLine: { lineStyle: { color: line, type: 'dashed' } }, axisTick: { show: false } }
      const x = option.xAxis as object | undefined
      const y = option.yAxis as object | undefined
      chart.setOption({
        animation: false, backgroundColor: 'transparent', textStyle: { color: title, fontFamily: 'Inter Variable' },
        color: ['#159d8c', '#df923a', '#d0aa4a', '#a46772'], aria: { enabled: true },
        ...option,
        legend: { textStyle: { color: dim }, ...(option.legend as object | undefined) },
        tooltip: { backgroundColor: panel, borderColor: line, textStyle: { color: title }, ...(option.tooltip as object | undefined) },
        ...(x ? { xAxis: { ...axis, ...x } } : {}),
        ...(y ? { yAxis: { ...axis, ...y } } : {}),
      }, { notMerge: true })
    }
    const resize = new ResizeObserver(() => chart.resize())
    resize.observe(el)
    const themeObserver = new MutationObserver(draw)
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    media.addEventListener('change', draw)
    draw()
    return () => { resize.disconnect(); themeObserver.disconnect(); media.removeEventListener('change', draw); chart.dispose() }
  }, [option, theme])
  return <div className="chart" style={{ height }} role="img" aria-label={label}><div ref={node} aria-hidden="true" style={{ width: "100%", height: "100%" }} /></div>
}
