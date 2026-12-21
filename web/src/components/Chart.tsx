import { useEffect, useMemo, useRef, useState } from 'react'
import type { MetricPoint } from '../api'

type Series = { key: 'cpu' | 'mem' | 'disk'; label: string; color: string }

export const SERIES: Series[] = [
  { key: 'cpu', label: 'CPU', color: 'var(--c1)' },
  { key: 'mem', label: 'Memory', color: 'var(--c2)' },
  { key: 'disk', label: 'Disk', color: 'var(--c3)' },
]

// Minimal dependency-free line chart for 0-100% metrics with hover readout.
export function MetricChart({ points, height = 200 }: { points: MetricPoint[]; height?: number }) {
  const ref = useRef<SVGSVGElement>(null)
  const wrap = useRef<HTMLDivElement>(null)
  const [hover, setHover] = useState<number | null>(null)
  const [W, setW] = useState(800)
  useEffect(() => {
    if (!wrap.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.max(200, Math.round(e.contentRect.width))))
    ro.observe(wrap.current)
    return () => ro.disconnect()
  }, [points.length < 2])
  const H = height, padL = 34, padR = 8, padT = 10, padB = 22
  const { t0, t1 } = useMemo(() => ({ t0: points[0]?.ts ?? 0, t1: points[points.length - 1]?.ts ?? 1 }), [points])
  const x = (ts: number) => padL + ((ts - t0) / Math.max(1, t1 - t0)) * (W - padL - padR)
  const y = (v: number) => padT + (1 - v / 100) * (H - padT - padB)

  if (points.length < 2) return <div ref={wrap}><div className="chart-empty">Collecting data… metrics arrive every 15 seconds.</div></div>

  const path = (k: Series['key']) => points.map((p, i) => `${i ? 'L' : 'M'}${x(p.ts).toFixed(1)},${y(p[k]).toFixed(1)}`).join('')
  const onMove = (e: React.MouseEvent) => {
    const r = ref.current!.getBoundingClientRect()
    const px = ((e.clientX - r.left) / r.width) * W
    const ts = t0 + ((px - padL) / (W - padL - padR)) * (t1 - t0)
    let best = 0
    for (let i = 1; i < points.length; i++) if (Math.abs(points[i].ts - ts) < Math.abs(points[best].ts - ts)) best = i
    setHover(best)
  }
  const hp = hover !== null ? points[hover] : null
  const fmtT = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  return (
    <div className="chart" ref={wrap}>
      <div className="chart-legend">
        {SERIES.map((s) => (
          <span key={s.key}><i style={{ background: s.color }} />{s.label}{hp && <b>{Math.round(hp[s.key])}%</b>}</span>
        ))}
        {hp && <span className="muted">{new Date(hp.ts * 1000).toLocaleTimeString()}</span>}
      </div>
      <svg ref={ref} viewBox={`0 0 ${W} ${H}`} width={W} height={H} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
        {[0, 25, 50, 75, 100].map((v) => (
          <g key={v}>
            <line x1={padL} x2={W - padR} y1={y(v)} y2={y(v)} className="grid" />
            <text x={padL - 6} y={y(v) + 4} className="axis" textAnchor="end">{v}</text>
          </g>
        ))}
        {[0, 0.5, 1].map((f) => {
          const ts = t0 + f * (t1 - t0)
          return <text key={f} x={x(ts)} y={H - 4} className="axis" textAnchor={f === 0 ? 'start' : f === 1 ? 'end' : 'middle'}>{fmtT(ts)}</text>
        })}
        {SERIES.map((s) => <path key={s.key} d={path(s.key)} fill="none" stroke={s.color} strokeWidth={2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />)}
        {hp && <line x1={x(hp.ts)} x2={x(hp.ts)} y1={padT} y2={H - padB} className="crosshair" />}
      </svg>
    </div>
  )
}
