import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import type { Device } from '../api'
import { usePoll } from '../hooks'
import { ago, osName } from '../format'
import { Badge, Empty, OSIcon, Spinner, StatusDot, UsageBar } from '../components/ui'
import { RunScriptModal } from '../components/RunScript'

export default function Devices() {
  const { data: devices, error } = usePoll<Device[]>('/api/devices', 5000)
  const [params, setParams] = useSearchParams()
  const [q, setQ] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [running, setRunning] = useState(false)
  const nav = useNavigate()
  const status = params.get('status') ?? 'all'
  const os = params.get('os') ?? 'all'

  const setFilter = (k: string, v: string) => { const p = new URLSearchParams(params); v === 'all' ? p.delete(k) : p.set(k, v); setParams(p) }

  const rows = useMemo(() => (devices ?? []).filter((d) => {
    if (status === 'online' && !d.online) return false
    if (status === 'offline' && d.online) return false
    if (status === 'alerts' && !d.open_alerts) return false
    if (os !== 'all' && d.os !== os) return false
    const s = q.toLowerCase()
    return !s || [d.hostname, d.site, d.platform, ...(d.inventory?.ip_addresses ?? [])].some((v) => v?.toLowerCase().includes(s))
  }), [devices, q, status, os])

  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  const allSel = rows.length > 0 && rows.every((r) => selected.has(r.id))
  const selDevices = (devices ?? []).filter((d) => selected.has(d.id))

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Devices</h1><p className="sub">{devices ? `${devices.length} enrolled · ${devices.filter((d) => d.online).length} online` : ' '}</p></div>
        <div className="actions">
          {selected.size > 0 && <button className="btn btn-primary" onClick={() => setRunning(true)}>Run script on {selected.size}</button>}
          <Link className="btn" to="/add-device">Add device</Link>
        </div>
      </div>

      <div className="toolbar">
        <input className="search" placeholder="Search hostname, site, IP…" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="seg">
          {['all', 'online', 'offline', 'alerts'].map((s) => <button key={s} className={status === s ? 'on' : ''} onClick={() => setFilter('status', s)}>{s === 'alerts' ? 'With alerts' : s[0].toUpperCase() + s.slice(1)}</button>)}
        </div>
        <div className="seg">
          {['all', 'windows', 'darwin', 'linux'].map((o) => <button key={o} className={os === o ? 'on' : ''} onClick={() => setFilter('os', o)}>{o === 'all' ? 'All OS' : osName[o]}</button>)}
        </div>
      </div>

      {error && <div className="form-error">{error}</div>}
      {!devices ? <Spinner /> : devices.length === 0 ? (
        <div className="card"><Empty title="No devices enrolled yet"><p>Install the agent on a Windows, macOS or Linux machine to see it here.</p><Link className="btn btn-primary" to="/add-device">Add your first device</Link></Empty></div>
      ) : (
        <div className="card flush">
          <table className="table hover">
            <thead><tr>
              <th className="w-check"><input type="checkbox" checked={allSel} onChange={() => setSelected(allSel ? new Set() : new Set(rows.map((r) => r.id)))} /></th>
              <th>Device</th><th>OS</th><th>Site</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Alerts</th><th className="right">Last seen</th>
            </tr></thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.id} onClick={() => nav(`/devices/${d.id}`)}>
                  <td className="w-check" onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={selected.has(d.id)} onChange={() => toggle(d.id)} /></td>
                  <td><div className="dev-name"><StatusDot online={d.online} /><div><div className="strong">{d.hostname}</div><div className="muted small">{d.inventory?.ip_addresses?.[0] ?? ''}</div></div></div></td>
                  <td><div className="os-cell"><OSIcon os={d.os} /><span>{d.platform} {d.platform_version}</span></div></td>
                  <td>{d.site || <span className="muted">–</span>}</td>
                  <td>{d.online ? <UsageBar value={d.last_metrics?.cpu_percent} /> : <span className="muted">–</span>}</td>
                  <td>{d.online ? <UsageBar value={d.last_metrics?.mem_percent} warn={85} crit={95} /> : <span className="muted">–</span>}</td>
                  <td><UsageBar value={d.last_metrics?.disk_percent} /></td>
                  <td>{d.open_alerts ? <Badge kind="warn">{d.open_alerts}</Badge> : <span className="muted">–</span>}</td>
                  <td className="right muted">{d.online ? 'Online now' : ago(d.last_seen)}</td>
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={9}><Empty title="No devices match these filters" /></td></tr>}
            </tbody>
          </table>
        </div>
      )}
      {running && <RunScriptModal devices={selDevices} onClose={() => setRunning(false)} />}
    </div>
  )
}
