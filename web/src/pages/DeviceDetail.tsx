import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, type Alert, type Device, type Job, type MetricPoint, type Process, type Script } from '../api'
import { usePoll } from '../hooks'
import { ago, bytes, dateTime, duration, osName } from '../format'
import { Badge, Empty, JobStatus, Modal, OSIcon, Spinner, StatusDot, UsageBar, useToast } from '../components/ui'
import { MetricChart } from '../components/Chart'
import { JobOutput, RunScriptModal, scriptFits } from '../components/RunScript'

type Tab = 'overview' | 'processes' | 'scripts' | 'history' | 'alerts'

export default function DeviceDetail() {
  const { id } = useParams()
  const { data: d, error } = usePoll<Device>(`/api/devices/${id}`, 5000)
  const [tab, setTab] = useState<Tab>('overview')
  const [run, setRun] = useState<Script | true | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const nav = useNavigate()
  const toast = useToast()

  if (error && !d) return <div className="page"><Empty title="Device not found"><Link to="/devices">Back to devices</Link></Empty></div>
  if (!d) return <div className="page"><Spinner /></div>
  const inv = d.inventory ?? ({} as Device['inventory'])
  const m = d.last_metrics ?? {}

  const remove = async () => {
    await api.del(`/api/devices/${d.id}`)
    toast(`${d.hostname} removed. Uninstall the agent on the machine to stop it reconnecting.`)
    nav('/devices')
  }

  return (
    <div className="page">
      <div className="crumbs"><Link to="/devices">Devices</Link> / {d.hostname}</div>
      <div className="page-head">
        <div className="dev-title">
          <div className={`dev-icon os-${d.os}`}><OSIcon os={d.os} size={26} /></div>
          <div>
            <h1>{d.hostname}</h1>
            <p className="sub"><StatusDot online={d.online} /> {d.online ? 'Online' : `Offline · last seen ${ago(d.last_seen)}`} · {osName[d.os] ?? d.os} · {d.site || 'No site'} · agent {d.agent_version}</p>
          </div>
        </div>
        <div className="actions">
          <button className="btn btn-primary" onClick={() => setRun(true)}>Run script</button>
          <button className="btn btn-danger-ghost" onClick={() => setConfirmDelete(true)}>Remove</button>
        </div>
      </div>

      <div className="tabs">
        {(['overview', 'processes', 'scripts', 'history', 'alerts'] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {{ overview: 'Overview', processes: 'Processes', scripts: 'Scripts', history: 'Job history', alerts: 'Alerts' }[t]}
            {t === 'alerts' && d.open_alerts > 0 && <span className="nav-badge">{d.open_alerts}</span>}
          </button>
        ))}
      </div>

      {tab === 'overview' && <Overview d={d} inv={inv} m={m} />}
      {tab === 'processes' && <Processes d={d} />}
      {tab === 'scripts' && <DeviceScripts d={d} onRun={(s) => setRun(s)} />}
      {tab === 'history' && <History id={d.id} />}
      {tab === 'alerts' && <DeviceAlerts id={d.id} />}

      {run && <RunScriptModal devices={[d]} initialScript={run === true ? undefined : run} onClose={() => setRun(null)} />}
      {confirmDelete && (
        <Modal title={`Remove ${d.hostname}?`} onClose={() => setConfirmDelete(false)} footer={<><button className="btn" onClick={() => setConfirmDelete(false)}>Cancel</button><button className="btn btn-danger" onClick={remove}>Remove device</button></>}>
          <p>This deletes the device, its metrics, job history and alerts from OPNRMM. Its agent credentials stop working immediately.</p>
        </Modal>
      )}
    </div>
  )
}

function Overview({ d, inv, m }: { d: Device; inv: Device['inventory']; m: Device['last_metrics'] }) {
  const [range, setRange] = useState('1h')
  const { data: points } = usePoll<MetricPoint[]>(`/api/devices/${d.id}/metrics?range=${range}`, 15000)
  return (
    <>
      <div className="kpis">
        <div className="kpi"><div className="kpi-label">CPU</div><UsageBar value={d.online ? m.cpu_percent : undefined} /></div>
        <div className="kpi"><div className="kpi-label">Memory</div><UsageBar value={d.online ? m.mem_percent : undefined} warn={85} crit={95} /><div className="kpi-foot">{bytes(m.mem_used)} of {bytes(inv.memory_total)}</div></div>
        <div className="kpi"><div className="kpi-label">Fullest disk</div><UsageBar value={m.disk_percent} /></div>
        <div className="kpi"><div className="kpi-label">Uptime</div><div className="kpi-value sm">{duration(m.uptime)}</div><div className="kpi-foot">{m.proc_count ?? '–'} processes</div></div>
      </div>
      <section className="card">
        <div className="card-head"><h2>Performance</h2>
          <div className="seg sm">{['1h', '6h', '24h', '168h'].map((r) => <button key={r} className={range === r ? 'on' : ''} onClick={() => setRange(r)}>{r === '168h' ? '7d' : r}</button>)}</div>
        </div>
        {points ? <MetricChart points={points} /> : <Spinner />}
      </section>
      <div className="grid-2">
        <section className="card">
          <h2>System</h2>
          <dl className="kv">
            <dt>Hostname</dt><dd>{inv.hostname}</dd>
            <dt>Operating system</dt><dd>{inv.platform} {inv.platform_version} ({inv.arch})</dd>
            <dt>Kernel</dt><dd>{inv.kernel_version || '–'}</dd>
            <dt>Processor</dt><dd>{inv.cpu_model || '–'} · {inv.cpu_cores} threads</dd>
            <dt>Memory</dt><dd>{bytes(inv.memory_total)}</dd>
            <dt>Last boot</dt><dd>{dateTime(inv.boot_time)}</dd>
            <dt>Logged-in users</dt><dd>{inv.logged_in_users?.join(', ') || '–'}</dd>
            <dt>Enrolled</dt><dd>{dateTime(d.enrolled_at)}</dd>
            <dt>Device ID</dt><dd className="mono">{d.id}</dd>
          </dl>
        </section>
        <section className="card">
          <h2>Network</h2>
          <dl className="kv">
            <dt>IP addresses</dt><dd className="mono">{inv.ip_addresses?.join('\n') || '–'}</dd>
            <dt>MAC addresses</dt><dd className="mono">{inv.mac_addresses?.join('\n') || '–'}</dd>
          </dl>
          <h2 className="mt">Storage</h2>
          {(inv.disks ?? []).map((k) => (
            <div key={k.mount} className="disk-row">
              <div className="disk-top"><span className="mono">{k.mount}</span><span className="muted small">{k.fstype} · {bytes(k.used)} / {bytes(k.total)}</span></div>
              <UsageBar value={k.percent} />
            </div>
          ))}
        </section>
      </div>
    </>
  )
}

function Processes({ d }: { d: Device }) {
  const [procs, setProcs] = useState<Process[] | null>(null)
  const [err, setErr] = useState('')
  const [q, setQ] = useState('')
  const [killing, setKilling] = useState<Process | null>(null)
  const toast = useToast()
  const load = async () => {
    setErr('')
    try { setProcs(await api.get<Process[]>(`/api/devices/${d.id}/processes`)) } catch (e) { setErr((e as Error).message) }
  }
  useEffect(() => { if (d.online) load() }, [d.id])
  if (!d.online) return <div className="card"><Empty title="Device is offline">Process list is live, so the device must be online.</Empty></div>
  const kill = async (p: Process) => {
    try { await api.post(`/api/devices/${d.id}/processes/${p.pid}/kill`); toast(`Stopped ${p.name} (${p.pid})`); load() }
    catch (e) { toast((e as Error).message, 'err') }
    setKilling(null)
  }
  const rows = (procs ?? []).filter((p) => !q || p.name.toLowerCase().includes(q.toLowerCase()) || String(p.pid) === q)
  return (
    <section className="card flush">
      <div className="toolbar pad">
        <input className="search" placeholder="Filter by name or PID" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="muted">{procs ? `${procs.length} processes` : ''}</span>
        <button className="btn" onClick={load}>Refresh</button>
      </div>
      {err && <div className="form-error pad">{err}</div>}
      {!procs && !err ? <Spinner /> : (
        <div className="scroll-y">
          <table className="table compact">
            <thead><tr><th>PID</th><th>Name</th><th>User</th><th className="right">CPU</th><th className="right">Memory</th><th>Command</th><th></th></tr></thead>
            <tbody>{rows.slice(0, 300).map((p) => (
              <tr key={p.pid}><td className="mono">{p.pid}</td><td className="strong">{p.name}</td><td className="muted">{p.user}</td>
                <td className="right">{p.cpu_percent.toFixed(1)}%</td><td className="right">{bytes(p.mem_rss)}</td>
                <td className="mono muted ellipsis" title={p.cmdline}>{p.cmdline}</td>
                <td><button className="btn btn-sm btn-danger-ghost" onClick={() => setKilling(p)}>End</button></td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
      {killing && <Modal title={`End ${killing.name}?`} onClose={() => setKilling(null)} footer={<><button className="btn" onClick={() => setKilling(null)}>Cancel</button><button className="btn btn-danger" onClick={() => kill(killing)}>End process</button></>}>
        <p>PID {killing.pid} on {d.hostname} will be terminated immediately. Unsaved work in it will be lost.</p></Modal>}
    </section>
  )
}

function DeviceScripts({ d, onRun }: { d: Device; onRun: (s: Script) => void }) {
  const { data: scripts } = usePoll<Script[]>('/api/scripts', 0)
  const fit = (scripts ?? []).filter((s) => scriptFits(s, d.os))
  return (
    <section className="card flush">
      {!scripts ? <Spinner /> : fit.length === 0 ? <Empty title="No scripts for this OS">Create one on the Scripts page.</Empty> : (
        <table className="table hover">
          <thead><tr><th>Script</th><th>Shell</th><th></th></tr></thead>
          <tbody>{fit.map((s) => (
            <tr key={s.id}><td><div className="strong">{s.name}</div><div className="muted small">{s.description}</div></td><td><code>{s.shell}</code></td>
              <td className="right"><button className="btn btn-sm btn-primary" onClick={() => onRun(s)}>Run</button></td></tr>
          ))}</tbody>
        </table>
      )}
    </section>
  )
}

function History({ id }: { id: string }) {
  const { data: jobs } = usePoll<Job[]>(`/api/devices/${id}/jobs`, 4000)
  const [open, setOpen] = useState<Job | null>(null)
  return (
    <section className="card flush">
      {!jobs ? <Spinner /> : jobs.length === 0 ? <Empty title="No scripts have run on this device yet" /> : (
        <table className="table hover">
          <thead><tr><th>Status</th><th>Script</th><th>Shell</th><th>By</th><th>Duration</th><th className="right">When</th></tr></thead>
          <tbody>{jobs.map((j) => (
            <tr key={j.id} onClick={() => setOpen(j)}><td><JobStatus status={j.status} /></td><td>{j.name}</td><td><code>{j.shell}</code></td><td className="muted">{j.created_by}</td>
              <td className="muted">{j.duration_ms ? `${(j.duration_ms / 1000).toFixed(1)}s` : '–'}</td><td className="right muted">{ago(j.created_at)}</td></tr>
          ))}</tbody>
        </table>
      )}
      {open && <Modal wide title={open.name} onClose={() => setOpen(null)}><pre className="terminal script-body">{open.body}</pre><JobOutput job={jobs?.find((j) => j.id === open.id) ?? open} /></Modal>}
    </section>
  )
}

function DeviceAlerts({ id }: { id: string }) {
  const { data: alerts, reload } = usePoll<Alert[]>(`/api/alerts?status=all&device=${id}`, 5000)
  return (
    <section className="card flush">
      {!alerts ? <Spinner /> : alerts.length === 0 ? <Empty title="No alerts for this device" /> : (
        <table className="table">
          <thead><tr><th>Severity</th><th>Alert</th><th>Raised</th><th>Status</th><th></th></tr></thead>
          <tbody>{alerts.map((a) => (
            <tr key={a.id}><td><Badge kind={a.severity === 'critical' ? 'crit' : 'warn'}>{a.severity}</Badge></td><td>{a.message}</td><td className="muted">{dateTime(a.created_at)}</td>
              <td>{a.resolved_at ? <span className="muted">Resolved {ago(a.resolved_at)}</span> : <Badge kind="warn">Open</Badge>}</td>
              <td className="right">{!a.resolved_at && <button className="btn btn-sm" onClick={async () => { await api.post(`/api/alerts/${a.id}/resolve`); reload() }}>Resolve</button>}</td></tr>
          ))}</tbody>
        </table>
      )}
    </section>
  )
}
