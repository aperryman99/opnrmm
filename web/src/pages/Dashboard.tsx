import { Link } from 'react-router-dom'
import type { Summary } from '../api'
import { usePoll } from '../hooks'
import { ago, osName } from '../format'
import { Badge, Empty, JobStatus, OSIcon, Spinner } from '../components/ui'

export default function Dashboard() {
  const { data: s } = usePoll<Summary>('/api/summary', 5000)
  if (!s) return <div className="page"><Spinner /></div>

  const total = Math.max(1, s.devices)
  return (
    <div className="page">
      <div className="page-head"><div><h1>Dashboard</h1><p className="sub">Fleet health at a glance. Refreshes every 5 seconds.</p></div></div>

      {s.devices === 0 && (
        <div className="callout">
          <div><strong>Welcome to OPNRMM.</strong> Add your first device to start monitoring it. It takes one command on Windows, macOS or Linux.</div>
          <Link className="btn btn-primary" to="/add-device">Add a device</Link>
        </div>
      )}

      <div className="kpis">
        <Link to="/devices" className="kpi"><div className="kpi-label">Devices</div><div className="kpi-value">{s.devices}</div></Link>
        <Link to="/devices?status=online" className="kpi"><div className="kpi-label">Online</div><div className="kpi-value ok">{s.online}</div><div className="kpi-foot">{Math.round((s.online / total) * 100)}% of fleet</div></Link>
        <Link to="/devices?status=offline" className="kpi"><div className="kpi-label">Offline</div><div className={`kpi-value ${s.offline ? 'crit' : ''}`}>{s.offline}</div></Link>
        <Link to="/alerts" className="kpi"><div className="kpi-label">Open alerts</div><div className={`kpi-value ${s.open_alerts ? 'warn' : ''}`}>{s.open_alerts}</div>
          <div className="kpi-foot">{s.alerts_by_severity.critical ?? 0} critical · {s.alerts_by_severity.warning ?? 0} warning</div></Link>
      </div>

      <div className="grid-3">
        <section className="card">
          <h2>Operating systems</h2>
          {Object.keys(s.by_os).length === 0 ? <Empty title="No devices yet" /> : (
            <div className="os-list">
              {['windows', 'darwin', 'linux'].filter((o) => s.by_os[o]).map((o) => (
                <div key={o} className="os-row">
                  <OSIcon os={o} size={20} /><span className="os-name">{osName[o]}</span>
                  <div className="os-bar"><div style={{ width: `${(s.by_os[o] / total) * 100}%` }} className={`os-fill os-${o}`} /></div>
                  <span className="os-count">{s.by_os[o]}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card span-2">
          <div className="card-head"><h2>Recent alerts</h2><Link to="/alerts" className="btn-link">View all</Link></div>
          {s.recent_alerts.length === 0 ? <Empty title="All clear">No open alerts.</Empty> : (
            <table className="table compact"><tbody>
              {s.recent_alerts.map((a) => (
                <tr key={a.id}>
                  <td><Badge kind={a.severity === 'critical' ? 'crit' : 'warn'}>{a.severity}</Badge></td>
                  <td><Link to={`/devices/${a.device_id}`}>{a.hostname}</Link></td>
                  <td>{a.message}</td>
                  <td className="muted right">{ago(a.created_at)}</td>
                </tr>
              ))}
            </tbody></table>
          )}
        </section>
      </div>

      <section className="card">
        <div className="card-head"><h2>Recent script runs</h2><Link to="/jobs" className="btn-link">View all</Link></div>
        {s.recent_jobs.length === 0 ? <Empty title="No scripts run yet">Open a device or the Scripts page to run one.</Empty> : (
          <table className="table compact">
            <thead><tr><th>Status</th><th>Script</th><th>Device</th><th>By</th><th className="right">When</th></tr></thead>
            <tbody>{s.recent_jobs.map((j) => (
              <tr key={j.id}><td><JobStatus status={j.status} /></td><td>{j.name}</td><td><Link to={`/devices/${j.device_id}`}>{j.hostname}</Link></td><td className="muted">{j.created_by}</td><td className="muted right">{ago(j.created_at)}</td></tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </div>
  )
}
