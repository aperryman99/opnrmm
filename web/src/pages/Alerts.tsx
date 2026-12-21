import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Alert } from '../api'
import { usePoll } from '../hooks'
import { ago, dateTime } from '../format'
import { Badge, Empty, Spinner } from '../components/ui'

export default function Alerts() {
  const [status, setStatus] = useState('open')
  const { data: alerts, reload } = usePoll<Alert[]>(`/api/alerts?status=${status}`, 5000)
  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Alerts</h1><p className="sub">Raised automatically for offline devices and high CPU, memory or disk. Alerts clear on their own when the problem goes away.</p></div>
      </div>
      <div className="toolbar"><div className="seg">{['open', 'all'].map((s) => <button key={s} className={status === s ? 'on' : ''} onClick={() => setStatus(s)}>{s === 'open' ? 'Open' : 'All'}</button>)}</div></div>
      {!alerts ? <Spinner /> : (
        <div className="card flush">
          {alerts.length === 0 ? <Empty title="All clear">{status === 'open' ? 'No open alerts.' : 'No alerts recorded yet.'}</Empty> : (
            <table className="table">
              <thead><tr><th>Severity</th><th>Device</th><th>Alert</th><th>Raised</th><th>Status</th><th></th></tr></thead>
              <tbody>{alerts.map((a) => (
                <tr key={a.id}>
                  <td><Badge kind={a.severity === 'critical' ? 'crit' : 'warn'}>{a.severity}</Badge></td>
                  <td><Link to={`/devices/${a.device_id}`}>{a.hostname}</Link></td>
                  <td>{a.message}</td>
                  <td className="muted" title={dateTime(a.created_at)}>{ago(a.created_at)}</td>
                  <td>{a.resolved_at ? <span className="muted">Resolved {ago(a.resolved_at)}</span> : <Badge kind="warn">Open</Badge>}</td>
                  <td className="right">{!a.resolved_at && <button className="btn btn-sm" onClick={async () => { await api.post(`/api/alerts/${a.id}/resolve`); reload() }}>Resolve</button>}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}
