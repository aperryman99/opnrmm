import type { AuditEntry } from '../api'
import { usePoll } from '../hooks'
import { dateTime } from '../format'
import { Empty, Spinner } from '../components/ui'

export default function Audit() {
  const { data } = usePoll<AuditEntry[]>('/api/audit', 10000)
  return (
    <div className="page">
      <div className="page-head"><div><h1>Audit log</h1><p className="sub">Who did what, and when. Sign-ins, script runs, enrollments and changes are all recorded.</p></div></div>
      {!data ? <Spinner /> : (
        <div className="card flush">
          {data.length === 0 ? <Empty title="Nothing recorded yet" /> : (
            <table className="table compact">
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
              <tbody>{data.map((e) => (
                <tr key={e.id}><td className="muted nowrap">{dateTime(e.ts)}</td><td className="strong">{e.actor}</td><td><code>{e.action}</code></td><td className="mono muted">{e.target}</td><td>{e.detail}</td></tr>
              ))}</tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}
