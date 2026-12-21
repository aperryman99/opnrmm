import { useState } from 'react'
import { Link } from 'react-router-dom'
import type { Job } from '../api'
import { usePoll } from '../hooks'
import { ago } from '../format'
import { Empty, JobStatus, Modal, Spinner } from '../components/ui'
import { JobOutput } from '../components/RunScript'

export default function Jobs() {
  const { data: jobs } = usePoll<Job[]>('/api/jobs', 4000)
  const [open, setOpen] = useState<string | null>(null)
  const cur = jobs?.find((j) => j.id === open)
  return (
    <div className="page">
      <div className="page-head"><div><h1>Job history</h1><p className="sub">Every script run across the fleet, newest first.</p></div></div>
      {!jobs ? <Spinner /> : (
        <div className="card flush">
          {jobs.length === 0 ? <Empty title="No jobs yet" /> : (
            <table className="table hover">
              <thead><tr><th>Status</th><th>Script</th><th>Device</th><th>Shell</th><th>By</th><th>Duration</th><th className="right">When</th></tr></thead>
              <tbody>{jobs.map((j) => (
                <tr key={j.id} onClick={() => setOpen(j.id)}>
                  <td><JobStatus status={j.status} /></td><td>{j.name}</td>
                  <td onClick={(e) => e.stopPropagation()}><Link to={`/devices/${j.device_id}`}>{j.hostname}</Link></td>
                  <td><code>{j.shell}</code></td><td className="muted">{j.created_by}</td>
                  <td className="muted">{j.duration_ms ? `${(j.duration_ms / 1000).toFixed(1)}s` : '–'}</td><td className="right muted">{ago(j.created_at)}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>
      )}
      {cur && <Modal wide title={cur.name} onClose={() => setOpen(null)}><pre className="terminal script-body">{cur.body}</pre><JobOutput job={cur} /></Modal>}
    </div>
  )
}
