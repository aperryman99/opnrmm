import { useEffect, useState } from 'react'
import { api, type Device, type Job, type Script } from '../api'
import { useToast, Modal, JobStatus, OSIcon } from './ui'

export const SHELLS = [
  { v: 'auto', l: 'Auto (PowerShell on Windows, zsh on macOS, bash on Linux)' },
  { v: 'bash', l: 'Bash' }, { v: 'sh', l: 'sh' }, { v: 'zsh', l: 'zsh' },
  { v: 'powershell', l: 'PowerShell' }, { v: 'pwsh', l: 'PowerShell 7 (pwsh)' },
  { v: 'cmd', l: 'cmd.exe (Windows)' }, { v: 'python', l: 'Python' },
]

export function scriptFits(s: Script, os: string) {
  return s.os === 'any' || s.os === os || (s.os === 'unix' && os !== 'windows')
}

// RunScriptModal runs a saved script or an ad-hoc command on one or more devices
// and shows live results.
export function RunScriptModal({ devices, onClose, initialScript }: { devices: Device[]; onClose: () => void; initialScript?: Script }) {
  const toast = useToast()
  const [scripts, setScripts] = useState<Script[]>([])
  const [scriptId, setScriptId] = useState<number>(initialScript?.id ?? 0)
  const [shell, setShell] = useState(initialScript?.shell ?? 'auto')
  const [body, setBody] = useState(initialScript?.body ?? '')
  const [timeout, setTimeoutSec] = useState(300)
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => { api.get<Script[]>('/api/scripts').then(setScripts).catch(() => {}) }, [])

  // Poll job results until all are finished.
  useEffect(() => {
    if (!jobs || jobs.every((j) => j.status !== 'running' && j.status !== 'queued')) return
    const t = setInterval(async () => {
      const fresh = await Promise.all(jobs.map((j) => api.get<Job>(`/api/jobs/${j.id}`).catch(() => j)))
      setJobs(fresh)
    }, 1500)
    return () => clearInterval(t)
  }, [jobs])

  const pick = (id: number) => {
    setScriptId(id)
    const s = scripts.find((x) => x.id === id)
    if (s) { setShell(s.shell); setBody(s.body) }
  }

  const run = async () => {
    setBusy(true)
    try {
      const sel = scripts.find((s) => s.id === scriptId)
      const unchanged = sel && sel.body === body && sel.shell === shell
      const res = await api.post<Job[]>('/api/run', {
        device_ids: devices.map((d) => d.id),
        ...(unchanged ? { script_id: scriptId } : { name: sel ? `${sel.name} (edited)` : 'Ad-hoc command', shell, script: body }),
        timeout_sec: timeout,
      })
      setJobs(res)
      const queued = res.filter((j) => j.status === 'queued').length
      if (queued) toast(`${queued} device(s) are offline; the job will run when they reconnect.`)
    } catch (e) { toast((e as Error).message, 'err') }
    finally { setBusy(false) }
  }

  const title = devices.length === 1 ? `Run on ${devices[0].hostname}` : `Run on ${devices.length} devices`
  const oses = new Set(devices.map((d) => d.os))
  const fitting = scripts.filter((s) => [...oses].every((o) => scriptFits(s, o)))

  return (
    <Modal title={title} onClose={onClose} wide footer={
      jobs ? <><button className="btn" onClick={() => setJobs(null)}>Run another</button><button className="btn btn-primary" onClick={onClose}>Done</button></>
        : <><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={busy || !body.trim()} onClick={run}>{busy ? 'Sending…' : 'Run now'}</button></>
    }>
      {!jobs ? (
        <div className="form">
          <div className="row2">
            <label>Saved script
              <select value={scriptId} onChange={(e) => pick(Number(e.target.value))}>
                <option value={0}>Ad-hoc command…</option>
                {fitting.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </label>
            <label>Shell
              <select value={shell} onChange={(e) => setShell(e.target.value)}>{SHELLS.map((s) => <option key={s.v} value={s.v}>{s.l}</option>)}</select>
            </label>
          </div>
          <label>Script<textarea className="code" rows={10} value={body} onChange={(e) => setBody(e.target.value)} placeholder={oses.has('windows') ? 'Get-Service | Where-Object Status -eq Running' : 'uname -a && df -h'} spellCheck={false} /></label>
          <label className="inline">Timeout <input type="number" min={5} max={3600} value={timeout} onChange={(e) => setTimeoutSec(Number(e.target.value))} /> seconds</label>
          {devices.length > 1 && <div className="chips">{devices.map((d) => <span key={d.id} className="chip"><OSIcon os={d.os} size={12} />{d.hostname}</span>)}</div>}
        </div>
      ) : (
        <div className="results">
          {jobs.map((j) => <JobOutput key={j.id} job={j} />)}
        </div>
      )}
    </Modal>
  )
}

export function JobOutput({ job }: { job: Job }) {
  return (
    <div className="job-out">
      <div className="job-out-head">
        <strong>{job.hostname || job.device_id}</strong>
        <JobStatus status={job.status} />
        {job.exit_code !== null && <span className="muted">exit {job.exit_code}</span>}
        {job.duration_ms > 0 && <span className="muted">{(job.duration_ms / 1000).toFixed(1)}s</span>}
      </div>
      {(job.status === 'running' || job.status === 'queued') ? <div className="muted pad">{job.status === 'queued' ? 'Waiting for the device to come online…' : 'Running…'}</div> : (
        <pre className="terminal">{job.stdout}{job.stderr && <span className="stderr">{job.stderr}</span>}{job.error && <span className="stderr">{`\n[${job.error}]`}</span>}{!job.stdout && !job.stderr && !job.error && <span className="muted">(no output)</span>}</pre>
      )}
    </div>
  )
}
