import { useState } from 'react'
import { api, type Device, type Script } from '../api'
import { usePoll } from '../hooks'
import { ago, osName } from '../format'
import { Empty, Modal, OSIcon, Spinner, StatusDot, useToast } from '../components/ui'
import { RunScriptModal, SHELLS, scriptFits } from '../components/RunScript'

const OS_OPTS = [{ v: 'any', l: 'Any OS' }, { v: 'windows', l: 'Windows' }, { v: 'darwin', l: 'macOS' }, { v: 'linux', l: 'Linux' }, { v: 'unix', l: 'macOS and Linux' }]

export default function Scripts() {
  const { data: scripts, reload } = usePoll<Script[]>('/api/scripts', 0)
  const [edit, setEdit] = useState<Partial<Script> | null>(null)
  const [target, setTarget] = useState<Script | null>(null)
  const [q, setQ] = useState('')
  const rows = (scripts ?? []).filter((s) => !q || (s.name + s.description).toLowerCase().includes(q.toLowerCase()))
  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Scripts</h1><p className="sub">A shared library of scripts you can run on one device or many.</p></div>
        <div className="actions"><button className="btn btn-primary" onClick={() => setEdit({ shell: 'auto', os: 'any', name: '', body: '', description: '' })}>New script</button></div>
      </div>
      <div className="toolbar"><input className="search" placeholder="Search scripts" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      {!scripts ? <Spinner /> : (
        <div className="card flush">
          {rows.length === 0 ? <Empty title="No scripts yet" /> : (
            <table className="table hover">
              <thead><tr><th>Name</th><th>Runs on</th><th>Shell</th><th>Updated</th><th></th></tr></thead>
              <tbody>{rows.map((s) => (
                <tr key={s.id} onClick={() => setEdit(s)}>
                  <td><div className="strong">{s.name}</div><div className="muted small">{s.description}</div></td>
                  <td>{OS_OPTS.find((o) => o.v === s.os)?.l ?? s.os}</td>
                  <td><code>{s.shell}</code></td>
                  <td className="muted">{ago(s.updated_at)}</td>
                  <td className="right" onClick={(e) => e.stopPropagation()}><button className="btn btn-sm btn-primary" onClick={() => setTarget(s)}>Run…</button></td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>
      )}
      {edit && <ScriptEditor script={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
      {target && <PickDevices script={target} onClose={() => setTarget(null)} />}
    </div>
  )
}

function ScriptEditor({ script, onClose, onSaved }: { script: Partial<Script>; onClose: () => void; onSaved: () => void }) {
  const [s, setS] = useState(script)
  const [err, setErr] = useState('')
  const toast = useToast()
  const set = (k: keyof Script, v: string) => setS({ ...s, [k]: v })
  const save = async () => {
    try {
      if (s.id) await api.put(`/api/scripts/${s.id}`, s); else await api.post('/api/scripts', s)
      toast('Script saved'); onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  const del = async () => { await api.del(`/api/scripts/${s.id}`); toast('Script deleted'); onSaved() }
  return (
    <Modal wide title={s.id ? 'Edit script' : 'New script'} onClose={onClose} footer={<>
      {s.id && <button className="btn btn-danger-ghost mr-auto" onClick={del}>Delete</button>}
      <button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="form">
        <label>Name<input value={s.name ?? ''} onChange={(e) => set('name', e.target.value)} placeholder="Clear temp files" /></label>
        <label>Description<input value={s.description ?? ''} onChange={(e) => set('description', e.target.value)} /></label>
        <div className="row2">
          <label>Runs on<select value={s.os} onChange={(e) => set('os', e.target.value)}>{OS_OPTS.map((o) => <option key={o.v} value={o.v}>{o.l}</option>)}</select></label>
          <label>Shell<select value={s.shell} onChange={(e) => set('shell', e.target.value)}>{SHELLS.map((o) => <option key={o.v} value={o.v}>{o.l}</option>)}</select></label>
        </div>
        <label>Script<textarea className="code" rows={14} value={s.body ?? ''} onChange={(e) => set('body', e.target.value)} spellCheck={false} /></label>
        {err && <div className="form-error">{err}</div>}
      </div>
    </Modal>
  )
}

function PickDevices({ script, onClose }: { script: Script; onClose: () => void }) {
  const { data: devices } = usePoll<Device[]>('/api/devices', 0)
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [go, setGo] = useState(false)
  const fit = (devices ?? []).filter((d) => scriptFits(script, d.os))
  if (go) return <RunScriptModal devices={fit.filter((d) => sel.has(d.id))} initialScript={script} onClose={onClose} />
  return (
    <Modal title={`Run “${script.name}”`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={!sel.size} onClick={() => setGo(true)}>Next</button></>}>
      {!devices ? <Spinner /> : fit.length === 0 ? <Empty title="No compatible devices">This script targets {OS_OPTS.find((o) => o.v === script.os)?.l}.</Empty> : (
        <div className="pick-list">
          <label className="pick-row all"><input type="checkbox" checked={sel.size === fit.length} onChange={() => setSel(sel.size === fit.length ? new Set() : new Set(fit.map((d) => d.id)))} /> Select all ({fit.length})</label>
          {fit.map((d) => (
            <label key={d.id} className="pick-row">
              <input type="checkbox" checked={sel.has(d.id)} onChange={() => { const n = new Set(sel); n.has(d.id) ? n.delete(d.id) : n.add(d.id); setSel(n) }} />
              <StatusDot online={d.online} /><OSIcon os={d.os} /> <span className="strong">{d.hostname}</span><span className="muted small">{osName[d.os]} · {d.site}</span>
            </label>
          ))}
        </div>
      )}
    </Modal>
  )
}
