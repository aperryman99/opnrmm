import { useState } from 'react'
import { api, type EnrollToken } from '../api'
import { usePoll } from '../hooks'
import { ago, dateTime } from '../format'
import { CopyBox, Empty, OSIcon, useToast } from '../components/ui'

export default function AddDevice() {
  const { data: tokens, reload } = usePoll<EnrollToken[]>('/api/enroll-tokens', 10000)
  const [site, setSite] = useState('Default')
  const [hours, setHours] = useState(168)
  const [current, setCurrent] = useState<EnrollToken | null>(null)
  const [os, setOs] = useState<'windows' | 'darwin' | 'linux'>('windows')
  const toast = useToast()
  const origin = window.location.origin

  const create = async () => {
    try { const t = await api.post<EnrollToken>('/api/enroll-tokens', { site, expires_in_hours: hours }); setCurrent(t); reload() }
    catch (e) { toast((e as Error).message, 'err') }
  }
  const revoke = async (t: EnrollToken) => { await api.del(`/api/enroll-tokens/${t.token}`); if (current?.token === t.token) setCurrent(null); reload(); toast('Token revoked') }
  const valid = (tokens ?? []).filter((t) => t.expires_at * 1000 > Date.now())
  const tok = current ?? valid[0] ?? null

  const cmd = tok && {
    windows: `powershell -ExecutionPolicy Bypass -Command "iwr -useb '${origin}/install.ps1?token=${tok.token}' | iex"`,
    darwin: `curl -fsSL '${origin}/install.sh?token=${tok.token}' | sudo sh`,
    linux: `curl -fsSL '${origin}/install.sh?token=${tok.token}' | sudo sh`,
  }[os]

  return (
    <div className="page">
      <div className="page-head"><div><h1>Add a device</h1><p className="sub">Install the agent with one command. It runs as a background service, dials out to this server, and needs no open ports on the device.</p></div></div>

      <div className="steps">
        <section className="card step">
          <div className="step-n">1</div>
          <div className="step-body">
            <h2>Create an install token</h2>
            <p className="muted">Devices enrolled with this token are placed in the site you choose. Tokens expire, and you can revoke them at any time.</p>
            <div className="row-inline">
              <label>Site<input value={site} onChange={(e) => setSite(e.target.value)} /></label>
              <label>Valid for<select value={hours} onChange={(e) => setHours(Number(e.target.value))}><option value={1}>1 hour</option><option value={24}>1 day</option><option value={168}>7 days</option><option value={720}>30 days</option></select></label>
              <button className="btn btn-primary" onClick={create}>Create token</button>
            </div>
            {tok && <p className="small muted">Using token for <strong>{tok.site}</strong>, expires {dateTime(tok.expires_at)}.</p>}
          </div>
        </section>

        <section className={`card step ${tok ? '' : 'disabled'}`}>
          <div className="step-n">2</div>
          <div className="step-body">
            <h2>Run the installer on the device</h2>
            <div className="seg os-seg">
              {(['windows', 'darwin', 'linux'] as const).map((o) => <button key={o} className={os === o ? 'on' : ''} onClick={() => setOs(o)}><OSIcon os={o} /> {{ windows: 'Windows', darwin: 'macOS', linux: 'Linux' }[o]}</button>)}
            </div>
            {cmd ? <>
              <p className="muted">{os === 'windows' ? 'Open PowerShell as Administrator and run:' : 'Open a terminal and run (you will be asked for your password):'}</p>
              <CopyBox text={cmd} />
              <details className="small"><summary>Install manually instead</summary>
                <p>Download <a href={`/download/opnrmm-agent-${os}-${os === 'darwin' ? 'arm64' : 'amd64'}${os === 'windows' ? '.exe' : ''}`}>the agent binary</a>, then run as root/Administrator:</p>
                <CopyBox text={`opnrmm-agent install --server ${origin} --token ${tok!.token}`} />
              </details>
            </> : <p className="muted">Create a token first.</p>}
          </div>
        </section>

        <section className="card step">
          <div className="step-n">3</div>
          <div className="step-body"><h2>Done</h2><p className="muted">The device appears on the Devices page within seconds and starts reporting health every 15 seconds.</p></div>
        </section>
      </div>

      <section className="card flush">
        <div className="card-head pad"><h2>Install tokens</h2></div>
        {!tokens || tokens.length === 0 ? <Empty title="No tokens yet" /> : (
          <table className="table">
            <thead><tr><th>Site</th><th>Token</th><th>Devices enrolled</th><th>Created</th><th>Expires</th><th></th></tr></thead>
            <tbody>{tokens.map((t) => {
              const expired = t.expires_at * 1000 < Date.now()
              return (
                <tr key={t.token} className={expired ? 'dim' : ''}>
                  <td>{t.site}</td><td className="mono">{t.token.slice(0, 8)}…</td><td>{t.uses}</td><td className="muted">{ago(t.created_at)}</td>
                  <td className="muted">{expired ? 'Expired' : dateTime(t.expires_at)}</td>
                  <td className="right"><button className="btn btn-sm" onClick={() => setCurrent(t)} disabled={expired}>Use</button> <button className="btn btn-sm btn-danger-ghost" onClick={() => revoke(t)}>Revoke</button></td>
                </tr>
              )
            })}</tbody>
          </table>
        )}
      </section>
    </div>
  )
}
