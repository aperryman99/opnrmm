import { useState } from 'react'
import { api, roleLabel, type Me, type Role, type User } from '../api'
import { usePoll } from '../hooks'
import { ago } from '../format'
import { Badge, Modal, Spinner, useToast } from '../components/ui'

const ROLES: Role[] = ['admin', 'technician', 'viewer']
const roleHelp: Record<Role, string> = {
  admin: 'Everything, including users and security settings',
  technician: 'Run scripts, manage devices, scripts and alerts',
  viewer: 'See devices, alerts and history, change nothing',
}

export default function Users({ me }: { me: Me }) {
  const { data: users, reload } = usePoll<User[]>('/api/users', 0)
  const [adding, setAdding] = useState(false)
  const [pwFor, setPwFor] = useState<User | null>(null)
  const [confirm, setConfirm] = useState<{ user: User; action: 'delete' | 'reset-2fa' } | null>(null)
  const toast = useToast()

  const patch = async (u: User, body: Partial<User>, msg: string) => {
    try { await api.patch(`/api/users/${u.id}`, body); toast(msg); reload() } catch (e) { toast((e as Error).message, 'err') }
  }
  const doConfirm = async () => {
    if (!confirm) return
    const { user, action } = confirm
    try {
      if (action === 'delete') { await api.del(`/api/users/${user.id}`); toast(`${user.username} deleted`) }
      else { await api.post(`/api/users/${user.id}/reset-2fa`); toast(`Two-factor reset for ${user.username}`) }
      reload()
    } catch (e) { toast((e as Error).message, 'err') }
    setConfirm(null)
  }

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Users</h1><p className="sub">Who can sign in to OPNRMM and what they can do.{me.require_2fa ? ' Two-factor sign-in is required for everyone.' : ''}</p></div>
        <button className="btn btn-primary" onClick={() => setAdding(true)}>Add user</button>
      </div>
      <section className="card flush">
        {!users ? <div className="pad"><Spinner /></div> : (
          <table className="table">
            <thead><tr><th>User</th><th>Role</th><th>Two-factor</th><th>Last sign-in</th><th className="right">Actions</th></tr></thead>
            <tbody>
              {users.map((u) => {
                const self = u.id === me.user.id
                return (
                  <tr key={u.id} className={u.disabled ? 'dim' : ''}>
                    <td><span className="strong">{u.username}</span>{self && <span className="muted small"> (you)</span>}{u.disabled && <> <Badge kind="muted">Disabled</Badge></>}</td>
                    <td>
                      <select className="select-sm" value={u.role} onChange={(e) => patch(u, { role: e.target.value as Role }, `${u.username} is now ${e.target.value}`)} title={roleHelp[u.role]}>
                        {ROLES.map((r) => <option key={r} value={r}>{roleLabel[r]}</option>)}
                      </select>
                    </td>
                    <td>{u.totp_enabled ? <Badge kind="ok">On</Badge> : <Badge kind={me.require_2fa ? 'warn' : 'muted'}>{me.require_2fa ? 'Set up at next sign-in' : 'Off'}</Badge>}</td>
                    <td className="muted">{ago(u.last_login_at)}</td>
                    <td className="right">
                      <div className="row-actions end">
                        <button className="btn btn-sm" onClick={() => setPwFor(u)}>Set password</button>
                        {u.totp_enabled && <button className="btn btn-sm" onClick={() => setConfirm({ user: u, action: 'reset-2fa' })}>Reset 2FA</button>}
                        {!self && <button className="btn btn-sm" onClick={() => patch(u, { disabled: !u.disabled }, u.disabled ? `${u.username} enabled` : `${u.username} disabled and signed out`)}>{u.disabled ? 'Enable' : 'Disable'}</button>}
                        {!self && <button className="btn btn-sm btn-danger-ghost" onClick={() => setConfirm({ user: u, action: 'delete' })}>Delete</button>}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </section>
      <section className="card role-legend">
        {ROLES.map((r) => <div key={r}><span className="strong">{roleLabel[r]}</span><span className="muted"> · {roleHelp[r]}</span></div>)}
      </section>

      {adding && <AddUser onClose={() => setAdding(false)} onSaved={() => { setAdding(false); reload() }} require2FA={me.require_2fa} />}
      {pwFor && <SetPassword user={pwFor} onClose={() => setPwFor(null)} />}
      {confirm && (
        <Modal title={confirm.action === 'delete' ? `Delete ${confirm.user.username}?` : `Reset two-factor for ${confirm.user.username}?`} onClose={() => setConfirm(null)}
          footer={<><button className="btn" onClick={() => setConfirm(null)}>Cancel</button><button className="btn btn-danger" onClick={doConfirm}>{confirm.action === 'delete' ? 'Delete user' : 'Reset two-factor'}</button></>}>
          <p className="muted">{confirm.action === 'delete'
            ? 'They will be signed out and can no longer sign in. Their past actions stay in the audit log.'
            : 'Use this when someone lost their phone and recovery codes. They will be signed out, and can set up a new authenticator app at their next sign-in.'}</p>
        </Modal>
      )}
    </div>
  )
}

function AddUser({ onClose, onSaved, require2FA }: { onClose: () => void; onSaved: () => void; require2FA: boolean }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('technician')
  const [err, setErr] = useState('')
  const toast = useToast()
  const save = async (e?: React.FormEvent) => {
    e?.preventDefault(); setErr('')
    try { await api.post('/api/users', { username, password, role }); toast(`${username} added`); onSaved() } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title="Add user" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={() => save()}>Add user</button></>}>
      <form className="form" onSubmit={save}>
        <label>Username<input autoFocus value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" /></label>
        <label>Temporary password (at least 10 characters)<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" /></label>
        <label>Role<select value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r} value={r}>{roleLabel[r]}</option>)}</select></label>
        <p className="muted small">{roleHelp[role]}. Share the password with them securely; they can change it under Settings.{require2FA && ' They will set up two-factor sign-in the first time they sign in.'}</p>
        {err && <div className="form-error">{err}</div>}
        <button hidden />
      </form>
    </Modal>
  )
}

function SetPassword({ user, onClose }: { user: User; onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [err, setErr] = useState('')
  const toast = useToast()
  const save = async (e?: React.FormEvent) => {
    e?.preventDefault(); setErr('')
    try { await api.patch(`/api/users/${user.id}`, { password }); toast(`Password set for ${user.username}. They were signed out.`); onClose() } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={`Set password for ${user.username}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={() => save()}>Set password</button></>}>
      <form className="form" onSubmit={save}>
        <label>New password (at least 10 characters)<input type="password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" /></label>
        {err && <div className="form-error">{err}</div>}
        <button hidden />
      </form>
    </Modal>
  )
}
