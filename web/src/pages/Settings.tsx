import { useState } from 'react'
import { api, type Enrolment, type Me } from '../api'
import { usePoll } from '../hooks'
import { Badge, Modal, useToast } from '../components/ui'
import { CodeInput, EnrolmentSteps, RecoveryCodes } from '../components/TwoFactor'

function PasswordCard() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [err, setErr] = useState('')
  const toast = useToast()
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setErr('')
    if (next !== confirm) { setErr('The new passwords do not match'); return }
    try { await api.post('/api/me/password', { current, new: next }); toast('Password changed. Other browsers were signed out.'); setCurrent(''); setNext(''); setConfirm('') }
    catch (e) { setErr((e as Error).message) }
  }
  return (
    <section className="card">
      <h2>Password</h2>
      <form className="form" onSubmit={save}>
        <label>Current password<input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" /></label>
        <label>New password (at least 10 characters)<input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" /></label>
        <label>Confirm new password<input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" /></label>
        {err && <div className="form-error">{err}</div>}
        <div><button className="btn btn-primary">Update password</button></div>
      </form>
    </section>
  )
}

function TwoFactorCard({ me, reload }: { me: Me; reload: () => void }) {
  const toast = useToast()
  const [enrol, setEnrol] = useState<Enrolment | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [dialog, setDialog] = useState<'disable' | 'regen' | null>(null)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState('')
  const on = me.user.totp_enabled

  const start = async () => {
    setErr(''); setCode('')
    try { setEnrol(await api.post<Enrolment>('/api/me/2fa/setup')) } catch (e) { toast((e as Error).message, 'err') }
  }
  const enable = async (e: React.FormEvent) => {
    e.preventDefault(); setErr('')
    try {
      const r = await api.post<{ recovery_codes: string[] }>('/api/me/2fa/enable', { code })
      setEnrol(null); setCode(''); setCodes(r.recovery_codes); reload()
    } catch (e) { setErr((e as Error).message) }
  }
  const confirmDialog = async (e: React.FormEvent) => {
    e.preventDefault(); setErr('')
    try {
      if (dialog === 'disable') {
        await api.post('/api/me/2fa/disable', { password, code }); toast('Two-factor sign-in turned off')
      } else {
        const r = await api.post<{ recovery_codes: string[] }>('/api/me/2fa/recovery-codes', { code }); setCodes(r.recovery_codes)
      }
      setDialog(null); setCode(''); setPassword(''); reload()
    } catch (e) { setErr((e as Error).message) }
  }

  return (
    <section className="card">
      <div className="card-head"><h2>Two-factor sign-in</h2>{on ? <Badge kind="ok">On</Badge> : <Badge kind="warn">Off</Badge>}</div>
      {on ? (
        <>
          <p className="muted">When you sign in you are asked for a code from your authenticator app. You have <b>{me.recovery_codes_left}</b> unused recovery codes.</p>
          <div className="row-actions">
            <button className="btn" onClick={() => { setDialog('regen'); setErr(''); setCode('') }}>New recovery codes</button>
            {!me.require_2fa && <button className="btn btn-danger-ghost" onClick={() => { setDialog('disable'); setErr(''); setCode('') }}>Turn off</button>}
          </div>
          {me.require_2fa && <p className="muted small">Your organisation requires two-factor sign-in, so it cannot be turned off. An admin can reset it if you move to a new phone.</p>}
        </>
      ) : enrol ? (
        <form className="form" onSubmit={enable}>
          <EnrolmentSteps enrolment={enrol} />
          <CodeInput value={code} onChange={setCode} />
          {err && <div className="form-error">{err}</div>}
          <div className="row-actions">
            <button className="btn btn-primary" disabled={code.length !== 6}>Turn on</button>
            <button type="button" className="btn" onClick={() => setEnrol(null)}>Cancel</button>
          </div>
        </form>
      ) : (
        <>
          <p className="muted">Protect your account with a code from your phone in addition to your password. An RMM can run commands on every managed device, so this is strongly recommended.</p>
          <div><button className="btn btn-primary" onClick={start}>Set up two-factor</button></div>
        </>
      )}

      {codes && (
        <Modal title="Save your recovery codes" onClose={() => setCodes(null)} footer={<button className="btn btn-primary" onClick={() => setCodes(null)}>I saved them</button>}>
          <RecoveryCodes codes={codes} username={me.user.username} />
        </Modal>
      )}
      {dialog && (
        <Modal title={dialog === 'disable' ? 'Turn off two-factor sign-in' : 'Create new recovery codes'} onClose={() => setDialog(null)}>
          <form className="form" onSubmit={confirmDialog}>
            {dialog === 'regen' && <p className="muted">Your old recovery codes will stop working.</p>}
            {dialog === 'disable' && <label>Password<input type="password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></label>}
            <label>Code from your authenticator app, or a recovery code<CodeInput value={code} onChange={setCode} allowRecovery autoFocus={dialog === 'regen'} /></label>
            {err && <div className="form-error">{err}</div>}
            <div className="row-actions">
              <button className={`btn ${dialog === 'disable' ? 'btn-danger' : 'btn-primary'}`} disabled={code.trim().length < 6}>{dialog === 'disable' ? 'Turn off' : 'Create codes'}</button>
              <button type="button" className="btn" onClick={() => setDialog(null)}>Cancel</button>
            </div>
          </form>
        </Modal>
      )}
    </section>
  )
}

function SessionsCard() {
  const toast = useToast()
  const revoke = async () => {
    try { await api.post('/api/me/sessions/revoke'); toast('Signed out of all other browsers') } catch (e) { toast((e as Error).message, 'err') }
  }
  return (
    <section className="card">
      <h2>Sessions</h2>
      <p className="muted">Sessions last 12 hours. If you signed in on a shared or lost computer, sign it out from here.</p>
      <div><button className="btn" onClick={revoke}>Sign out everywhere else</button></div>
    </section>
  )
}

function SecurityPolicyCard({ me, reload }: { me: Me; reload: () => void }) {
  const toast = useToast()
  const [busy, setBusy] = useState(false)
  const toggle = async () => {
    setBusy(true)
    try {
      await api.put('/api/settings/security', { require_2fa: !me.require_2fa })
      toast(me.require_2fa ? 'Two-factor is now optional' : 'Two-factor is now required for everyone')
      reload()
    } catch (e) { toast((e as Error).message, 'err') }
    finally { setBusy(false) }
  }
  return (
    <section className="card">
      <div className="card-head"><h2>Organisation security</h2><Badge kind="muted">Admin</Badge></div>
      <label className="switch-row">
        <div>
          <div className="switch-title">Require two-factor sign-in for all users</div>
          <div className="muted small">Users without it are signed out and must set up an authenticator app the next time they sign in.{!me.user.totp_enabled && ' Turn on two-factor for your own account first.'}</div>
        </div>
        <button type="button" role="switch" aria-checked={me.require_2fa} className={`switch ${me.require_2fa ? 'on' : ''}`} disabled={busy || (!me.require_2fa && !me.user.totp_enabled)} onClick={toggle}><span /></button>
      </label>
    </section>
  )
}

export default function Settings({ onChange }: { onChange: () => void }) {
  const { data: me, reload } = usePoll<Me>('/api/me', 0)
  const refresh = () => { reload(); onChange() }
  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1><p className="sub">Signed in as <b>{me?.user.username}</b>{me && <> · {me.user.role}</>}</p></div></div>
      {me && (
        <div className="settings-grid">
          <TwoFactorCard me={me} reload={refresh} />
          <PasswordCard />
          <SessionsCard />
          {me.user.role === 'admin' && <SecurityPolicyCard me={me} reload={refresh} />}
        </div>
      )}
    </div>
  )
}
