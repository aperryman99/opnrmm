import { useState } from 'react'
import { api, type Enrolment, type LoginResult } from '../api'
import { CodeInput, EnrolmentSteps, RecoveryCodes } from '../components/TwoFactor'

type Step =
  | { kind: 'password' }
  | { kind: 'code'; challenge: string }
  | { kind: 'setup'; challenge: string; enrolment: Enrolment }
  | { kind: 'recovery'; codes: string[] }

export default function Login({ onLogin }: { onLogin: () => void }) {
  const [step, setStep] = useState<Step>({ kind: 'password' })
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const restart = () => { setStep({ kind: 'password' }); setCode(''); setError(''); setUseRecovery(false) }

  const submitPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const r = await api.post<LoginResult>('/api/login', { username, password })
      setPassword('')
      if (r.mfa_required && r.challenge) setStep({ kind: 'code', challenge: r.challenge })
      else if (r.mfa_setup_required && r.challenge && r.enrolment) setStep({ kind: 'setup', challenge: r.challenge, enrolment: r.enrolment })
      else onLogin()
    } catch (err) { setError((err as Error).message) }
    finally { setBusy(false) }
  }

  const submitCode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (step.kind !== 'code' && step.kind !== 'setup') return
    setBusy(true); setError('')
    try {
      const r = await api.post<LoginResult>('/api/login/verify', { challenge: step.challenge, code })
      if (r.recovery_codes?.length) { setStep({ kind: 'recovery', codes: r.recovery_codes }); return }
      onLogin()
    } catch (err) {
      const msg = (err as Error).message
      if (msg.includes('expired')) { restart(); setError('That took too long. Please sign in again.') }
      else { setError(msg); setCode('') }
    } finally { setBusy(false) }
  }

  const brand = <div className="login-brand"><img src="/favicon.svg" alt="" width={40} height={40} /><div><h1>OPNRMM</h1><p>Open-source remote monitoring and management</p></div></div>

  if (step.kind === 'recovery') {
    return (
      <div className="login-wrap">
        <div className="login-card wide">
          {brand}
          <h2 className="login-title">Two-factor sign-in is on</h2>
          <RecoveryCodes codes={step.codes} username={username} />
          <button className="btn btn-primary btn-block" onClick={onLogin}>I saved my codes, continue</button>
        </div>
      </div>
    )
  }

  if (step.kind === 'code' || step.kind === 'setup') {
    const setup = step.kind === 'setup'
    return (
      <div className="login-wrap">
        <form className={`login-card ${setup ? 'wide' : ''}`} onSubmit={submitCode}>
          {brand}
          {setup ? (
            <>
              <h2 className="login-title">Set up two-factor sign-in</h2>
              <p className="muted">Your organisation requires a second step when you sign in. This takes about a minute.</p>
              <EnrolmentSteps enrolment={step.enrolment} />
            </>
          ) : (
            <>
              <h2 className="login-title">Enter your code</h2>
              <p className="muted">{useRecovery ? 'Type one of the recovery codes you saved when you set up two-factor.' : 'Open your authenticator app and type the 6-digit code for OPNRMM.'}</p>
            </>
          )}
          <CodeInput key={useRecovery ? 'r' : 'c'} value={code} onChange={setCode} allowRecovery={useRecovery} />
          {error && <div className="form-error">{error}</div>}
          <button className="btn btn-primary btn-block" disabled={busy || code.trim().length < 6}>{busy ? 'Checking…' : setup ? 'Turn on and sign in' : 'Verify'}</button>
          <div className="login-links">
            {!setup && <button type="button" className="btn-link" onClick={() => { setUseRecovery(!useRecovery); setCode(''); setError('') }}>{useRecovery ? 'Use authenticator app' : 'Lost your phone? Use a recovery code'}</button>}
            <button type="button" className="btn-link muted-link" onClick={restart}>Back</button>
          </div>
        </form>
      </div>
    )
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submitPassword}>
        {brand}
        <label>Username<input autoFocus value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></label>
        {error && <div className="form-error">{error}</div>}
        <button className="btn btn-primary btn-block" disabled={busy || !username || !password}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <p className="login-hint">First run? Sign in as <code>admin</code>. The password is printed in the server log and saved to <code>initial-admin-password.txt</code> in the data directory.</p>
      </form>
    </div>
  )
}
