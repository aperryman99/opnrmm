import { useState } from 'react'
import { api } from '../api'
import { useToast } from '../components/ui'

export default function Settings() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [err, setErr] = useState('')
  const toast = useToast()
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setErr('')
    if (next !== confirm) { setErr('The new passwords do not match'); return }
    try { await api.post('/api/me/password', { current, new: next }); toast('Password changed'); setCurrent(''); setNext(''); setConfirm('') }
    catch (e) { setErr((e as Error).message) }
  }
  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1></div></div>
      <section className="card narrow">
        <h2>Change password</h2>
        <form className="form" onSubmit={save}>
          <label>Current password<input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" /></label>
          <label>New password (at least 10 characters)<input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" /></label>
          <label>Confirm new password<input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" /></label>
          {err && <div className="form-error">{err}</div>}
          <div><button className="btn btn-primary">Update password</button></div>
        </form>
      </section>
    </div>
  )
}
