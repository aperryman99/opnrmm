import { useState } from 'react'
import type { Enrolment } from '../api'

// Formats a base32 secret in groups of four for easier manual entry.
const group = (s: string) => s.replace(/(.{4})/g, '$1 ').trim()

// CodeInput is a 6-digit one-time-code field that also accepts recovery codes.
export function CodeInput({ value, onChange, allowRecovery, autoFocus = true }: { value: string; onChange: (v: string) => void; allowRecovery?: boolean; autoFocus?: boolean }) {
  return (
    <input
      className="code-input"
      autoFocus={autoFocus}
      value={value}
      onChange={(e) => onChange(allowRecovery ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6))}
      inputMode={allowRecovery ? 'text' : 'numeric'}
      autoComplete="one-time-code"
      placeholder={allowRecovery ? '123456 or recovery code' : '123456'}
      spellCheck={false}
      aria-label="Authentication code"
    />
  )
}

// EnrolmentSteps shows the QR code and secret for adding OPNRMM to an authenticator app.
export function EnrolmentSteps({ enrolment }: { enrolment: Enrolment }) {
  const [showKey, setShowKey] = useState(false)
  return (
    <div className="enrol">
      <ol className="enrol-steps">
        <li>Open an authenticator app on your phone, such as Microsoft Authenticator, Google Authenticator, 1Password, Bitwarden or Authy.</li>
        <li>Add an account and scan this QR code.</li>
        <li>Type the 6-digit code the app shows.</li>
      </ol>
      <div className="enrol-qr">
        {enrolment.qr && <img src={enrolment.qr} alt="QR code for your authenticator app" width={180} height={180} />}
        <button type="button" className="btn-link" onClick={() => setShowKey(!showKey)}>{showKey ? 'Hide setup key' : "Can't scan? Enter a setup key instead"}</button>
        {showKey && <code className="enrol-key">{group(enrolment.secret)}</code>}
      </div>
    </div>
  )
}

// RecoveryCodes lists one-time backup codes with copy and download buttons.
export function RecoveryCodes({ codes, username }: { codes: string[]; username: string }) {
  const [copied, setCopied] = useState(false)
  const text = `OPNRMM recovery codes for ${username} (${window.location.host})\nEach code works once. Keep them somewhere safe.\n\n${codes.join('\n')}\n`
  const download = () => {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    a.download = `opnrmm-recovery-codes-${username}.txt`
    a.click()
    URL.revokeObjectURL(a.href)
  }
  return (
    <div className="recovery">
      <p className="muted">If you lose your phone, each of these codes lets you sign in once. Save them in a password manager or print them. They will not be shown again.</p>
      <div className="recovery-grid">{codes.map((c) => <code key={c}>{c}</code>)}</div>
      <div className="row-actions">
        <button type="button" className="btn btn-sm" onClick={() => { navigator.clipboard?.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500) }}>{copied ? 'Copied' : 'Copy'}</button>
        <button type="button" className="btn btn-sm" onClick={download}>Download .txt</button>
      </div>
    </div>
  )
}
