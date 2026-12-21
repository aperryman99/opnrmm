import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { osName } from '../format'

export function StatusDot({ online }: { online: boolean }) {
  return <span className={`dot ${online ? 'dot-on' : 'dot-off'}`} title={online ? 'Online' : 'Offline'} />
}

const osPaths: Record<string, ReactNode> = {
  windows: <path d="M3 5.5 10.5 4.5v7H3zM11.5 4.3 21 3v8.5h-9.5zM3 12.5h7.5v7L3 18.5zM11.5 12.5H21V21l-9.5-1.3z" fill="currentColor" />,
  darwin: <path d="M16.4 12.6c0-2.3 1.9-3.4 2-3.5-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.1-2.8.9-3.5.9-.7 0-1.8-.8-3-.8-1.5 0-3 .9-3.8 2.3-1.6 2.8-.4 7 1.2 9.3.8 1.1 1.7 2.4 2.9 2.3 1.2 0 1.6-.7 3-.7s1.8.7 3 .7c1.3 0 2.1-1.1 2.8-2.3.9-1.3 1.3-2.6 1.3-2.6s-2.5-1-2.5-3.8zM14.1 5.8c.6-.8 1.1-1.9 1-3-.9 0-2.1.6-2.7 1.4-.6.7-1.1 1.8-1 2.9 1 .1 2.1-.5 2.7-1.3z" fill="currentColor" />,
  linux: <path d="M12 2c-2.2 0-3.3 2-3.3 4.3 0 1.4.4 2.4-.6 3.9-1.1 1.6-2.9 4-2.9 6.6 0 .9.3 1.6.6 2.1-.7.4-1.6.8-1.6 1.7 0 1.2 2.5 1.4 4.2 1.4 1.1 0 2.2-.5 3.6-.5s2.5.5 3.6.5c1.7 0 4.2-.2 4.2-1.4 0-.9-.9-1.3-1.6-1.7.3-.5.6-1.2.6-2.1 0-2.6-1.8-5-2.9-6.6-1-1.5-.6-2.5-.6-3.9C15.3 4 14.2 2 12 2zm-1.5 4.2c.5 0 .8.5.8 1.1s-.3 1.1-.8 1.1-.8-.5-.8-1.1.3-1.1.8-1.1zm3 0c.5 0 .8.5.8 1.1s-.3 1.1-.8 1.1-.8-.5-.8-1.1.3-1.1.8-1.1zM12 9.3c.9 0 2 .6 2 1s-1.1 1.2-2 1.2-2-.8-2-1.2 1.1-1 2-1z" fill="currentColor" />,
}

export function OSIcon({ os, size = 16 }: { os: string; size?: number }) {
  return (
    <svg className={`os-icon os-${os}`} width={size} height={size} viewBox="0 0 24 24" aria-label={osName[os] ?? os}>
      {osPaths[os] ?? <circle cx="12" cy="12" r="8" fill="currentColor" />}
    </svg>
  )
}

export function UsageBar({ value, warn = 80, crit = 90 }: { value?: number; warn?: number; crit?: number }) {
  if (value === undefined || value === null) return <span className="muted">–</span>
  const cls = value >= crit ? 'bar-crit' : value >= warn ? 'bar-warn' : 'bar-ok'
  return (
    <div className="usage" title={`${value.toFixed(1)}%`}>
      <div className="usage-track"><div className={`usage-fill ${cls}`} style={{ width: `${Math.min(100, value)}%` }} /></div>
      <span className="usage-label">{Math.round(value)}%</span>
    </div>
  )
}

export function Badge({ kind, children }: { kind: string; children: ReactNode }) {
  return <span className={`badge badge-${kind}`}>{children}</span>
}

export function JobStatus({ status }: { status: string }) {
  const kind = { success: 'ok', failed: 'crit', timeout: 'crit', running: 'info', queued: 'muted' }[status] ?? 'muted'
  return <Badge kind={kind}>{status === 'running' && <span className="spin-sm" />}{status}</Badge>
}

export function Modal({ title, onClose, children, wide, footer }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean; footer?: ReactNode }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal ${wide ? 'modal-wide' : ''}`} role="dialog" aria-label={title}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button className="btn-icon" onClick={onClose} aria-label="Close">×</button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  )
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-title">{title}</div>
      {children && <div className="empty-body">{children}</div>}
    </div>
  )
}

export function Spinner() { return <div className="spinner" aria-label="Loading" /> }

export function CopyBox({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="copybox">
      <code>{text}</code>
      <button className="btn btn-sm" onClick={() => { navigator.clipboard?.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500) }}>
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}

// ---------- toasts ----------

type Toast = { id: number; text: string; kind: 'ok' | 'err' }
const ToastCtx = createContext<(text: string, kind?: 'ok' | 'err') => void>(() => {})
export const useToast = () => useContext(ToastCtx)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const push = useCallback((text: string, kind: 'ok' | 'err' = 'ok') => {
    const id = Date.now() + Math.random()
    setToasts((t) => [...t, { id, text, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4000)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts">{toasts.map((t) => <div key={t.id} className={`toast toast-${t.kind}`}>{t.text}</div>)}</div>
    </ToastCtx.Provider>
  )
}
