// Thin typed client for the OPNRMM REST API.

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message) }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'opnrmm' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  const data = text ? JSON.parse(text) : null
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/login')) window.dispatchEvent(new Event('opnrmm:unauthorized'))
    throw new ApiError(res.status, data?.error ?? res.statusText)
  }
  return data as T
}

export const api = {
  get: <T>(p: string) => request<T>('GET', p),
  post: <T>(p: string, b?: unknown) => request<T>('POST', p, b ?? {}),
  put: <T>(p: string, b: unknown) => request<T>('PUT', p, b),
  patch: <T>(p: string, b: unknown) => request<T>('PATCH', p, b),
  del: <T>(p: string) => request<T>('DELETE', p),
}

export type Role = 'admin' | 'technician' | 'viewer'

export interface User {
  id: number; username: string; role: Role; disabled: boolean; totp_enabled: boolean
  created_at: number; last_login_at: number
}

export interface Me { user: User; version: string; require_2fa: boolean; recovery_codes_left: number }

export interface Enrolment { secret: string; otpauth_uri: string; qr: string }

export interface LoginResult {
  user?: User
  mfa_required?: boolean
  mfa_setup_required?: boolean
  challenge?: string
  enrolment?: Enrolment
  recovery_codes?: string[]
  recovery_codes_left?: number
}

export const roleRank: Record<Role, number> = { viewer: 1, technician: 2, admin: 3 }
export const roleLabel: Record<Role, string> = { admin: 'Admin', technician: 'Technician', viewer: 'Viewer (read-only)' }

export interface Disk { mount: string; fstype: string; total: number; used: number; percent: number }

export interface Inventory {
  hostname: string; os: string; platform: string; platform_version: string; kernel_version: string; arch: string
  cpu_model: string; cpu_cores: number; memory_total: number; boot_time: number
  ip_addresses: string[] | null; mac_addresses: string[] | null; disks: Disk[] | null; logged_in_users: string[] | null
}

export interface Metrics {
  cpu_percent?: number; mem_percent?: number; mem_used?: number; disk_percent?: number
  uptime?: number; proc_count?: number; net_sent?: number; net_recv?: number
}

export interface Device {
  id: string; site: string; hostname: string; os: string; platform: string; platform_version: string; arch: string
  agent_version: string; inventory: Inventory; last_metrics: Metrics; enrolled_at: number; last_seen: number
  online: boolean; open_alerts: number
}

export interface MetricPoint { ts: number; cpu: number; mem: number; disk: number }

export interface Job {
  id: string; device_id: string; hostname?: string; name: string; shell: string; body: string
  status: 'queued' | 'running' | 'success' | 'failed' | 'timeout'
  exit_code: number | null; stdout: string; stderr: string; error: string; duration_ms: number
  created_by: string; created_at: number; finished_at: number | null
}

export interface Script { id: number; name: string; description: string; shell: string; body: string; os: string; created_at: number; updated_at: number }

export interface Alert {
  id: number; device_id: string; hostname: string; kind: string; severity: 'warning' | 'critical'
  message: string; created_at: number; resolved_at: number | null
}

export interface EnrollToken { token: string; label: string; site: string; created_at: number; expires_at: number; uses: number }

export interface AuditEntry { id: number; ts: number; actor: string; action: string; target: string; detail: string }

export interface Process { pid: number; name: string; user: string; cpu_percent: number; mem_rss: number; cmdline: string }

export interface Summary {
  devices: number; online: number; offline: number; by_os: Record<string, number>
  open_alerts: number; alerts_by_severity: Record<string, number>; recent_alerts: Alert[]; recent_jobs: Job[]
}
