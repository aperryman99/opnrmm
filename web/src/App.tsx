import { useEffect, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { api, roleRank, type Me } from './api'
import { usePoll } from './hooks'
import { Spinner } from './components/ui'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Devices from './pages/Devices'
import DeviceDetail from './pages/DeviceDetail'
import Scripts from './pages/Scripts'
import Jobs from './pages/Jobs'
import Alerts from './pages/Alerts'
import AddDevice from './pages/AddDevice'
import Audit from './pages/Audit'
import Settings from './pages/Settings'
import Users from './pages/Users'

const Icon = ({ d }: { d: string }) => (
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
)
const icons = {
  dash: 'M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z',
  devices: 'M3 5h18v11H3zM8 20h8M12 16v4',
  scripts: 'M8 9l-4 3 4 3M16 9l4 3-4 3M13.5 5l-3 14',
  jobs: 'M4 6h16M4 12h10M4 18h7M17 15l2 2 3-4',
  alerts: 'M12 3a6 6 0 0 0-6 6v4l-2 3h16l-2-3V9a6 6 0 0 0-6-6zM10 20a2 2 0 0 0 4 0',
  add: 'M12 5v14M5 12h14',
  audit: 'M6 3h9l4 4v14H6zM9 12h7M9 16h7M9 8h3',
  users: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
}

function Shell({ me, onLogout, refresh }: { me: Me; onLogout: () => void; refresh: () => void }) {
  const { user, version } = me
  const rank = roleRank[user.role] ?? 0
  const { data: alertCount } = usePoll<{ open_alerts: number }>('/api/summary', 15000)
  const link = (to: string, label: string, icon: string, badge?: number) => (
    <NavLink to={to} end={to === '/'} className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
      <Icon d={icon} /><span>{label}</span>{!!badge && <span className="nav-badge">{badge}</span>}
    </NavLink>
  )
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <div><div className="brand-name">OPNRMM</div><div className="brand-sub">v{version}</div></div>
        </div>
        <nav>
          {link('/', 'Dashboard', icons.dash)}
          {link('/devices', 'Devices', icons.devices)}
          {link('/alerts', 'Alerts', icons.alerts, alertCount?.open_alerts)}
          {link('/scripts', 'Scripts', icons.scripts)}
          {link('/jobs', 'Job history', icons.jobs)}
          <div className="nav-sep" />
          {rank >= 2 && link('/add-device', 'Add device', icons.add)}
          {rank >= 3 && link('/users', 'Users', icons.users)}
          {rank >= 3 && link('/audit', 'Audit log', icons.audit)}
          {link('/settings', 'Settings', icons.settings)}
        </nav>
        <div className="sidebar-foot">
          <div className="avatar">{user.username[0]?.toUpperCase()}</div>
          <div className="who">{user.username}<div className="who-role">{user.role}</div></div>
          <button className="btn-link" onClick={onLogout}>Sign out</button>
        </div>
      </aside>
      <main className="main">
        {!user.totp_enabled && (
          <div className="banner banner-warn">
            <span>Your account is protected by a password only. Add a code from your phone to keep devices safe if the password leaks.</span>
            <NavLink to="/settings" className="btn btn-sm">Set up two-factor</NavLink>
          </div>
        )}
        {user.totp_enabled && me.recovery_codes_left <= 3 && (
          <div className="banner banner-warn">
            <span>You have {me.recovery_codes_left} recovery codes left. Create new ones so you can still sign in if you lose your phone.</span>
            <NavLink to="/settings" className="btn btn-sm">Open settings</NavLink>
          </div>
        )}
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/devices" element={<Devices />} />
          <Route path="/devices/:id" element={<DeviceDetail />} />
          <Route path="/scripts" element={<Scripts />} />
          <Route path="/jobs" element={<Jobs />} />
          <Route path="/alerts" element={<Alerts />} />
          {rank >= 2 && <Route path="/add-device" element={<AddDevice />} />}
          {rank >= 3 && <Route path="/users" element={<Users me={me} />} />}
          {rank >= 3 && <Route path="/audit" element={<Audit />} />}
          <Route path="/settings" element={<Settings onChange={refresh} />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </main>
    </div>
  )
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const nav = useNavigate()
  const refresh = () => api.get<Me>('/api/me').then(setMe).catch(() => setMe(null))

  useEffect(() => {
    refresh()
    const h = () => setMe(null)
    window.addEventListener('opnrmm:unauthorized', h)
    return () => window.removeEventListener('opnrmm:unauthorized', h)
  }, [])

  if (me === undefined) return <div className="center-screen"><Spinner /></div>
  if (me === null) return <Login onLogin={() => { refresh(); nav('/') }} />
  return <Shell me={me} refresh={refresh} onLogout={async () => { await api.post('/api/logout'); setMe(null) }} />
}
