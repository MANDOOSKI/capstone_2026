import { useEffect, useState } from 'react'
import LoginPage from './pages/LoginPage.jsx'
import DashboardPage from './pages/DashboardPage.jsx'
import CollectPage from './pages/CollectPage.jsx'
import LogsPage from './pages/LogsPage.jsx'
import AnalysisPage from './pages/AnalysisPage.jsx'
import RulesPage from './pages/RulesPage.jsx'
import AlertsPage from './pages/AlertsPage.jsx'
import ReportsPage from './pages/ReportsPage.jsx'
import SettingsPage from './pages/SettingsPage.jsx'

const PAGES = {
  dashboard: DashboardPage,
  collect: CollectPage,
  logs: LogsPage,
  analysis: AnalysisPage,
  rules: RulesPage,
  alerts: AlertsPage,
  reports: ReportsPage,
  settings: SettingsPage,
}

const MENU = [
  ['dashboard', '대시보드'],
  ['collect', '로그 수집 관리'],
  ['logs', '로그 조회 · 파싱'],
  ['analysis', '로그 분석 · 위험 등급'],
  ['rules', '위협 탐지 규칙'],
  ['alerts', '경보 관리'],
  ['reports', '보고서'],
  ['settings', '시스템 설정'],
]

const currentPage = () => location.hash.slice(1) || 'dashboard'

export default function App() {
  const [page, setPage] = useState(currentPage)
  const [server, setServer] = useState('확인 중')
  const [newAlerts, setNewAlerts] = useState(0)

  useEffect(() => {
    const onHash = () => setPage(currentPage())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    fetch('/api/health').then((res) => (res.ok ? '정상' : '오류')).catch(() => '끊김').then(setServer)
  }, [])

  // 미확인 경보 건수 (메뉴 이동 · 30초마다 갱신)
  useEffect(() => {
    const load = () => fetch('/api/alerts/summary').then((res) => (res.ok ? res.json() : null))
      .then((s) => s && setNewAlerts(s.new_count)).catch(() => {})
    load()
    const timer = setInterval(load, 30000)
    return () => clearInterval(timer)
  }, [page])

  if (page === 'login') return <LoginPage />

  const key = PAGES[page] ? page : 'dashboard'
  const Page = PAGES[key]

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="logo">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" strokeWidth="2"
                 strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" />
              <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" />
            </svg>
          </div>
          <div>
            <div className="brand-name">경보기</div>
            <div className="muted small">SIEM 관리자</div>
          </div>
        </div>
        <nav className="nav" aria-label="주 메뉴">
          {MENU.map(([k, label]) => (
            <a key={k} href={'#' + k} className={k === key ? 'on' : undefined}
               aria-current={k === key ? 'page' : undefined}>
              {label}
              {k === 'alerts' && newAlerts > 0 && <span className="b crit" style={{ marginLeft: 'auto' }}>{newAlerts}</span>}
            </a>
          ))}
        </nav>
        <div style={{ marginTop: 'auto', borderTop: '1px solid #1E2733', padding: '16px 8px 0', display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ fontSize: 13, fontWeight: 600 }}>admin</div>
          <div className="muted small">세션 만료까지 [MM:SS]</div>
          <a href="#login" style={{ fontSize: 13 }}>로그아웃</a>
          <div className="muted small">서버 연결: {server}</div>
        </div>
      </aside>
      <main className="main">
        <Page />
      </main>
    </div>
  )
}
