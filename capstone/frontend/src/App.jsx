import { useEffect, useRef, useState } from 'react'
import LoginPage from './pages/LoginPage.jsx'
import DashboardPage from './pages/DashboardPage.jsx'
import CollectPage from './pages/CollectPage.jsx'
import LogsPage from './pages/LogsPage.jsx'
import AnalysisPage from './pages/AnalysisPage.jsx'
import RulesPage from './pages/RulesPage.jsx'
import AlertsPage from './pages/AlertsPage.jsx'
import ReportsPage from './pages/ReportsPage.jsx'
import SettingsPage from './pages/SettingsPage.jsx'
import PasswordPage from './pages/PasswordPage.jsx'
import { api, applyTheme, setSession } from './api.js'

const PAGES = {
  dashboard: DashboardPage,
  collect: CollectPage,
  logs: LogsPage,
  analysis: AnalysisPage,
  rules: RulesPage,
  alerts: AlertsPage,
  reports: ReportsPage,
  settings: SettingsPage,
  password: PasswordPage,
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

// #analysis?threat=5 처럼 쿼리가 붙어도 화면 키는 ? 앞까지
const currentPage = () => location.hash.slice(1).split('?')[0] || 'dashboard'
const ROLES = { ADMIN: '관리자', ANALYST: '분석가', VIEWER: '조회자' }
const SEV = { CRITICAL: ['Critical', 'crit'], HIGH: ['High', 'high'], MEDIUM: ['Medium', 'med'], LOW: ['Low', 'low'], INFO: ['Info', 'info'] }
const TOAST_MS = 15000   // 새 경보 팝업이 떠 있는 시간
const TOAST_MAX = 3      // 한 번에 보이는 팝업 수 (나머지는 "외 N건")

function mmss(ms) {
  const sec = Math.max(0, Math.floor(ms / 1000))
  return String(Math.floor(sec / 60)).padStart(2, '0') + ':' + String(sec % 60).padStart(2, '0')
}

function toLogin(message) {
  setSession('loginMessage', message)
  location.hash = 'login'
}

export default function App() {
  const [page, setPage] = useState(currentPage)
  const [server, setServer] = useState('확인 중')
  const [newAlerts, setNewAlerts] = useState(0)
  const [toasts, setToasts] = useState([])     // 새 경보 팝업 { alert_id, ... }
  const lastAlertId = useRef(null)              // 마지막으로 본 경보 번호. null 이면 첫 조회(기준만 잡고 팝업 없음)
  const [me, setMe] = useState(null)
  const [now, setNow] = useState(Date.now)
  const [logoutError, setLogoutError] = useState('')
  const [policy, setPolicy] = useState(null)   // GET /auth/policy (공개). 화면 갱신 주기 · 안내 문구 값
  const [prefs, setPrefs] = useState(null)     // GET /settings/preferences (테마 · 목록 표시 항목)
  const inApp = page !== 'login'

  useEffect(() => {
    const onHash = () => setPage(currentPage())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    api('/health', { background: true }).then(() => '정상')
      .catch((e) => (e.status ? '오류' : '끊김')).then(setServer)
  }, [])

  // 정책 값. 실패하면 메뉴 이동 때 다시 시도
  useEffect(() => {
    if (!policy) api('/auth/policy', { background: true }).then(setPolicy).catch(() => {})
  }, [page, policy])

  // 화면 설정: 로그인 후 한 번 받아 테마 적용 (로그아웃하면 비워서 다음 사용자 것을 다시 받는다)
  useEffect(() => {
    if (!inApp) return setPrefs(null)
    if (!prefs) api('/settings/preferences', { background: true })
      .then((p) => { setPrefs(p); applyTheme(p.theme) }).catch(() => {})
  }, [page, inApp, prefs])

  // 로그인 사용자 · 세션 만료 시각 (메뉴 이동 · ui_session_refresh_sec 마다 갱신. 다른 API 호출이 만료를 연장했을 수 있음)
  useEffect(() => {
    if (!inApp) return setMe(null)
    // 서버 시계 기준으로 남은 시간을 계산하도록 시계 차이(offset)를 함께 저장
    const load = () => api('/auth/me', { background: true })
      .then((m) => setMe({ ...m, offset: Date.parse(m.server_time) - Date.now() || 0 })).catch(() => {})
    load()
    if (!policy) return   // 주기는 정책을 받은 뒤에 시작
    const timer = setInterval(load, policy.ui_session_refresh_sec * 1000)
    return () => clearInterval(timer)
  }, [page, inApp, policy])

  // 미확인 경보 건수 + 새 경보 팝업 (메뉴 이동 · ui_alert_poll_sec 마다 갱신)
  useEffect(() => {
    if (!inApp) { lastAlertId.current = null; setToasts([]); return }
    const load = () => {
      api('/alerts/summary', { background: true }).then((s) => setNewAlerts(s.new_count)).catch(() => {})
      api('/alerts?status=NEW&size=20', { background: true }).then((r) => {
        const top = r.content.reduce((m, a) => Math.max(m, a.alert_id), 0)
        const prev = lastAlertId.current
        lastAlertId.current = Math.max(prev ?? 0, top)
        if (prev === null) return   // 로그인 직후 · 새로고침: 이미 있던 경보는 팝업으로 띄우지 않음
        const fresh = r.content.filter((a) => a.alert_id > prev)
        if (fresh.length) setToasts((t) => [...fresh, ...t].slice(0, 20))
      }).catch(() => {})
    }
    load()
    if (!policy) return
    const timer = setInterval(load, policy.ui_alert_poll_sec * 1000)
    return () => clearInterval(timer)
  }, [page, inApp, policy])

  // 팝업은 TOAST_MS 뒤 자동으로 닫힘
  useEffect(() => {
    if (!toasts.length) return
    const timer = setTimeout(() => setToasts((t) => t.slice(0, -1)), TOAST_MS)
    return () => clearTimeout(timer)
  }, [toasts])
  const closeToast = (id) => setToasts((t) => t.filter((a) => a.alert_id !== id))

  // 세션 만료 카운트다운 (1초)
  useEffect(() => {
    if (!me) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [me])

  const remaining = me ? Date.parse(me.expires_at) - (now + me.offset) : null
  useEffect(() => {
    if (inApp && remaining !== null && remaining <= 0) {
      setMe(null)
      toLogin('세션이 만료되었습니다. 다시 로그인하세요.')
    }
  }, [inApp, remaining])

  function logout(e) {
    e.preventDefault()
    setLogoutError('')
    api('/auth/logout', { method: 'POST' })
      .then(() => toLogin('로그아웃되었습니다.'))
      .catch(() => setLogoutError('로그아웃 요청이 서버에 전달되지 않았습니다. 다시 시도하세요.'))
  }

  if (page === 'login') return <LoginPage policy={policy} />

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
          {/* VIEWER 는 보고서 API 가 모두 403 → 메뉴 숨김 */}
          {MENU.filter(([k]) => !(k === 'reports' && me?.role === 'VIEWER')).map(([k, label]) => (
            <a key={k} href={'#' + k} className={k === key ? 'on' : undefined}
               aria-current={k === key ? 'page' : undefined}>
              {label}
              {k === 'alerts' && newAlerts > 0 && <span className="b crit" style={{ marginLeft: 'auto' }}>{newAlerts}</span>}
            </a>
          ))}
        </nav>
        <div style={{ marginTop: 'auto', borderTop: '1px solid var(--line)', padding: '16px 8px 0', display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ fontSize: 13, fontWeight: 600 }}>
            {me ? `${me.display_name} (${ROLES[me.role] ?? me.role})` : '확인 중'}
          </div>
          <a href="#password" style={{ fontSize: 13 }} aria-current={key === 'password' ? 'page' : undefined}>비밀번호 변경</a>
          <div className="muted small">세션 만료까지 <span role="timer">{remaining === null ? '--:--' : mmss(remaining)}</span></div>
          <a href="#login" style={{ fontSize: 13 }} onClick={logout}>로그아웃</a>
          {logoutError && <div role="alert" className="error small">{logoutError}</div>}
          <div className="muted small">서버 연결: {server}</div>
        </div>
      </aside>
      <main className="main">
        <Page me={me} policy={policy} prefs={prefs} setPrefs={setPrefs} />
      </main>
      <div className="toasts" role="status" aria-live="polite">
        {toasts.slice(0, TOAST_MAX).map((a) => (
          <div key={a.alert_id} className="toast">
            <div className="toast-head">
              <span className={'b ' + (SEV[a.severity]?.[1] ?? 'info')}>{SEV[a.severity]?.[0] ?? a.severity}</span>
              <strong>새 경보</strong>
              <span className="muted small">{a.alert_no}</span>
              <button type="button" className="toast-x" aria-label="팝업 닫기" onClick={() => closeToast(a.alert_id)}>✕</button>
            </div>
            <div className="toast-title">{a.title}{a.source_target_name && ` (${a.source_target_name})`}</div>
            <div className="small">
              {(a.host_name ?? a.target_name) && <>탐지: {a.host_name ?? a.target_name} · </>}
              <a href="#alerts" onClick={() => closeToast(a.alert_id)}>경보 관리</a>
              {a.threat_id != null && <> · <a href={`#analysis?threat=${a.threat_id}`} onClick={() => closeToast(a.alert_id)}>위협 상세</a></>}
            </div>
          </div>
        ))}
        {toasts.length > TOAST_MAX && <div className="toast muted small">외 {toasts.length - TOAST_MAX}건 · <a href="#alerts" onClick={() => setToasts([])}>경보 관리에서 보기</a></div>}
      </div>
    </div>
  )
}
