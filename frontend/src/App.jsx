import { useCallback, useEffect, useRef, useState } from 'react'
import './App.css'

const tabs = [
  ['dashboard', '◈', '보안 대시보드'],
  ['history', '↗', '접속 이력'],
  ['password', '⌘', '비밀번호 변경'],
  ['security', '◉', '인증 상태'],
]
const resultLabels = { SUCCESS: '로그인 성공', FAIL: '인증 실패', LOCKED: '계정 잠금', LOGOUT: '로그아웃', EXPIRED: '세션 만료' }
const statusLabels = { NEW: '미확인', ACK: '확인', RESOLVED: '처리 완료' }
const date = (value) => value ? new Date(value).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' }) : '—'

async function api(path, data) {
  const response = await fetch(`/api${path}`, {
    method: data === undefined ? 'GET' : 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-SIEM-Request': '1' },
    ...(data !== undefined ? { body: JSON.stringify(data) } : {}),
  })
  let result
  try { result = await response.json() } catch { throw new Error('서버에 연결하지 못했습니다. 백엔드 실행 상태를 확인해 주세요.') }
  if (!response.ok) {
    const error = new Error(result.message || '요청을 처리하지 못했습니다.')
    error.status = response.status
    error.code = result.code
    throw error
  }
  return result
}

function Brand() {
  return <div className="brand"><span className="brand-mark">경</span><span>경보기<small>SECURITY OPERATIONS</small></span></div>
}

function App() {
  const [auth, setAuth] = useState(null)
  const [loading, setLoading] = useState(true)
  const [notice, setNotice] = useState('')
  const [page, setPage] = useState('dashboard')
  const [theme, setTheme] = useState(() => localStorage.getItem('siem-theme') || 'system')

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('siem-theme', theme)
  }, [theme])

  const expired = useCallback((error) => {
    if (error.status === 401) {
      setAuth(null)
      setPage('dashboard')
      setNotice(error.message)
    }
  }, [])

  useEffect(() => {
    api('/auth/status').then(setAuth).catch((error) => {
      if (error.status !== 401) setNotice(error.message)
    }).finally(() => setLoading(false))
  }, [])

  const isAuthenticated = Boolean(auth)

  useEffect(() => {
    if (!isAuthenticated) return undefined
    let lastActivity = Date.now()
    let pending = false
    const check = () => api('/auth/status').then(setAuth).catch(expired)
    const timer = setInterval(check, 15000)
    const activity = () => {
      if (Date.now() - lastActivity < 30000 || pending) return
      pending = true
      lastActivity = Date.now()
      api('/auth/activity', {}).then((result) => setAuth((current) => current ? { ...current, expires_at: result.expires_at } : current)).catch(expired).finally(() => { pending = false })
    }
    window.addEventListener('pointerdown', activity)
    window.addEventListener('keydown', activity)
    return () => {
      clearInterval(timer)
      window.removeEventListener('pointerdown', activity)
      window.removeEventListener('keydown', activity)
    }
  }, [isAuthenticated, expired])

  async function navigate(next) {
    try {
      setAuth(await api('/auth/me'))
      setPage(next)
      setNotice('')
    } catch (error) { expired(error); setNotice(error.message) }
  }

  async function logout() {
    try {
      await api('/auth/logout', {})
      setAuth(null)
      setPage('dashboard')
      setNotice('안전하게 로그아웃되었습니다.')
    } catch (error) { expired(error); setNotice(error.message) }
  }

  if (loading) return <div className="loading" role="status">경보기 보안 관제 시스템에 연결 중입니다…</div>
  if (!auth) return <Login notice={notice} onLogin={(result) => { setAuth(result); setNotice(''); setPage('dashboard') }} />

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <Brand />
        <div className="workspace"><span className="live-dot" /> SIEM 워크스페이스 <span className="workspace-tag">LOCAL</span></div>
        <div className="nav-label">워크스페이스</div>
        <nav aria-label="주요 메뉴">{tabs.map(([key, icon, label]) => <button key={key} className={page === key ? 'nav-item active' : 'nav-item'} onClick={() => navigate(key)} aria-current={page === key ? 'page' : undefined}><span>{icon}</span>{label}{page === key && <i />}</button>)}</nav>
        <div className="sidebar-bottom"><div className="secure-card"><span>◉</span><strong>보안 연결 활성화</strong><p>인증된 세션으로 보호되고 있습니다.</p></div><div className="profile"><div className="avatar">{auth.user.display_name.slice(0, 1)}</div><div><strong>{auth.user.display_name}</strong><small>{auth.user.role} · {auth.user.login_id}</small></div><button className="icon-button" onClick={logout} aria-label="로그아웃" title="로그아웃">↪</button></div></div>
      </aside>
      <div className="main-column">
        <header className="topbar"><span>워크스페이스 <span className="separator">/</span> <strong>{tabs.find(([key]) => key === page)[2]}</strong></span><div className="topbar-actions"><span className="connection"><span className="live-dot" /> PostgreSQL 연결</span><label className="theme-label">테마 <select aria-label="테마" value={theme} onChange={(event) => setTheme(event.target.value)}><option value="system">시스템</option><option value="light">라이트</option><option value="dark">다크</option></select></label></div></header>
        <main>
          {notice && <div className="notice" role="status">{notice}</div>}
          {page === 'dashboard' && <Dashboard onError={expired} />}
          {page === 'history' && <History role={auth.user.role} onError={expired} />}
          {page === 'security' && <Security auth={auth} onError={expired} />}
          {page === 'password' && <Password auth={auth} onChanged={(message) => { setAuth(null); setNotice(message); setPage('dashboard') }} onError={expired} />}
          <footer>경보기 SIEM <span>인증 관리 · WBS 1.1–1.4</span><span>표시 시각: 대한민국 (KST)</span></footer>
        </main>
      </div>
    </div>
  )
}

function Login({ notice, onLogin }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [visible, setVisible] = useState(false)
  async function submit(event) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    try { onLogin(await api('/auth/login', { login_id: form.get('login_id'), password: form.get('password') })) }
    catch (failure) { setError(failure.message) }
    finally { setBusy(false) }
  }
  return <div className="login-page"><section className="login-story"><Brand /><div className="story-content"><span className="eyebrow">SECURITY INFORMATION & EVENT MANAGEMENT</span><h1>흩어진 위협을 연결하고,<br />보안의 흐름을 읽다.</h1><p>로그부터 위협까지, 하나의 관제 화면에서.<br />경보기와 함께 안전한 운영을 시작하세요.</p><div className="radar" aria-hidden="true"><div className="radar-ring ring-one" /><div className="radar-ring ring-two" /><div className="radar-ring ring-three" /><div className="radar-axis" /><div className="radar-axis vertical" /><span className="radar-center">경</span><i className="radar-point point-one" /><i className="radar-point point-two" /><i className="radar-point point-three" /><div className="radar-caption"><span className="live-dot" /> 위협을 놓치지 않는 시선</div></div></div><small>경보기 SIEM · 통합 보안 관제 플랫폼</small></section><section className="login-form-section"><div className="login-card"><span className="eyebrow">WELCOME BACK</span><h2>워크스페이스 로그인</h2><p>계정으로 로그인하여 보안 현황을 확인하세요.</p>{notice && <div className="notice" role="status">{notice}</div>}<form onSubmit={submit}><label htmlFor="login_id">아이디</label><input id="login_id" name="login_id" autoComplete="username" placeholder="아이디를 입력하세요" required maxLength={50} disabled={busy} /><label htmlFor="login_password">비밀번호</label><div className="password-input"><input id="login_password" name="password" type={visible ? 'text' : 'password'} autoComplete="current-password" placeholder="비밀번호를 입력하세요" required disabled={busy} /><button type="button" aria-label={visible ? '비밀번호 숨기기' : '비밀번호 보기'} onClick={() => setVisible(!visible)}>{visible ? '숨김' : '보기'}</button></div>{error && <div className="error" role="alert">{error}</div>}<button className="primary login-submit" disabled={busy}>{busy ? '인증 중…' : '로그인'} <span>→</span></button></form><div className="login-help">◈ 계정 접근이 어려운 경우 시스템 관리자에게 문의하세요.</div><div className="login-policy"><span>서버 세션 인증</span><span>비밀번호 암호화 저장</span></div></div></section></div>
}

function PageTitle({ eyebrow, title, children, action }) {
  return <div className="page-heading"><div><span className="eyebrow">{eyebrow}</span><h1>{title}</h1><p>{children}</p></div>{action}</div>
}

function Dashboard({ onError }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [updated, setUpdated] = useState(null)
  const load = useCallback(async () => {
    setBusy(true)
    setError('')
    try { setData(await api('/dashboard')); setUpdated(new Date()) }
    catch (failure) { onError(failure); setError(failure.message) }
    finally { setBusy(false) }
  }, [onError])
  useEffect(() => { Promise.resolve().then(load) }, [load])
  return <><PageTitle eyebrow="SECURITY OVERVIEW" title="보안 대시보드" action={<button className="secondary" onClick={load} disabled={busy}>↻ {busy ? '불러오는 중' : '새로고침'}</button>}>위협의 징후부터 대응 현황까지, 보안 상태를 한눈에 확인하세요.</PageTitle>{error && <div className="error" role="alert">{error}</div>}{!data && !error && <div className="loading" role="status">보안 데이터를 불러오는 중…</div>}{data && <><div className="data-range"><span><span className="live-dot" /> DB 적재 데이터 전체 기간</span><span>{date(data.period.start)} — {date(data.period.end)}</span></div><div className="stats-grid">{[['수집된 원본 로그', data.counts.logs, '전체 수집 데이터', '≋', 'blue'], ['탐지된 위협', data.counts.threats, '분석된 위협 이벤트', '◈', 'purple'], ['미확인 경보', data.counts.new_alerts, '확인이 필요한 경보', '♧', 'orange'], ['활성 수집 대상', data.counts.targets, '삭제·중지 대상 제외', '▣', 'green']].map(([title, value, subtitle, icon, color]) => <section className={`stat-card ${color}`} key={title}><div className="stat-top"><span>{title}</span><span className="stat-icon">{icon}</span></div><strong>{value.toLocaleString()}<small>건</small></strong><p>{subtitle}</p></section>)}</div><div className="dashboard-grid"><section className="panel alert-panel"><div className="panel-heading"><div><h2>최근 보안 경보</h2><p>최신 발생 순으로 확인하는 탐지 내역</p></div><span className="subtle-tag">최근 8건</span></div><div className="table-wrap"><table><thead><tr><th>경보 / 탐지 내용</th><th>위험도</th><th>출발지 IP</th><th>상태</th></tr></thead><tbody>{data.alerts.map((alert) => <tr key={alert.alert_no}><td><strong>{alert.title}</strong><small>{alert.alert_no} · {date(alert.created_at)}</small></td><td><span className={`badge ${alert.severity.toLowerCase()}`}>{alert.severity}</span></td><td className="mono">{alert.source_ip || '—'}</td><td><span className={`status-dot ${alert.status.toLowerCase()}`} />{statusLabels[alert.status]}</td></tr>)}</tbody></table>{data.alerts.length === 0 && <p className="empty">등록된 경보가 없습니다.</p>}</div></section><div className="side-panels"><section className="panel"><div className="panel-heading"><div><h2>위험도 분포</h2><p>전체 경보의 위험 등급</p></div></div><div className="severity-list">{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((severity) => { const value = Number(data.severities.find((item) => item.severity === severity)?.count || 0); const total = data.severities.reduce((sum, item) => sum + Number(item.count), 0); return <div key={severity} className="severity-row"><div><span className={`status-dot ${severity.toLowerCase()}`} />{severity}<strong>{value}</strong></div><div className="bar-track"><div className={`bar ${severity.toLowerCase()}`} style={{ width: `${total ? value / total * 100 : 0}%` }} /></div></div> })}</div></section><section className="panel services"><div className="panel-heading"><div><h2>서비스 상태</h2><p>더미 데이터에 저장된 상태 스냅샷</p></div></div>{data.services.map((service) => <div className="service-row" key={service.name} title={`${service.message || ''} · ${date(service.last_heartbeat_at)}`}><span>{service.name}</span><span className={service.status === 'UP' || service.status === 'OK' || service.status === 'HEALTHY' || service.status === 'RUNNING' ? 'service-ok' : 'service-warning'}>{service.status}</span></div>)}</section></div></div><p className="update-time">마지막 조회: {date(updated)} · 조회용 더미 데이터이며 실시간 수집 상태가 아닙니다.</p></>}</>
}

function History({ role, onError }) {
  const [items, setItems] = useState([])
  const [filter, setFilter] = useState('')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const load = useCallback(async () => {
    setBusy(true)
    setError('')
    try { setItems((await api('/auth/history')).items) }
    catch (failure) { onError(failure); setError(failure.message) }
    finally { setBusy(false) }
  }, [onError])
  useEffect(() => { Promise.resolve().then(load) }, [load])
  const shown = items.filter((item) => (!filter || item.result === filter) && `${item.input_login_id} ${item.client_ip}`.toLowerCase().includes(query.toLowerCase()))
  return <><PageTitle eyebrow="ACCESS HISTORY" title="접속 이력" action={<button className="secondary" onClick={load} disabled={busy}>{busy ? '조회 중…' : '↻ 새로고침'}</button>}>{role === 'ADMIN' ? '전체 계정' : '내 계정'}의 최신 인증 이력 100건을 확인합니다.</PageTitle>{error && <div className="error" role="alert">{error}</div>}<section className="panel"><div className="filters"><input aria-label="아이디 또는 IP 검색" placeholder="아이디 또는 IP 검색" value={query} onChange={(event) => setQuery(event.target.value)} /><select aria-label="인증 결과 필터" value={filter} onChange={(event) => setFilter(event.target.value)}><option value="">모든 인증 결과</option>{Object.entries(resultLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><span>{shown.length}건</span></div><div className="table-wrap"><table><thead><tr><th>발생 시각</th><th>아이디</th><th>접속 IP</th><th>결과</th><th>상세 사유</th></tr></thead><tbody>{shown.map((item) => <tr key={item.history_id}><td>{date(item.created_at)}</td><td><strong>{item.input_login_id}</strong></td><td className="mono">{item.client_ip}</td><td><span className={`badge ${item.result === 'SUCCESS' ? 'success' : item.result === 'LOCKED' || item.result === 'FAIL' ? 'high' : 'neutral'}`}>{resultLabels[item.result]}</span></td><td>{item.fail_reason || '—'}</td></tr>)}</tbody></table>{!shown.length && <p className="empty">{busy ? '이력을 불러오는 중…' : '조회 조건에 해당하는 이력이 없습니다.'}</p>}</div></section></>
}


function Security({ auth, onError }) {
  const [data, setData] = useState(null)
  const [loginId, setLoginId] = useState(auth.user.login_id)
  const [selected, setSelected] = useState(auth.user.login_id)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [clock, setClock] = useState(() => Date.now())
  const [offset, setOffset] = useState(0)
  const load = useCallback(async () => {
    setBusy(true)
    try {
      const result = await api(`/auth/security?login_id=${encodeURIComponent(selected)}`)
      setData(result)
      setOffset(new Date(result.server_time).getTime() - Date.now())
      setError('')
    } catch (failure) { setData(null); setError(failure.message); onError(failure) }
    finally { setBusy(false) }
  }, [selected, onError])
  useEffect(() => {
    Promise.resolve().then(load)
    const refresh = setInterval(load, 15000)
    const tick = setInterval(() => setClock(Date.now()), 1000)
    return () => { clearInterval(refresh); clearInterval(tick) }
  }, [load])
  const details = (values) => <dl className="security-details">{values.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
  const remaining = data ? Math.max(0, Math.ceil((new Date(data.session.idle_deadline).getTime() - clock - offset) / 1000)) : 0
  return <>
    <PageTitle eyebrow="AUTHENTICATION STATUS" title="인증 상태" action={<button className="secondary" onClick={load} disabled={busy}>{busy ? '조회 중…' : '↻ 새로고침'}</button>}>실제 DB의 계정·인증 정책과 현재 브라우저 세션을 확인합니다.</PageTitle>
    {auth.user.role === 'ADMIN' && <form className="panel filters" onSubmit={(event) => { event.preventDefault(); if (selected === loginId.trim()) { load() } else { setData(null); setSelected(loginId.trim()) } }}><label htmlFor="security-login">조회 계정</label><input id="security-login" value={loginId} onChange={(event) => setLoginId(event.target.value)} required maxLength={50} /><button className="secondary" disabled={busy || !loginId.trim()}>계정 조회</button><span>다른 계정의 잠금 상태도 조회할 수 있습니다.</span></form>}
    {error && <div className="error" role="alert">{error}</div>}
    <section className="panel security-instructions"><h2>직접 검증하는 방법</h2><ol><li>잠금 확인: 관리자 계정을 유지한 채 별도 브라우저에서 테스트용 다른 계정의 비밀번호를 틀리게 입력하세요. 해당 계정을 조회하면 실패 횟수와 잠금 시각·감사 이력이 나타납니다. 잠금 시간이 지나면 새 로그인 시도가 허용됩니다.</li><li>세션 확인: 이 화면에서 아무 입력 없이 기다리세요. 자동 조회 중에도 마지막 활동 시각은 유지되며 남은 시간이 줄어듭니다. 자동 로그아웃 후 다시 로그인하면 최근 인증 결과에서 세션 만료 시각을 볼 수 있습니다.</li><li>해시 검증: 로그인 성공은 입력 비밀번호가 저장된 bcrypt 해시와 일치했다는 결과입니다. 잘못된 비밀번호는 인증 실패로 기록됩니다. 비밀번호 변경 후에는 변경 시각과 관리자 감사 이력도 함께 확인하세요.</li></ol></section>
    {data && <>
      <div className="notice">상태는 15초마다 조회합니다. 자동 조회는 세션을 연장하지 않습니다. 클릭·키보드 입력은 사용자 활동으로 처리됩니다. 다른 계정을 조회해도 세션 정보는 현재 브라우저 기준입니다.</div>
      <div className="security-grid">
        <section className="panel"><div className="panel-heading"><h2>계정과 로그인 제한</h2></div>{details([
          ['조회 계정', `${data.account.login_id} · ${data.account.role}`],
          ['활성 상태', data.account.is_active ? '활성' : '비활성'],
          ['연속 실패 횟수', `${data.account.failed_login_count}회`],
          ['잠금 상태', data.account.is_locked ? '잠금 중' : '잠금 아님'],
          ['잠금 해제 시각', date(data.account.locked_until)],
          ['잠금 정책', `${data.policy['auth.lock_fail_count']}회 실패 시 ${data.policy['auth.lock_minutes']}분 제한`],
          ['마지막 로그인', date(data.account.last_login_at)],
        ])}</section>
        <section className="panel"><div className="panel-heading"><h2>현재 브라우저 세션</h2></div>{details([
          ['세션 계정', auth.user.login_id], ['세션 생성 시각', date(data.session.created_at)],
          ['마지막 활동 시각', date(data.session.last_activity_at)], ['저장된 만료 시각', date(data.session.expires_at)],
          ['미사용 만료 예정 시각', date(data.session.idle_deadline)],
          ['만료까지 남은 시간', `${Math.floor(remaining / 60)}분 ${remaining % 60}초`],
          ['미사용 허용 시간', `${data.policy['auth.session_idle_min']}분`],
        ])}<p className="security-help">아무 입력 없이 기다리면 남은 시간이 줄어듭니다. 만료 후 다음 상태 확인(최대 약 15초)에 로그인 화면으로 이동합니다.</p></section>
        <section className="panel"><div className="panel-heading"><h2>비밀번호 저장·검증 방식</h2></div>{details([
          ['현재 저장 알고리즘', data.password_storage.algorithm],
          ['해시 형식', data.password_storage.format_valid ? 'bcrypt 형식 확인' : '지원 형식 확인 필요'],
          ['bcrypt 비용', data.password_storage.cost ?? '—'],
          ['솔트', data.password_storage.salt_included ? '계정 해시에 포함' : '확인 필요'],
          ['검증 방식', data.password_storage.verification],
          ['비밀번호 변경 시각', date(data.account.password_changed_at)],
          ['비밀번호 정책', `${data.policy['auth.password_min_length']}자 이상 · 영문·숫자·특수문자 · 최대 72바이트`],
        ])}<p className="security-help">이 프로젝트는 bcrypt를 사용합니다. 해시 원문·솔트 값·비밀번호·세션 토큰은 표시하지 않습니다. 형식 확인과 비밀번호 일치 검증은 별개이며, 실제 검증 결과는 아래 로그인 이력에서 확인하세요.</p></section>
        <section className="panel"><div className="panel-heading"><h2>잠금·비밀번호 변경 감사 이력</h2></div><div className="table-wrap"><table><thead><tr><th>시각</th><th>작업</th><th>내용</th></tr></thead><tbody>{data.audits.map((item, index) => <tr key={index}><td>{date(item.created_at)}</td><td>{item.action === 'LOCK' ? '계정 잠금' : '비밀번호 변경'}</td><td>{item.summary}</td></tr>)}</tbody></table>{!data.audits.length && <p className="empty">기록된 이력이 없습니다.</p>}</div></section>
      </div>
      <section className="panel"><div className="panel-heading"><h2>조회 계정의 최근 인증 결과 20건</h2></div><div className="table-wrap"><table><thead><tr><th>시각</th><th>결과</th><th>사유</th><th>IP</th></tr></thead><tbody>{data.events.map((item, index) => <tr key={index}><td>{date(item.created_at)}</td><td>{resultLabels[item.result] || item.result}</td><td>{item.fail_reason || '—'}</td><td>{item.client_ip}</td></tr>)}</tbody></table>{!data.events.length && <p className="empty">기록된 인증 결과가 없습니다.</p>}</div></section>
    </>}
  </>
}

function Password({ auth, onChanged, onError }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [newPassword, setNewPassword] = useState('')
  const formRef = useRef(null)
  const minimum = auth.policy?.['auth.password_min_length'] || 10
  const checks = [[`${minimum}자 이상`, Array.from(newPassword).length >= minimum], ['영문 포함', /[a-zA-Z]/.test(newPassword)], ['숫자 포함', /[0-9]/.test(newPassword)], ['특수문자 포함', /[^\w\s]/.test(newPassword)], ['UTF-8 72바이트 이하', newPassword.length > 0 && new TextEncoder().encode(newPassword).length <= 72]]
  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    const form = new FormData(formRef.current)
    try {
      const result = await api('/auth/password', Object.fromEntries(form))
      formRef.current.reset()
      setNewPassword('')
      onChanged(result.message)
    } catch (failure) { onError(failure); setError(failure.message) }
    finally { setBusy(false) }
  }
  return <><PageTitle eyebrow="ACCOUNT SECURITY" title="비밀번호 변경">안전한 비밀번호로 계정과 보안 데이터를 보호하세요.</PageTitle><div className="password-layout"><section className="panel password-panel"><div className="panel-heading"><div><h2>새 비밀번호 설정</h2><p>마지막 변경: {date(auth.user.password_changed_at)}</p></div><span className="subtle-tag">{auth.user.login_id}</span></div><form ref={formRef} onSubmit={submit}>{[['current_password', '현재 비밀번호', 'current-password'], ['new_password', '새 비밀번호', 'new-password'], ['confirm_password', '새 비밀번호 확인', 'new-password']].map(([name, label, complete]) => <div className="form-field" key={name}><label htmlFor={name}>{label}</label><input type="password" id={name} name={name} autoComplete={complete} required disabled={busy} onChange={name === 'new_password' ? (event) => setNewPassword(event.target.value) : undefined} /></div>)}<div className="password-checks">{checks.map(([label, valid]) => <span key={label} className={valid ? 'valid' : ''}>{valid ? '✓' : '○'} {label}</span>)}</div>{error && <div className="error" role="alert">{error}</div>}<div className="form-actions"><button className="secondary" type="button" disabled={busy} onClick={() => { formRef.current.reset(); setNewPassword(''); setError('') }}>입력 초기화</button><button className="primary" disabled={busy}>{busy ? '변경 중…' : '비밀번호 변경'}</button></div></form></section><aside className="password-guide"><span className="guide-icon">⌘</span><h2>계정 보호 안내</h2><p>영문, 숫자, 특수문자를 조합하고 다른 서비스에서 사용하는 비밀번호는 피하세요.</p><p>변경이 완료되면 모든 로그인 세션이 종료됩니다. 새 비밀번호로 다시 로그인해 주세요.</p><hr /><small>비밀번호는 bcrypt 해시로 저장되며 접속 이력에 기록되지 않습니다.</small></aside></div></>
}

export default App
