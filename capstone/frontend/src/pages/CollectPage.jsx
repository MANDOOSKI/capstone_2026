import { useEffect, useRef, useState } from 'react'
import { PageNumbers, SizeSelect, hashQuery, usePaged } from './ListPager.jsx'
import { api } from '../api.js'

const METHODS = [
  { code: 'SYSLOG', label: 'Syslog 수신', short: 'Syslog' },
  { code: 'REST_API', label: 'REST API 수집', short: 'REST API' },
  { code: 'FILE_UPLOAD', label: '파일 업로드', short: '파일 업로드' },
]
const EMPTY_FORM = { name: '', ip_address: '', description: '', log_type_code: 'AUTH', collect_method: 'SYSLOG',
                     syslog_protocol: 'UDP', api_url: '', api_credential_ref: '', collect_cron: '' }
const CRON_PRESETS = [['5분', '*/5 * * * *'], ['1시간', '0 * * * *'], ['매일 02시', '0 2 * * *']]
const JOB_STATUS = { RUNNING: ['진행 중', 'info'], SUCCESS: ['성공', 'ok'], PARTIAL: ['일부 실패', 'crit'], FAIL: ['실패', 'crit'] }
const TRIGGERS = { AUTO: '자동', MANUAL: '수동' }
const PERIODS = [['today', '오늘', 0], ['7d', '7일', 6], ['30d', '30일', 29], ['custom', '직접 지정']]
const PAGE_SIZE = 50

const methodName = (code) => METHODS.find((m) => m.code === code)?.short ?? code
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const num = (v) => (v ?? 0).toLocaleString('ko-KR')
// KST 날짜 (YYYY-MM-DD). daysAgo일 전
const kstDate = (daysAgo = 0) => new Date(Date.now() + 9 * 3600e3 - daysAgo * 86400e3).toISOString().slice(0, 10)

function stateOf(t) {
  if (!t.is_active) return { label: '중지', cls: 'info' }
  if (t.collect_method === 'FILE_UPLOAD') return { label: '수동', cls: 'info' }
  return { label: '활성', cls: 'ok' }
}

function query(params) {
  const q = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => { if (v !== '' && v != null) q.set(k, v) })
  return q.toString()
}

export default function CollectPage({ me, policy }) {
  // 화면 처리는 편의용. 최종 권한 검사는 서버 (Q15: 대상 관리 ADMIN, 업로드 ADMIN · ANALYST)
  const isAdmin = me?.role === 'ADMIN'
  const canUpload = me != null && me.role !== 'VIEWER'
  const [tab, setTab] = useState('targets')
  const [targets, setTargets] = useState([])
  const [logTypes, setLogTypes] = useState([])
  const [collector, setCollector] = useState(null)   // GET /collect/status 의 collector
  const [tokenPrefix, setTokenPrefix] = useState('')   // 인증 참조 이름 접두사 (서버 설정 REST_TOKEN_PREFIX)
  const [search, setSearch] = useState('')
  const [form, setForm] = useState(EMPTY_FORM)
  const [editing, setEditing] = useState(null)   // 수정 중인 대상 (null이면 등록)
  const [error, setError] = useState('')
  const [cronPreview, setCronPreview] = useState(null)   // { next: [...] } 또는 { error }
  const [uploading, setUploading] = useState(null)   // 업로드 중인 대상 id
  const [uploadMsg, setUploadMsg] = useState(null)   // { text, error }
  const fileRef = useRef(null)
  const uploadTarget = useRef(null)

  async function load() {
    try {
      const [t, l] = await Promise.all([api('/collect-targets'), api('/log-types')])
      setTargets(t)
      setLogTypes(l)
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => { load() }, [])

  // 수집기 상태 (ui_alert_poll_sec 마다 갱신. 정책을 못 받았으면 한 번만)
  useEffect(() => {
    const loadStatus = (background) => api('/collect/status', { background })
      .then((s) => { setCollector(s.collector); setTokenPrefix(s.rest_token_prefix) }).catch(() => setCollector(null))
    loadStatus(false)
    if (!policy) return
    const timer = setInterval(() => loadStatus(true), policy.ui_alert_poll_sec * 1000)
    return () => clearInterval(timer)
  }, [policy])

  // cron 다음 실행 시각 미리보기 (입력이 멈추고 0.4초 뒤)
  useEffect(() => {
    const expr = form.collect_cron.trim()
    if (form.collect_method !== 'REST_API' || !expr) return setCronPreview(null)
    const timer = setTimeout(() => {
      api('/collect/cron-preview?' + query({ expr }))
        .then(setCronPreview).catch((e) => setCronPreview({ error: e.message }))
    }, 400)
    return () => clearTimeout(timer)
  }, [form.collect_method, form.collect_cron])

  const change = (e) => setForm({ ...form, [e.target.name]: e.target.value })

  // 등록 · 수정은 별도 페이지: #collect?new / #collect?edit=<id>
  const readRoute = () => { const q = hashQuery(); return q.has('new') ? 'new' : (Number(q.get('edit')) || null) }
  const [route, setRoute] = useState(readRoute)
  useEffect(() => {
    const onHash = () => setRoute(readRoute())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])
  useEffect(() => {
    setError('')
    if (route === 'new') { setEditing(null); setForm(EMPTY_FORM) }
    else if (route) { const t = targets.find((x) => x.target_id === route); if (t && editing?.target_id !== t.target_id) fillForm(t) }
  }, [route, targets])

  const page = location.hash.slice(1).split('?')[0] || 'collect'
  const goList = () => { location.hash = page }
  const startNew = () => { location.hash = `${page}?new` }
  const startEdit = (t) => { location.hash = `${page}?edit=${t.target_id}` }

  function fillForm(t) {
    setEditing(t)
    setForm({ name: t.name, ip_address: t.ip_address, description: t.description ?? '',
              log_type_code: t.log_type_code, collect_method: t.collect_method,
              syslog_protocol: t.syslog_protocol ?? 'UDP', api_url: t.api_url ?? '',
              api_credential_ref: t.api_credential_ref ?? '', collect_cron: t.collect_cron ?? '' })
    setError('')
  }

  async function submit(e) {
    e.preventDefault()
    // 수정 시 화면에 없는 항목(syslog_port 등)은 기존 값 유지
    const body = { ...(editing ?? {}), ...form }
    for (const k of ['api_url', 'api_credential_ref', 'collect_cron']) body[k] = body[k]?.trim() || null
    try {
      if (editing) {
        await api(`/collect-targets/${editing.target_id}`, { method: 'PUT', body: JSON.stringify(body) })
      } else {
        await api('/collect-targets', { method: 'POST', body: JSON.stringify(body) })
      }
      goList()
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  async function remove(t) {
    if (!window.confirm(`'${t.name}' 수집 대상을 삭제할까요?`)) return
    try {
      await api(`/collect-targets/${t.target_id}`, { method: 'DELETE' })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  function pickFile(t) {
    uploadTarget.current = t
    fileRef.current.value = ''
    fileRef.current.click()
  }

  async function upload(e) {
    const file = e.target.files[0]
    const t = uploadTarget.current
    if (!file || !t) return
    const data = new FormData()
    data.append('file', file)
    setUploading(t.target_id)
    setUploadMsg(null)
    try {
      await api(`/collect-targets/${t.target_id}/uploads`, { method: 'POST', form: data })
      setUploadMsg({ text: `'${t.name}' · ${file.name}: 접수됨. 처리 결과는 수집 이력에서 확인` })
    } catch (err) {
      setUploadMsg({ text: `'${t.name}' · ${file.name}: ${err.message}`, error: true })
    } finally {
      setUploading(null)
    }
  }

  const q = search.trim()
  const shown = targets.filter((t) => t.name.includes(q) || t.ip_address.includes(q))
  const paged = usePaged(shown)
  const syslog = collector?.alive ? collector.message?.syslog : null
  const portHint = syslog?.port
    ? `수집기 수신 포트: ${syslog.port} (${(syslog.protocols ?? []).join('/')})`
    : '수집기 정보 없음'

  return (
    <>
      <header className="page-header">
        <div>
          <h1>로그 수집 관리</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>수집 대상 등록 · 자동/수동 수집 · 수집 상태 및 이력</div>
        </div>
        <div className="row">
          {isAdmin && !route && <button className="btn pri" onClick={startNew}>수집 대상 등록</button>}
        </div>
      </header>

      {!route && <div className="tabs" role="tablist" aria-label="수집 관리 탭">
        <button role="tab" aria-selected={tab === 'targets'} className={tab === 'targets' ? 'on' : ''} onClick={() => setTab('targets')}>수집 대상</button>
        <button role="tab" aria-selected={tab === 'status'} className={tab === 'status' ? 'on' : ''} onClick={() => setTab('status')}>수집 상태</button>
        <button role="tab" aria-selected={tab === 'history'} className={tab === 'history' ? 'on' : ''} onClick={() => setTab('history')}>수집 이력</button>
      </div>}

      {!route && tab === 'targets' && (
        <div className="split">
          <div className="card" style={{ flex: '1 1 100%' }}>
            <div className="card-head">
              <h2>등록된 수집 대상 <span className="muted" style={{ fontWeight: 400 }}>{targets.length}</span></h2>
              <div className="row" style={{ alignItems: 'center', gap: 12 }}>
                <SizeSelect p={paged} />
                <div style={{ width: 240 }}>
                <input type="search" aria-label="대상명 또는 IP 검색" placeholder="대상명 또는 IP 검색"
                       value={search} onChange={(e) => { setSearch(e.target.value); paged.setPage(0) }} />
                </div>
              </div>
            </div>
            {error && <p className="error" role="alert" style={{ margin: '0 0 12px' }}>{error}</p>}
            <input ref={fileRef} type="file" hidden aria-hidden="true" tabIndex={-1} onChange={upload} />
            {uploadMsg && (
              <p className={uploadMsg.error ? 'error' : 'muted'} role={uploadMsg.error ? 'alert' : 'status'}
                 style={{ margin: '0 0 12px' }}>{uploadMsg.text}</p>
            )}
            <div className="scroll">
              <table>
                <thead>
                  <tr><th>대상명</th><th>IP</th><th>로그 유형</th><th>수집 방식</th><th>최근 수집</th><th>상태</th><th><span className="sr-only">작업</span></th></tr>
                </thead>
                <tbody>
                  {paged.rows.map((t) => {
                    const s = stateOf(t)
                    return (
                      <tr key={t.target_id}>
                        <td><div style={{ fontWeight: 600 }}>{t.name}</div><div className="muted small">{t.description}</div></td>
                        <td className="mono">{t.ip_address}</td>
                        <td>{t.log_type_name}</td>
                        <td>{methodName(t.collect_method)}</td>
                        <td className="mono">{formatTime(t.last_collected_at)}</td>
                        <td><span className={`b ${s.cls}`}>{s.label}</span></td>
                        <td className="act" style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <button className="btn sm" disabled={uploading !== null || !t.is_active || !canUpload}
                                  aria-label={`${t.name} 로그 파일 업로드`} onClick={() => pickFile(t)}>
                            {uploading === t.target_id ? '업로드 중…' : '파일 업로드'}
                          </button>
                          {isAdmin && (<>
                            {' '}<button className="btn sm" onClick={() => startEdit(t)}>수정</button>{' '}
                            <button className="btn sm danger" onClick={() => remove(t)}>삭제</button>
                          </>)}
                        </td>
                      </tr>
                    )
                  })}
                  {shown.length === 0 && <tr><td colSpan={7} className="muted">등록된 수집 대상이 없습니다</td></tr>}
                </tbody>
              </table>
            </div>
            <PageNumbers p={paged} />
          </div>

        </div>
      )}

      {route && (
        <div className="split">
          {!isAdmin ? (
            <div className="card" style={{ flex: '1 1 100%' }}>
              <p className="muted" style={{ margin: 0 }}>수집 대상 관리는 관리자만 할 수 있습니다</p>
              {error && <p className="error" role="alert" style={{ marginTop: 8 }}>{error}</p>}
            </div>
          ) : (
          <form className="card" style={{ flex: '1 1 100%', maxWidth: 760, display: 'flex', flexDirection: 'column', gap: 14 }}
                aria-label="수집 대상 등록" onSubmit={submit}>
            <div className="card-head" style={{ marginBottom: 0 }}>
              <h2 style={{ margin: 0 }}>{editing ? '수집 대상 수정' : '수집 대상 등록'}</h2>
              <button type="button" className="btn sm" onClick={goList}>← 목록으로</button>
            </div>
            {route !== 'new' && !editing && <p className="muted" role="status">대상을 불러오는 중이거나 찾을 수 없습니다.</p>}
            <div className="field"><label htmlFor="tname">대상 이름</label>
              <input id="tname" name="name" placeholder="예: web-01" value={form.name} onChange={change} /></div>
            <div className="field"><label htmlFor="tip">IP</label>
              <input id="tip" name="ip_address" placeholder="예: 192.0.2.10" value={form.ip_address} onChange={change} /></div>
            <div className="field"><label htmlFor="tdesc">설명</label>
              <textarea id="tdesc" name="description" placeholder="서버 역할, 담당자 등" value={form.description} onChange={change} /></div>
            <div className="field"><label htmlFor="ttype">로그 유형</label>
              <select id="ttype" name="log_type_code" value={form.log_type_code} onChange={change}>
                {logTypes.map((l) => <option key={l.log_type_code} value={l.log_type_code}>{l.name}</option>)}
              </select></div>
            <fieldset>
              <legend>수집 방식</legend>
              {METHODS.map((m) => (
                <label key={m.code} className="radio">
                  <input type="radio" name="collect_method" value={m.code}
                         checked={form.collect_method === m.code} onChange={change} /> {m.label}
                  {m.code === 'SYSLOG' && <span className="muted mono small" style={{ marginLeft: 'auto' }}>{portHint}</span>}
                </label>
              ))}
            </fieldset>
            {form.collect_method === 'SYSLOG' && (
              <div className="field"><label htmlFor="tproto">프로토콜</label>
                <select id="tproto" name="syslog_protocol" value={form.syslog_protocol} onChange={change}
                        aria-describedby={form.syslog_protocol === 'TLS' ? 'tlswarn' : undefined}>
                  {['UDP', 'TCP', 'TLS'].map((p) => <option key={p}>{p}</option>)}
                </select>
                {form.syslog_protocol === 'TLS' && (
                  <p id="tlswarn" className="error small" role="alert">TLS는 아직 지원하지 않습니다(수집 오류로 기록됨)</p>
                )}
              </div>
            )}
            {form.collect_method === 'REST_API' && (
              <>
                <div className="field"><label htmlFor="turl">API URL</label>
                  <input id="turl" name="api_url" placeholder="https://..." value={form.api_url} onChange={change}
                         aria-describedby="turlhint" />
                  <div id="turlhint" className="muted small" style={{ marginTop: 6 }}>
                    내부망 주소는 관리자가 서버 설정에서 허용한 경우에만 사용 가능
                  </div></div>
                <div className="field"><label htmlFor="tcred">인증 정보 키 이름</label>
                  <input id="tcred" name="api_credential_ref" className="mono" placeholder={tokenPrefix ? `예: ${tokenPrefix}WEB01` : ''}
                         value={form.api_credential_ref} onChange={change} aria-describedby="tcredhint" />
                  <div id="tcredhint" className="muted small" style={{ marginTop: 6 }}>
                    {tokenPrefix ? `${tokenPrefix}으로 시작하고 뒤에 대문자·숫자·_ 1~50자. ` : ''}토큰 원문이 아니라 서버 .env 의 변수 이름입니다
                  </div></div>
                <div className="field"><label htmlFor="tcron">수집 주기 (cron)</label>
                  <input id="tcron" name="collect_cron" className="mono" placeholder="예: 0 2 * * *"
                         value={form.collect_cron} onChange={change} aria-describedby="tcronnext" />
                  <div className="row" style={{ gap: 6, marginTop: 6 }}>
                    {CRON_PRESETS.map(([label, expr]) => (
                      <button key={expr} type="button" className={form.collect_cron === expr ? 'chip on' : 'chip'}
                              onClick={() => setForm({ ...form, collect_cron: expr })}>{label}</button>
                    ))}
                  </div>
                  <div id="tcronnext" className="small" style={{ marginTop: 6 }}>
                    {cronPreview?.error && <span className="error" role="alert">{cronPreview.error}</span>}
                    {cronPreview?.next && (
                      <span className="muted">다음 실행: {cronPreview.next.map(formatTime).join(' · ')}</span>
                    )}
                  </div>
                </div>
              </>
            )}
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={goList}>취소</button>
              <button type="submit" className="btn pri">{editing ? '저장' : '등록'}</button>
            </div>
          </form>
          )}
        </div>
      )}

      {!route && tab === 'status' && <StatusTab collector={collector} />}
      {!route && tab === 'history' && <HistoryTab targets={targets} />}
    </>
  )
}

function StatusTab({ collector }) {
  const [periodKey, setPeriodKey] = useState('today')
  const [range, setRange] = useState({ from: kstDate(), to: kstDate() })
  const [stats, setStats] = useState([])
  const [errors, setErrors] = useState({ content: [], total: 0 })
  const [errPage, setErrPage] = useState(0)
  const [error, setError] = useState('')

  useEffect(() => {
    setError('')
    Promise.all([
      api('/collect/stats?' + query(range)),
      api('/collect/errors?' + query({ ...range, page: errPage, size: PAGE_SIZE })),
    ]).then(([s, e]) => { setStats(s); setErrors(e) }).catch((e) => setError(e.message))
  }, [range, errPage])

  function choose(key, days) {
    setPeriodKey(key)
    setErrPage(0)
    if (key !== 'custom') setRange({ from: kstDate(days), to: kstDate() })
  }

  const m = collector?.message ?? {}
  const dropped = Array.isArray(m.dropped_unknown) ? m.dropped_unknown : []

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-head">
          <h2>수집기 상태</h2>
          <span className={`b ${collector?.alive ? 'ok' : 'crit'}`}>{collector?.alive ? '정상' : '중지'}</span>
        </div>
        <dl className="grid2" style={{ margin: 0 }}>
          <div><dt className="muted small">마지막 heartbeat</dt><dd className="mono" style={{ margin: 0 }}>{formatTime(collector?.last_heartbeat_at)}</dd></div>
          <div><dt className="muted small">수신 포트 · 프로토콜</dt><dd className="mono" style={{ margin: 0 }}>
            {m.syslog?.port ? `${m.syslog.bind ?? ''}:${m.syslog.port} (${(m.syslog.protocols ?? []).join('/')})` : '수집기 정보 없음'}</dd></div>
          <div><dt className="muted small">누적 수신</dt><dd style={{ margin: 0 }}>{num(m.received_total)}</dd></div>
          <div><dt className="muted small">누적 저장</dt><dd style={{ margin: 0 }}>{num(m.stored_total)}</dd></div>
          <div><dt className="muted small">누적 중복</dt><dd style={{ margin: 0 }}>{num(m.duplicate_total)}</dd></div>
        </dl>
      </div>

      <div className="card">
        <div className="card-head">
          <h2>대상별 수집 건수</h2>
          <div className="row" style={{ alignItems: 'center', gap: 6 }} role="group" aria-label="기간 선택">
            {PERIODS.map(([key, label, days]) => (
              <button key={key} className={periodKey === key ? 'chip on' : 'chip'} aria-pressed={periodKey === key}
                      onClick={() => choose(key, days)}>{label}</button>
            ))}
            {periodKey === 'custom' && (
              <>
                <input type="date" aria-label="시작일" style={{ width: 150 }} value={range.from}
                       onChange={(e) => { setErrPage(0); setRange({ ...range, from: e.target.value }) }} />
                <span className="muted">~</span>
                <input type="date" aria-label="종료일" style={{ width: 150 }} value={range.to}
                       onChange={(e) => { setErrPage(0); setRange({ ...range, to: e.target.value }) }} />
              </>
            )}
          </div>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="scroll">
          <table>
            <thead><tr><th>수집 대상</th><th>수집 방식</th><th>작업 수</th><th>수집 건수</th><th>중복 제외</th><th>마지막 수집</th></tr></thead>
            <tbody>
              {stats.map((s) => (
                <tr key={s.target_id}>
                  <td>{s.name}</td><td>{methodName(s.collect_method)}</td><td>{num(s.job_count)}</td>
                  <td>{num(s.collected_count)}</td><td>{num(s.duplicate_count)}</td>
                  <td className="mono">{formatTime(s.last_collected_at)}</td>
                </tr>
              ))}
              {stats.length === 0 && <tr><td colSpan={6} className="muted">데이터가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid2">
        <div className="card">
          <h2>수집 오류</h2>
          <div className="scroll">
            <table>
              <thead><tr><th>시작</th><th>종료</th><th>수집 대상</th><th>방식</th><th>상태</th><th>원인</th><th>메시지</th></tr></thead>
              <tbody>
                {errors.content.map((j) => (
                  <tr key={j.job_id}>
                    <td className="mono">{formatTime(j.started_at)}</td><td className="mono">{formatTime(j.finished_at)}</td>
                    <td>{j.target_name}</td><td>{methodName(j.collect_method)}</td><td><JobBadge status={j.status} /></td>
                    <td>{j.error_cause ?? '-'}</td><td className="small">{j.error_message ?? '-'}</td>
                  </tr>
                ))}
                {errors.content.length === 0 && <tr><td colSpan={7} className="muted">수집 오류가 없습니다</td></tr>}
              </tbody>
            </table>
          </div>
          <Pager list={errors} page={errPage} setPage={setErrPage} />
        </div>
        <div className="card">
          <h2>미등록 송신지</h2>
          <div className="scroll">
            <table>
              <thead><tr><th>IP</th><th>버린 건수</th><th>마지막 수신</th></tr></thead>
              <tbody>
                {dropped.map((d) => (
                  <tr key={d.ip}><td className="mono">{d.ip}</td><td>{num(d.count)}</td><td className="mono">{formatTime(d.last_seen)}</td></tr>
                ))}
                {dropped.length === 0 && <tr><td colSpan={3} className="muted">미등록 송신지가 없습니다</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  )
}

function HistoryTab({ targets }) {
  const [filter, setFilter] = useState({ from: '', to: '', target_id: '' })
  const [applied, setApplied] = useState(filter)
  const [page, setPage] = useState(0)
  const [list, setList] = useState({ content: [], total: 0 })
  const [error, setError] = useState('')

  useEffect(() => {
    setError('')
    api('/collect/jobs?' + query({ ...applied, page, size: PAGE_SIZE })).then(setList).catch((e) => setError(e.message))
  }, [applied, page])

  const change = (e) => setFilter({ ...filter, [e.target.name]: e.target.value })

  function submit(e) {
    e.preventDefault()
    setPage(0)
    setApplied({ ...filter })
  }

  return (
    <div className="card">
      <form className="filters" onSubmit={submit} aria-label="수집 이력 조회 조건">
        <div className="field" style={{ width: 160 }}><label htmlFor="hs">시작일</label>
          <input id="hs" name="from" type="date" value={filter.from} onChange={change} /></div>
        <div className="field" style={{ width: 160 }}><label htmlFor="he">종료일</label>
          <input id="he" name="to" type="date" value={filter.to} onChange={change} /></div>
        <div className="field" style={{ width: 200 }}><label htmlFor="ht">수집 대상</label>
          <select id="ht" name="target_id" value={filter.target_id} onChange={change}>
            <option value="">전체</option>
            {targets.map((t) => <option key={t.target_id} value={t.target_id}>{t.name}</option>)}
          </select></div>
        <button type="submit" className="btn pri">조회</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="scroll">
        <table>
          <thead><tr><th>수집 일시</th><th>수집 대상</th><th>수집 방식</th><th>구분</th><th>수집 건수</th><th>중복 건수</th><th>결과</th><th>업로드 파일</th></tr></thead>
          <tbody>
            {list.content.map((j) => (
              <tr key={j.job_id}>
                <td className="mono">{formatTime(j.started_at)}<div className="muted small">~ {formatTime(j.finished_at)}</div></td>
                <td>{j.target_name}</td><td>{methodName(j.collect_method)}</td><td>{TRIGGERS[j.trigger_type] ?? j.trigger_type}</td>
                <td>{num(j.collected_count)}</td><td>{num(j.duplicate_count)}</td><td><JobBadge status={j.status} /></td>
                <td>{j.trigger_type === 'MANUAL' ? (j.original_name ?? '-') : '-'}</td>
              </tr>
            ))}
            {list.content.length === 0 && <tr><td colSpan={8} className="muted">데이터가 없습니다</td></tr>}
          </tbody>
        </table>
      </div>
      <Pager list={list} page={page} setPage={setPage} />
    </div>
  )
}

function JobBadge({ status }) {
  const [label, cls] = JOB_STATUS[status] ?? [status, 'info']
  return <span className={`b ${cls}`}>{label}</span>
}

function Pager({ list, page, setPage }) {
  if (list.total <= PAGE_SIZE) return null
  const lastPage = Math.ceil(list.total / PAGE_SIZE) - 1
  return (
    <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
      <span className="muted small">{page + 1} / {lastPage + 1} 페이지 · 총 {list.total}건</span>
      <button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
      <button className="btn sm" disabled={page >= lastPage} onClick={() => setPage(page + 1)}>다음</button>
    </div>
  )
}
