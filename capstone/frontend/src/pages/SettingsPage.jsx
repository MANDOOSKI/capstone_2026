import { useEffect, useState } from 'react'
import { api, applyTheme } from '../api.js'

const THEMES = [['light', '라이트'], ['dark', '다크'], ['system', '시스템']]
// 목록 표시 항목 라벨 (LogsPage 정규화 이벤트 목록 열). 모르는 키는 키 그대로
const COLUMN_LABELS = { target_name: '수집 대상', event_type: '이벤트 유형', source_ip: '출발지 IP', user_account: '사용자 계정', severity: '위험 등급' }
const SEVERITIES = [['CRITICAL', 'Critical', 'crit'], ['HIGH', 'High', 'high'], ['MEDIUM', 'Medium', 'med'], ['LOW', 'Low', 'low'], ['INFO', 'Info', 'info']]
const MODES = [['IMMEDIATE', '즉시'], ['THRESHOLD', '임계'], ['NONE', '없음']]
const MODE_LABEL = Object.fromEntries(MODES)
const LOGIN_RESULTS = { SUCCESS: ['성공', 'ok'], FAIL: ['실패', 'crit'], LOCKED: ['잠금', 'crit'], LOGOUT: ['로그아웃', 'info'], EXPIRED: ['세션 만료', 'info'] }
const PAGE_SIZE = 20
const STATUS_POLL_MS = 30000

const caption = { fontSize: 13, color: 'var(--text-2)' }
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const kstDate = (daysAgo = 0) => new Date(Date.now() + 9 * 3600e3 - daysAgo * 86400e3).toISOString().slice(0, 10)
const bytes = (n) => {
  if (n == null) return '-'
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`
}
const query = (o) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(o)) if (v !== '' && v != null) q.set(k, v)
  return q
}
const showValue = (v) => (typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v))
const Err = ({ msg }) => (msg ? <p className="error" role="alert">{msg}</p> : null)
const Note = ({ msg }) => (msg ? <p className="muted small" role="status" style={{ margin: 0 }}>{msg}</p> : null)
const appliedNote = (r) => `저장했습니다. 최대 ${r?.applied_within_sec ?? 60}초 뒤 적용됩니다.`

// 설정값 입력 (value_type 별). 값은 서버 형식 그대로 다룬다 (json 은 문자열로 편집)
function kind(t) {
  t = (t ?? '').toLowerCase()
  if (/int|num|float|dec/.test(t)) return 'number'
  if (/bool/.test(t)) return 'bool'
  if (/enum/.test(t)) return 'enum'
  if (/time/.test(t)) return 'time'
  if (/json|obj|arr/.test(t)) return 'json'
  return 'text'
}

const pad = (n) => String(n).padStart(2, '0')
const ymdhm = (v) => { const d = new Date(v); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}` }

// 설정 변경 예약 안내 (보관 기간 단축은 바로 적용되지 않고 예약된다). 취소 후 목록을 다시 읽는다
function PendingBanner({ s, isAdmin, onChanged }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const p = s?.pending
  if (!p) return null
  const retention = s.key === 'log.retention_days'
  async function cancel() {
    setBusy(true)
    setError('')
    try {
      await api(`/settings/${encodeURIComponent(s.key)}/pending`, { method: 'DELETE' })
      onChanged()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div role="status" style={{ border: '1px solid var(--orange)', background: 'var(--orange-bg)', color: 'var(--orange)', borderRadius: 8, padding: '10px 14px',
                                display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 12, justifyContent: 'space-between', fontSize: 13, fontWeight: 600 }}>
      <span>
        {retention ? `보관 기간 단축 예약: ${showValue(s.value)}일 → ${showValue(p.new_value)}일` : `${s.key} 변경 예약: ${showValue(s.value)} → ${showValue(p.new_value)}`}
        , {p.effective_at ? ymdhm(p.effective_at) : '-'} 적용 예정 (요청: {p.requested_by ?? '-'})
      </span>
      {isAdmin && <button type="button" className="btn sm" disabled={busy} onClick={cancel} aria-label={`${s.key} 변경 예약 취소`}>취소</button>}
      {error && <span className="error" role="alert" style={{ flexBasis: '100%' }}>{error}</span>}
    </div>
  )
}

function Display({ prefs, setPrefs }) {
  const [cols, setCols] = useState(prefs?.list_columns ?? {})
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  useEffect(() => { setCols(prefs?.list_columns ?? {}) }, [prefs])
  const theme = (prefs?.theme ?? 'dark').toLowerCase()

  async function save(body) {
    setError('')
    setNote('')
    try {
      const r = await api('/settings/preferences', { method: 'PUT', body })
      setPrefs({ ...prefs, ...body, ...r })
      setNote('저장했습니다.')
    } catch (e) {
      setError(e.message)
    }
  }
  function chooseTheme(t) {
    applyTheme(t)   // 즉시 적용, 저장 실패하면 오류만 표시
    save({ theme: t })
  }

  return (
    <section className="card stack" aria-label="화면 설정">
      <h2>화면 설정</h2>
      <div className="field"><span style={caption}>테마</span>
        <div className="seg" role="group" aria-label="테마">
          {THEMES.map(([k, l]) => (
            <button key={k} type="button" className={theme === k ? 'on' : ''} aria-pressed={theme === k} onClick={() => chooseTheme(k)}>{l}</button>
          ))}
        </div>
      </div>
      <fieldset style={{ gap: 0 }}>
        <legend>목록 표시 항목 (정규화 이벤트 목록)</legend>
        {(prefs?.list_column_keys ?? []).map((k) => (
          <label key={k} className="check plain">
            <input type="checkbox" checked={cols[k] !== false} onChange={(e) => setCols({ ...cols, [k]: e.target.checked })} /> {COLUMN_LABELS[k] ?? k}
          </label>
        ))}
        {!prefs && <span className="muted small">불러오는 중</span>}
      </fieldset>
      <Err msg={error} /><Note msg={note} />
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <button type="button" className="btn pri" disabled={!prefs} onClick={() => save({ list_columns: cols })}>저장</button>
      </div>
    </section>
  )
}

function LogManagement({ settings, onSaved }) {
  const get = (k) => settings?.find((s) => s.key === k)
  const ret = get('log.retention_days')
  const purge = get('log.purge_time')
  const [v, setV] = useState({ ret: '', purge: '' })
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [storage, setStorage] = useState(null)
  const [storageError, setStorageError] = useState('')
  useEffect(() => { setV({ ret: ret?.value ?? '', purge: purge?.value ?? '' }) }, [ret?.value, purge?.value])
  useEffect(() => { api('/system/storage').then(setStorage).catch((e) => setStorageError(e.message)) }, [])

  async function save(e) {
    e.preventDefault()
    setError('')
    setNote('')
    try {
      const notes = []
      // 보관 기간을 줄이면 202 + 예약 안내(message)
      if (String(v.ret) !== String(ret?.value)) {
        const r = await api('/settings/log.retention_days', { method: 'PUT', body: { value: Number(v.ret) } })
        notes.push(r?.message ?? appliedNote(r))
      }
      if (v.purge !== purge?.value) notes.push(appliedNote(await api('/settings/log.purge_time', { method: 'PUT', body: { value: v.purge } })))
      setNote(notes.length ? notes.join(' ') : '바뀐 값이 없습니다.')
      if (notes.length) onSaved()
    } catch (err) {
      setError(err.message)
    }
  }

  const disk = storage?.disk
  const usedPct = disk?.total ? Math.round((disk.used / disk.total) * 100) : 0
  return (
    <form className="card stack" aria-label="로그 관리 설정" onSubmit={save}>
      <h2>로그 관리</h2>
      <PendingBanner s={ret} isAdmin onChanged={onSaved} />
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
        <div className="field"><label htmlFor="ret">로그 보관 기간 (일)</label>
          <input id="ret" type="number" required min={ret?.min_value ?? 7} max={ret?.max_value ?? undefined} value={v.ret}
                 onChange={(e) => setV({ ...v, ret: e.target.value })} /></div>
        <div className="field"><label htmlFor="purge">삭제 실행 시각</label>
          <input id="purge" type="time" required value={v.purge} onChange={(e) => setV({ ...v, purge: e.target.value })} /></div>
      </div>
      <div className="muted small">보관 기간이 지난 로그는 매일 {purge?.value ?? '-'}에 삭제됩니다.</div>
      <div className="field">
        <span style={caption}>저장 공간</span>
        <Err msg={storageError} />
        {storage && <>
          {disk && <>
            <div className="meter" role="img" aria-label={`디스크 사용 ${usedPct}%`}><div style={{ width: usedPct + '%', background: '#4C9AFF' }} /></div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}>
              <span>사용 {bytes(disk.used)}</span><span className="muted">잔여 {bytes(disk.free)} / {bytes(disk.total)}</span></div>
          </>}
          <div style={{ fontSize: 13 }}>DB 크기 {bytes(storage.db_size_bytes)}</div>
          {storage.tables?.length > 0 && (
            <table style={{ fontSize: 13 }}>
              <thead><tr><th>테이블</th><th style={{ textAlign: 'right' }}>크기</th></tr></thead>
              <tbody>{storage.tables.map((t) => <tr key={t.name}><td className="mono">{t.name}</td><td style={{ textAlign: 'right' }}>{bytes(t.bytes)}</td></tr>)}</tbody>
            </table>
          )}
          <div className="muted small">{storage.note ?? '디스크 수치는 DB가 같은 서버에 있을 때만 정확합니다.'}{disk?.path && ` (경로 ${disk.path})`}</div>
        </>}
      </div>
      <Err msg={error} /><Note msg={note} />
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}><button type="submit" className="btn pri" disabled={!settings}>저장</button></div>
    </form>
  )
}

function AlertSettings({ isAdmin }) {
  const [rows, setRows] = useState(null)
  const [limits, setLimits] = useState({})   // modes · threshold_count_max · threshold_window_max_sec
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [thresholds, setThresholds] = useState(null)
  const [thrError, setThrError] = useState('')
  const load = () => api('/settings/alert-policy').then((r) => { setRows(r.content); setLimits(r) }).catch((e) => setError(e.message))
  useEffect(() => {
    load()
    api('/settings/thresholds').then((r) => setThresholds(r.content)).catch((e) => setThrError(e.message))
  }, [])

  const set = (sev, patch) => setRows(rows.map((r) => (r.severity === sev ? { ...r, ...patch } : r)))
  async function save(e) {
    e.preventDefault()
    setError('')
    setNote('')
    try {
      const r = await api('/settings/alert-policy', { method: 'PUT', body: { content: rows } })
      if (r?.content) setRows(r.content)
      setNote('저장했습니다.')
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <form className="card stack" aria-label="경보 설정" onSubmit={save}>
      <h2>경보 설정</h2>
      <div className="muted small">위험 등급별 경보 발생 조건{!isAdmin && ' (관리자만 변경할 수 있습니다)'}</div>
      {rows && (
        <table style={{ fontSize: 13 }}>
          <thead><tr><th>등급</th><th>방식</th><th>횟수</th><th>기간(초)</th></tr></thead>
          <tbody>
            {SEVERITIES.map(([code, label, cls]) => {
              const r = rows.find((x) => x.severity === code)
              if (!r) return null
              const thr = r.alert_mode === 'THRESHOLD'
              return (
                <tr key={code}>
                  <td><span className={`b ${cls}`}>{label}</span></td>
                  <td><select aria-label={`${label} 경보 방식`} value={r.alert_mode} disabled={!isAdmin} style={{ width: 100 }}
                              onChange={(e) => set(code, { alert_mode: e.target.value })}>
                    {(limits.modes ?? MODES.map(([k]) => k)).map((k) => <option key={k} value={k}>{MODE_LABEL[k] ?? k}</option>)}
                  </select></td>
                  <td>{thr && <input type="number" min={1} max={limits.threshold_count_max ?? undefined} required aria-label={`${label} 임계 횟수`} disabled={!isAdmin} style={{ width: 80 }}
                                     value={r.threshold_count ?? ''} onChange={(e) => set(code, { threshold_count: e.target.value === '' ? null : Number(e.target.value) })} />}</td>
                  <td>{thr && <input type="number" min={1} max={limits.threshold_window_max_sec ?? undefined} required aria-label={`${label} 임계 기간(초)`} disabled={!isAdmin} style={{ width: 90 }}
                                     value={r.threshold_window_sec ?? ''} onChange={(e) => set(code, { threshold_window_sec: e.target.value === '' ? null : Number(e.target.value) })} />}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
      <Err msg={error} /><Note msg={note} />
      {isAdmin && <div style={{ display: 'flex', justifyContent: 'flex-end' }}><button type="submit" className="btn pri" disabled={!rows}>저장</button></div>}

      <div className="card-head" style={{ marginBottom: 0 }}><h3 style={{ margin: 0 }}>탐지 임계값</h3><a href="#rules" style={{ fontSize: 13 }}>규칙 관리에서 변경</a></div>
      <Err msg={thrError} />
      {thresholds && (thresholds.length ? (
        <div className="scroll">
          <table style={{ fontSize: 13 }}>
            <thead><tr><th>규칙</th><th>방식</th><th>임계</th><th>등급</th></tr></thead>
            <tbody>
              {thresholds.map((t) => (
                <tr key={t.rule_id}>
                  <td style={{ whiteSpace: 'normal' }}>{t.name}</td><td>{t.detect_method}</td>
                  <td>{t.threshold_count != null ? `${t.time_window_sec ?? '-'}초 내 ${t.threshold_count}회` : '-'}</td>
                  <td><span className={`b ${SEVERITIES.find((s) => s[0] === t.severity)?.[2] ?? 'info'}`}>{t.severity}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <span className="muted small">임계값 규칙이 없습니다.</span>)}
    </form>
  )
}

function SystemInfo() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const load = () => api('/system/status', { background: true }).then((d) => { setData(d); setError('') }).catch((e) => setError(e.message))
    load()
    const timer = setInterval(load, STATUS_POLL_MS)
    return () => clearInterval(timer)
  }, [])
  return (
    <section className="card stack" aria-label="시스템 정보">
      <h2>시스템 정보</h2>
      <Err msg={error} />
      <div>
        {data?.services?.map((s) => (
          <div key={s.service_code} className="kv-row">
            <span>{s.name}<div className="muted small">{formatTime(s.last_heartbeat_at)}{s.message && ` · ${s.message}`}</div></span>
            <span className={`b ${s.healthy ? 'ok' : 'crit'}`}>{s.healthy ? '정상' : '비정상'}</span>
          </div>
        ))}
        {data && !data.services?.length && <span className="muted small">등록된 서비스가 없습니다.</span>}
      </div>
      <div className="muted" style={{ fontSize: 13 }}>경보기 SIEM 버전 <span className="mono" style={{ color: 'var(--text)' }}>{data?.version ?? '-'}</span> · 30초마다 갱신</div>
    </section>
  )
}

function History() {
  const [tab, setTab] = useState('work')
  const blank = { from: kstDate(6), to: kstDate(), who: '', what: '' }
  const [input, setInput] = useState(blank)
  const [search, setSearch] = useState(blank)
  const [page, setPage] = useState(0)
  const [list, setList] = useState({ content: [], total: 0 })
  const [error, setError] = useState('')
  const [open, setOpen] = useState(null)
  const [menus, setMenus] = useState([])
  const work = tab === 'work'

  useEffect(() => {
    const p = work
      ? { from: search.from, to: search.to, actor: search.who, menu: search.what }
      : { from: search.from, to: search.to, login_id: search.who, result: search.what }
    api(`/system/${work ? 'audit-log' : 'login-history'}?` + query({ ...p, page, size: PAGE_SIZE }))
      .then((l) => { setList(l); setError(''); if (l.menus) setMenus(l.menus) })
      .catch((e) => { setList({ content: [], total: 0 }); setError(e.message) })
  }, [tab, search, page])

  function chooseTab(t) {
    setTab(t)
    setInput({ ...input, who: '', what: '' })
    setSearch({ ...search, who: '', what: '' })
    setPage(0)
    setOpen(null)
  }
  const change = (e) => setInput({ ...input, [e.target.name]: e.target.value })
  const last = Math.max(Math.ceil(list.total / PAGE_SIZE) - 1, 0)

  return (
    <section className="card" style={{ padding: '8px 0' }} aria-label="관리자 이력">
      <div className="tabs" role="tablist" aria-label="관리자 이력" style={{ padding: '0 12px' }}>
        <button role="tab" aria-selected={work} className={work ? 'on' : ''} onClick={() => chooseTab('work')}>작업 이력</button>
        <button role="tab" aria-selected={!work} className={work ? '' : 'on'} onClick={() => chooseTab('login')}>로그인 이력</button>
      </div>
      <form className="filters" style={{ padding: '12px 12px 0' }} aria-label="이력 검색" onSubmit={(e) => { e.preventDefault(); setPage(0); setSearch(input) }}>
        <div className="field" style={{ width: 150 }}><label htmlFor="hf">시작일</label><input id="hf" name="from" type="date" required value={input.from} onChange={change} /></div>
        <div className="field" style={{ width: 150 }}><label htmlFor="ht">종료일</label><input id="ht" name="to" type="date" required value={input.to} onChange={change} /></div>
        <div className="field" style={{ width: 150 }}><label htmlFor="hw">{work ? '작업자' : '로그인 ID'}</label><input id="hw" name="who" type="search" value={input.who} onChange={change} /></div>
        {work
          ? <div className="field" style={{ width: 170 }}><label htmlFor="hm">메뉴</label><select id="hm" name="what" value={input.what} onChange={change}>
                <option value="">전체</option>{menus.map((m) => <option key={m} value={m}>{m}</option>)}
              </select></div>
          : <div className="field" style={{ width: 140 }}><label htmlFor="hr">결과</label>
              <select id="hr" name="what" value={input.what} onChange={change}>
                <option value="">전체</option>
                {Object.entries(LOGIN_RESULTS).map(([k, [l]]) => <option key={k} value={k}>{l}</option>)}
              </select></div>}
        <button type="submit" className="btn pri">검색</button>
      </form>
      <div style={{ padding: '0 12px' }}><Err msg={error} /></div>
      <div className="scroll">
        {work ? (
          <table>
            <thead><tr><th>일시</th><th>작업자</th><th>메뉴</th><th>작업</th><th>변경 내용</th><th><span className="sr-only">상세</span></th></tr></thead>
            <tbody>
              {list.content.map((w, i) => {
                const expanded = open === i
                const hasDiff = w.before != null || w.after != null
                return [
                  <tr key={i}>
                    <td className="mono">{formatTime(w.created_at)}</td><td>{w.actor ?? '-'}</td><td>{w.menu}</td><td>{w.action}</td>
                    <td style={{ whiteSpace: 'normal' }}>{w.summary ?? '-'}{w.target && <div className="muted small mono">{w.target}</div>}</td>
                    <td>{hasDiff && <button type="button" className="btn sm" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : i)}>{expanded ? '접기' : '변경 전후'}</button>}</td>
                  </tr>,
                  expanded && (
                    <tr key={i + '-d'}><td colSpan={6} style={{ whiteSpace: 'normal' }}>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
                        <div><h3 className="muted small">변경 전</h3><pre className="code">{(typeof w.before === 'string' ? w.before : JSON.stringify(w.before, null, 2)) ?? '-'}</pre></div>
                        <div><h3 className="muted small">변경 후</h3><pre className="code">{(typeof w.after === 'string' ? w.after : JSON.stringify(w.after, null, 2)) ?? '-'}</pre></div>
                      </div>
                    </td></tr>
                  ),
                ]
              })}
              {!list.content.length && <tr><td colSpan={6} className="muted">이력이 없습니다.</td></tr>}
            </tbody>
          </table>
        ) : (
          <table>
            <thead><tr><th>일시</th><th>계정</th><th>접속 IP</th><th>결과</th><th>사유</th></tr></thead>
            <tbody>
              {list.content.map((l, i) => {
                const [label, cls] = LOGIN_RESULTS[l.result] ?? [l.result, 'info']
                return <tr key={i}><td className="mono">{formatTime(l.login_at)}</td><td>{l.login_id}</td><td className="mono">{l.client_ip ?? '-'}</td>
                  <td><span className={`b ${cls}`}>{label}</span></td><td>{l.fail_reason ?? '-'}</td></tr>
              })}
              {!list.content.length && <tr><td colSpan={5} className="muted">이력이 없습니다.</td></tr>}
            </tbody>
          </table>
        )}
      </div>
      {list.total > PAGE_SIZE && (
        <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
          <span className="muted small">{page + 1} / {last + 1} 페이지 · 총 {list.total}건</span>
          <button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
          <button className="btn sm" disabled={page >= last} onClick={() => setPage(page + 1)}>다음</button>
        </div>
      )}
    </section>
  )
}

function SettingInput({ s, value, onChange, id }) {
  const k = kind(s.value_type)
  if (k === 'bool') return <input id={id} type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} style={{ width: 18, minHeight: 0, height: 18 }} />
  if (k === 'enum') return <select id={id} value={value ?? ''} onChange={(e) => onChange(e.target.value)}>{(s.enum_values ?? []).map((o) => <option key={o} value={o}>{o}</option>)}</select>
  if (k === 'json') return <textarea id={id} value={value} onChange={(e) => onChange(e.target.value)} className="mono" />
  return <input id={id} type={k === 'number' ? 'number' : k === 'time' ? 'time' : 'text'} value={value ?? ''}
                min={s.min_value ?? undefined} max={s.max_value ?? undefined} onChange={(e) => onChange(e.target.value)} />
}

function Advanced({ settings, error: loadError, onSaved }) {
  const [category, setCategory] = useState('')
  const [q, setQ] = useState('')
  const [edit, setEdit] = useState(null)   // {key, value}
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const categories = [...new Set((settings ?? []).map((s) => s.category).filter(Boolean))]
  const needle = q.trim().toLowerCase()
  const rows = (settings ?? []).filter((s) => (!category || s.category === category)
    && (!needle || s.key.toLowerCase().includes(needle) || (s.description ?? '').toLowerCase().includes(needle)))

  function startEdit(s) {
    setError('')
    setNote('')
    setEdit({ key: s.key, value: kind(s.value_type) === 'json' ? JSON.stringify(s.value, null, 2) : s.value })
  }
  async function save(s) {
    setError('')
    let value = edit.value
    const k = kind(s.value_type)
    if (k === 'number') value = value === '' ? null : Number(value)
    if (k === 'json') {
      try { value = JSON.parse(value) } catch { return setError('JSON 형식이 아닙니다.') }
    }
    try {
      const r = await api(`/settings/${encodeURIComponent(s.key)}`, { method: 'PUT', body: { value } })
      setEdit(null)
      setNote(`${s.key}: ${r?.message ?? appliedNote(r)}`)
      onSaved()
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <section className="card" style={{ padding: '20px 0 8px' }} aria-label="고급 설정">
      <div className="card-head" style={{ padding: '0 20px' }}>
        <h2>고급 설정</h2>
        <div className="row" style={{ alignItems: 'flex-end' }}>
          <div className="field" style={{ width: 160 }}><label htmlFor="sc">분류</label>
            <select id="sc" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">전체</option>{categories.map((c) => <option key={c} value={c}>{c}</option>)}
            </select></div>
          <div className="field" style={{ width: 220 }}><label htmlFor="sq">검색</label>
            <input id="sq" type="search" placeholder="키 또는 설명" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        </div>
      </div>
      <div style={{ padding: '0 20px' }}>
        <Err msg={loadError} /><Err msg={error} /><Note msg={note} />
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8 }}>
          {(settings ?? []).filter((x) => x.pending).map((x) => <PendingBanner key={x.key} s={x} isAdmin onChanged={onSaved} />)}
        </div>
        <p className="muted small" style={{ margin: '4px 0 8px' }}>변경한 값은 최대 60초 뒤 적용됩니다.</p>
      </div>
      <div className="scroll">
        <table>
          <thead><tr><th>키</th><th>값</th><th>설명</th><th>분류</th><th>형식</th><th>범위</th><th><span className="sr-only">편집</span></th></tr></thead>
          <tbody>
            {rows.map((s) => {
              const editing = edit?.key === s.key
              const range = s.enum_values?.length ? s.enum_values.join(' / ')
                : s.min_value != null || s.max_value != null ? `${s.min_value ?? ''} ~ ${s.max_value ?? ''}` : '-'
              return (
                <tr key={s.key}>
                  <td className="mono">{s.key}</td>
                  <td style={{ minWidth: 160 }}>
                    {editing
                      ? <><label htmlFor={`sv-${s.key}`} className="sr-only">{s.key} 값</label>
                          <SettingInput id={`sv-${s.key}`} s={s} value={edit.value} onChange={(value) => setEdit({ ...edit, value })} /></>
                      : <span className="mono">{showValue(s.value)}</span>}
                  </td>
                  <td style={{ whiteSpace: 'normal', minWidth: 220 }}>{s.description ?? '-'}
                    {s.updated_at && <div className="muted small">{formatTime(s.updated_at)}{s.updated_by && ` · ${s.updated_by}`}</div>}</td>
                  <td>{s.category ?? '-'}</td><td className="mono">{s.value_type ?? '-'}</td><td className="mono">{range}</td>
                  <td style={{ textAlign: 'right' }}>
                    {!s.editable ? <span className="muted small">변경 불가</span>
                      : editing ? <><button type="button" className="btn sm pri" onClick={() => save(s)}>저장</button>{' '}
                          <button type="button" className="btn sm" onClick={() => setEdit(null)}>취소</button></>
                        : <button type="button" className="btn sm" onClick={() => startEdit(s)} aria-label={`${s.key} 편집`}>편집</button>}
                  </td>
                </tr>
              )
            })}
            {settings && !rows.length && <tr><td colSpan={7} className="muted">조건에 맞는 설정이 없습니다.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export default function SettingsPage({ me, prefs, setPrefs }) {
  const isAdmin = me?.role === 'ADMIN'
  const [settings, setSettings] = useState(null)
  const [settingsError, setSettingsError] = useState('')
  const loadSettings = () => api('/settings').then((r) => { setSettings(r.content); setSettingsError('') }).catch((e) => setSettingsError(e.message))
  useEffect(() => { if (isAdmin) loadSettings() }, [isAdmin])

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>시스템 설정</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>화면 · 로그 보관 · 경보 기준 · 시스템 정보 · 관리자 이력</div>
      </header>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16, alignItems: 'start' }}>
        <Display prefs={prefs} setPrefs={setPrefs} />
        {isAdmin && <LogManagement settings={settings} onSaved={loadSettings} />}
        {me && <AlertSettings isAdmin={isAdmin} />}
        <SystemInfo />
      </div>

      {isAdmin && <History />}
      {isAdmin && <Advanced settings={settings} error={settingsError} onSaved={loadSettings} />}
    </>
  )
}
