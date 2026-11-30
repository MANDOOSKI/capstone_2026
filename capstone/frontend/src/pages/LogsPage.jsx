import { useEffect, useState } from 'react'
import { api } from '../api.js'

// 원문은 항상 텍스트 노드로만 렌더링한다 (dangerouslySetInnerHTML 금지 · XSS 방지)
const PAGE_SIZE = 50
const PERIODS = [['today', '오늘'], ['24h', '24시간'], ['7d', '7일'], ['custom', '직접 지정']]
const PARSE = { PENDING: ['대기', 'info'], SUCCESS: ['성공', 'ok'], FAIL: ['실패', 'crit'] }
const SEVERITY = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' }

const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const num = (v) => (v ?? 0).toLocaleString('ko-KR')
// KST 날짜 (YYYY-MM-DD). daysAgo일 전
const kstDate = (daysAgo = 0) => new Date(Date.now() + 9 * 3600e3 - daysAgo * 86400e3).toISOString().slice(0, 10)

function query(params) {
  const q = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => { if (v !== '' && v != null) q.set(k, v) })
  return q.toString()
}

// 기간 선택값 → API 조건 (24시간은 지금 기준 일시, 나머지는 KST 날짜)
function resolve(p) {
  if (p.key === 'today') return { from: kstDate(), to: kstDate() }
  if (p.key === '24h') return { from: new Date(Date.now() - 86400e3).toISOString(), to: new Date().toISOString() }
  if (p.key === '7d') return { from: kstDate(6), to: kstDate() }
  return { from: p.from, to: p.to }
}

const Badge = ({ map, value }) => {
  const [label, cls] = map[value] ?? [value ?? '-', 'info']
  return <span className={`b ${cls}`}>{label}</span>
}
const Severity = ({ value }) => (value ? <span className={`b ${SEVERITY[value] ?? 'info'}`}>{value}</span> : <span className="muted">미부여</span>)
const MASKED = '원문은 분석가 이상만 볼 수 있습니다'
const Preview = ({ r }) => (r.masked ? <span className="muted">(원문 숨김)</span>
  : <>{r.message}{r.truncated && <span className="muted">…</span>}</>)

export default function LogsPage({ me, policy, prefs }) {
  const [tab, setTab] = useState('raw')
  const [picker, setPicker] = useState({ key: 'today', from: kstDate(), to: kstDate() })
  const [range, setRange] = useState(() => resolve(picker))
  const [maxDays, setMaxDays] = useState(null)   // 서버 설정 ui.raw_search_max_days (첫 응답에서)
  const [targets, setTargets] = useState([])
  const [logTypes, setLogTypes] = useState([])

  useEffect(() => {
    Promise.all([api('/logs/targets'), api('/log-types')])
      .then(([t, l]) => { setTargets(t); setLogTypes(l) }).catch(() => {})
  }, [])

  function choose(key) {
    const p = { ...picker, key }
    setPicker(p)
    if (key !== 'custom') setRange(resolve(p))
  }

  // 화면 처리는 편의용. 원문 숨김 판정은 서버 (masked)
  const canSeeRaw = me?.role === 'ADMIN' || me?.role === 'ANALYST'
  const common = { range, targets, logTypes, onMaxDays: setMaxDays }
  const TABS = [['raw', '원본 로그'], ['events', '정규화 이벤트'], ['failures', '파싱 실패'], ['results', '변환 결과']]

  return (
    <>
      <header className="page-header">
        <div>
          <h1>로그 조회 · 파싱</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>원본 로그 → 형식 분석 → 필드 추출 → 공통 형식(JSON) 정규화</div>
        </div>
      </header>

      <div className="card">
        <div className="row" style={{ alignItems: 'center' }} role="group" aria-label="조회 기간">
          {PERIODS.map(([key, label]) => (
            <button key={key} className={picker.key === key ? 'chip on' : 'chip'} aria-pressed={picker.key === key}
                    onClick={() => choose(key)}>{label}</button>
          ))}
          {picker.key === 'custom' && (
            <form className="row" style={{ alignItems: 'center' }} onSubmit={(e) => { e.preventDefault(); setRange(resolve(picker)) }}>
              <input type="date" aria-label="시작일" style={{ width: 150 }} value={picker.from}
                     onChange={(e) => setPicker({ ...picker, from: e.target.value })} />
              <span className="muted">~</span>
              <input type="date" aria-label="종료일" style={{ width: 150 }} value={picker.to}
                     onChange={(e) => setPicker({ ...picker, to: e.target.value })} />
              <button type="submit" className="btn">적용</button>
            </form>
          )}
          {maxDays && <span className="muted small">최대 {maxDays}일</span>}
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="로그 조회 탭">
        {TABS.map(([key, label]) => (
          <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? 'on' : ''}
                  onClick={() => setTab(key)}>{label}</button>
        ))}
      </div>

      {tab === 'raw' && <RawTab {...common} canSeeRaw={canSeeRaw} />}
      {tab === 'events' && <EventsTab columns={prefs?.list_columns ?? {}} {...common} canSeeRaw={canSeeRaw} />}
      {tab === 'failures' && <FailuresTab {...common} canWrite={me != null && me.role !== 'VIEWER'} />}
      {tab === 'results' && <ResultsTab {...common} policy={policy} />}
    </>
  )
}

// 목록 공통: 조건(applied) · 기간 · 페이지가 바뀌면 다시 조회
function useList(path, range, applied, onMaxDays) {
  const [page, setPage] = useState(0)
  const [list, setList] = useState({ content: [], total: 0 })
  const [error, setError] = useState('')
  const [tick, setTick] = useState(0)
  useEffect(() => { setPage(0) }, [range, applied])
  useEffect(() => {
    setError('')
    api(`${path}?` + query({ ...range, ...applied, page, size: PAGE_SIZE }))
      .then((l) => { setList(l); if (l.max_days) onMaxDays(l.max_days) })
      .catch((e) => { setError(e.message); setList({ content: [], total: 0 }) })
  }, [path, range, applied, page, tick, onMaxDays])
  return { list, page, setPage, error, reload: () => setTick((t) => t + 1) }
}

function Filters({ fields, onApply, label }) {
  const [v, setV] = useState(Object.fromEntries(fields.map((f) => [f.name, ''])))
  return (
    <form className="filters" aria-label={label} onSubmit={(e) => { e.preventDefault(); onApply({ ...v }) }}>
      {fields.map((f) => (
        <div key={f.name} className="field" style={{ width: f.width ?? 170 }}>
          <label htmlFor={`f-${f.name}`}>{f.label}</label>
          {f.options ? (
            <select id={`f-${f.name}`} value={v[f.name]} onChange={(e) => setV({ ...v, [f.name]: e.target.value })}>
              <option value="">전체</option>
              {f.options.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
            </select>
          ) : (
            <input id={`f-${f.name}`} type="search" placeholder={f.placeholder} value={v[f.name]}
                   onChange={(e) => setV({ ...v, [f.name]: e.target.value })} />
          )}
        </div>
      ))}
      <button type="submit" className="btn pri">검색</button>
    </form>
  )
}

const targetOptions = (targets) => targets.map((t) => [t.target_id, t.name])
const logTypeOptions = (logTypes) => logTypes.map((l) => [l.log_type_code, l.name])

// ───────────── 원본 로그 ─────────────

function RawTab({ range, targets, logTypes, onMaxDays, canSeeRaw }) {
  const [applied, setApplied] = useState({})
  const { list, page, setPage, error } = useList('/logs/raw', range, applied, onMaxDays)
  const [sel, setSel] = useState(null)
  return (
    <div className="split">
      <div className="card" style={{ flex: '999 1 560px' }}>
        <Filters key={String(canSeeRaw)} label="원본 로그 검색 조건" onApply={setApplied} fields={[
          ...(canSeeRaw ? [{ name: 'q', label: '원문 키워드', placeholder: '예: Failed password', width: 220 }] : []),
          { name: 'target_id', label: '수집 대상', options: targetOptions(targets) },
          { name: 'log_type', label: '로그 유형', options: logTypeOptions(logTypes), width: 140 },
          { name: 'parse_status', label: '파싱 상태', options: Object.entries(PARSE).map(([k, [t]]) => [k, t]), width: 130 },
        ]} />
        {error && <p className="error" role="alert">{error}</p>}
        <Capped list={list} />
        <div className="scroll">
          <table>
            <thead><tr><th>수집 시각</th><th>수집 대상</th><th>유형</th><th>로그 원문</th><th>파싱</th></tr></thead>
            <tbody>
              {list.content.map((r) => (
                <tr key={`${r.raw_log_id}-${r.received_at}`} className={sel?.raw_log_id === r.raw_log_id ? 'sel' : undefined}
                    onClick={() => setSel(r)} style={{ cursor: 'pointer' }}>
                  <td className="mono">{formatTime(r.received_at)}</td><td>{r.target_name}</td><td>{r.log_type_code}</td>
                  <td className="mono" style={{ maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    <button className="sw" style={{ font: 'inherit' }} onClick={() => setSel(r)}><Preview r={r} /></button>
                  </td>
                  <td><Badge map={PARSE} value={r.parse_status} /></td>
                </tr>
              ))}
              {list.content.length === 0 && <tr><td colSpan={5} className="muted">조건에 맞는 원본 로그가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
        <Pager list={list} page={page} setPage={setPage} />
      </div>
      {sel && <RawDetail item={sel} />}
    </div>
  )
}

function RawDetail({ item }) {
  const [d, setD] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    setD(null)
    setError('')
    api(`/logs/raw/${item.raw_log_id}?` + query({ received_at: item.received_at })).then(setD).catch((e) => setError(e.message))
  }, [item])
  return (
    <div className="card stack" style={{ flex: '1 1 380px' }}>
      <div className="card-head" style={{ marginBottom: 0 }}><h2>원본 로그 상세</h2>{d && <Badge map={PARSE} value={d.parse_status} />}</div>
      {error && <p className="error" role="alert">{error}</p>}
      {d && (
        <>
          <dl style={{ display: 'grid', gridTemplateColumns: '110px minmax(0, 1fr)', gap: '8px 12px', fontSize: 13, margin: 0 }}>
            <dt className="muted">수집 시각</dt><dd className="mono" style={{ margin: 0 }}>{formatTime(d.received_at)}</dd>
            <dt className="muted">수집 대상</dt><dd style={{ margin: 0 }}>{d.target_name} <span className="mono muted">({d.target_ip})</span></dd>
            <dt className="muted">송신 IP</dt><dd className="mono" style={{ margin: 0 }}>{d.sender_ip ?? '-'}</dd>
            <dt className="muted">로그 유형</dt><dd style={{ margin: 0 }}>{d.log_type_code}</dd>
            <dt className="muted">수집 작업</dt><dd className="mono" style={{ margin: 0 }}>{d.job_id ?? '-'}</dd>
            <dt className="muted">정규화 이벤트</dt><dd className="mono" style={{ margin: 0 }}>{d.events.length ? d.events.map((e) => e.event_id).join(', ') : '-'}</dd>
          </dl>
          <div className="field"><span className="muted small">로그 원문</span>
            {d.masked ? <p className="muted" role="status" style={{ margin: 0 }}>{MASKED}</p> : <pre className="code">{d.raw_message}</pre>}</div>
          <div>
            <h3>파싱 이력</h3>
            <div className="scroll">
              <table>
                <thead><tr><th>회차</th><th>시각</th><th>규칙</th><th>결과</th><th>사유</th></tr></thead>
                <tbody>
                  {d.parse_results.map((p) => (
                    <tr key={`${p.attempt_no}-${p.created_at}`}>
                      <td>{p.attempt_no}</td><td className="mono">{formatTime(p.created_at)}</td><td>{p.rule_name ?? '-'}</td>
                      <td><Badge map={PARSE} value={p.status} /></td><td style={{ whiteSpace: 'normal' }}>{p.fail_reason ?? '-'}</td>
                    </tr>
                  ))}
                  {d.parse_results.length === 0 && <tr><td colSpan={5} className="muted">파싱 이력이 없습니다</td></tr>}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  )
}

// ───────────── 정규화 이벤트 ─────────────

function EventsTab({ range, targets, onMaxDays, canSeeRaw, columns }) {
  const show = (k) => columns[k] !== false   // 시스템 설정 > 목록 표시 항목
  const [eventTypes, setEventTypes] = useState([])
  const [applied, setApplied] = useState({})
  const { list, page, setPage, error } = useList('/logs/events', range, applied, onMaxDays)
  const [sel, setSel] = useState(null)
  useEffect(() => { api('/logs/event-types').then(setEventTypes).catch(() => {}) }, [])
  return (
    <div className="stack" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <Filters key={String(canSeeRaw)} label="정규화 이벤트 검색 조건" onApply={setApplied} fields={[
          { name: 'event_type', label: '이벤트 유형', options: eventTypes.map((t) => [t.event_type_code, t.name]), width: 200 },
          { name: 'source_ip', label: '출발지 IP', placeholder: '예: 203.0.113.47' },
          { name: 'severity', label: '위험 등급 (부여된 것만)', options: Object.keys(SEVERITY).map((s) => [s, s]), width: 170 },
          ...(canSeeRaw ? [{ name: 'user', label: '사용자 계정', placeholder: '예: root', width: 150 }] : []),
          { name: 'target_id', label: '수집 대상', options: targetOptions(targets) },
        ]} />
        {error && <p className="error" role="alert">{error}</p>}
        <Capped list={list} />
        <div className="scroll">
          <table>
            <thead><tr><th>발생 시각</th>{show('target_name') && <th>수집 대상</th>}{show('event_type') && <th>이벤트 유형</th>}{show('source_ip') && <th>출발지 IP</th>}{show('user_account') && <th>사용자</th>}{show('severity') && <th>위험 등급</th>}<th><span className="sr-only">경고</span></th></tr></thead>
            <tbody>
              {list.content.map((e) => (
                <tr key={`${e.event_id}-${e.event_time}`} className={sel?.event_id === e.event_id ? 'sel' : undefined}
                    onClick={() => setSel(e)} style={{ cursor: 'pointer' }}>
                  <td className="mono">{show('event_type') ? formatTime(e.event_time)
                    : <button className="sw" onClick={() => setSel(e)}>{formatTime(e.event_time)}</button>}</td>
                  {show('target_name') && <td>{e.target_name}</td>}
                  {show('event_type') && <td><button className="sw" onClick={() => setSel(e)}>{e.event_type_name}</button></td>}
                  {show('source_ip') && <td className="mono">{e.source_ip ?? '-'}</td>}
                  {show('user_account') && <td>{e.user_masked ? <span className="muted">(숨김)</span> : (e.user_account ?? '-')}</td>}
                  {show('severity') && <td><Severity value={e.severity} /></td>}
                  <td>{e.extra?.time_skew_sec != null && <span className="b high">시계 차이</span>}</td>
                </tr>
              ))}
              {list.content.length === 0 && <tr><td colSpan={7} className="muted">조건에 맞는 이벤트가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
        <Pager list={list} page={page} setPage={setPage} />
      </div>
      {sel && <EventDetail item={sel} />}
    </div>
  )
}

function EventDetail({ item }) {
  const [d, setD] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    setD(null)
    setError('')
    api(`/logs/events/${item.event_id}?` + query({ event_time: item.event_time })).then(setD).catch((e) => setError(e.message))
  }, [item])
  const skew = d?.extra?.time_skew_sec
  const fields = d && [
    ['발생 시각', formatTime(d.event_time)], ['출발지 IP', d.source_ip], ['목적지 IP', d.dest_ip], ['목적지 포트', d.dest_port],
    ['사용자 계정', d.user_masked ? '(숨김)' : d.user_account], ['호스트명', d.host_name], ['이벤트 유형', `${d.event_type_name} (${d.event_type_code})`],
    ['공격 유형', d.attack_type], ['분류', d.log_type_code], ['수집 대상', d.target_name], ['적용 규칙', d.rule_name],
  ]
  return (
    <div className="card stack">
      <div className="card-head" style={{ marginBottom: 0 }}>
        <h2>이벤트 상세 · 원본과 비교</h2>
        <span className="row" style={{ alignItems: 'center' }}>
          {skew != null && <span className="b high" role="status">시계 차이 {skew}초</span>}
          {d && <Severity value={d.severity} />}
        </span>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {d && (
        <>
          <div className="grid2">
            <div>
              <h3>정규화 필드</h3>
              <dl style={{ display: 'grid', gridTemplateColumns: '110px minmax(0, 1fr)', gap: '8px 12px', fontSize: 13, margin: 0 }}>
                {fields.map(([k, v]) => (
                  <div key={k} style={{ display: 'contents' }}><dt className="muted">{k}</dt><dd className="mono" style={{ margin: 0 }}>{v ?? '-'}</dd></div>
                ))}
              </dl>
            </div>
            <div>
              <h3>원본 로그</h3>
              {d.masked ? <p className="muted" role="status" style={{ margin: 0 }}>{MASKED}</p>
                : <pre className="code">{d.raw ? d.raw.raw_message : '원본이 보관 기간 경과로 삭제되었습니다'}</pre>}
            </div>
          </div>
          {(d.extra || d.extra_masked) && (
            <div><h3>추가 필드 (extra)</h3>
              {d.extra && <pre className="code">{JSON.stringify(d.extra, null, 2)}</pre>}
              {d.extra_masked && <p className="muted small" role="status" style={{ margin: '6px 0 0' }}>(숨김) 원문 내용이 담긴 항목은 분석가 이상만 볼 수 있습니다</p>}
            </div>
          )}
          {!d.masked && <details><summary className="muted small" style={{ cursor: 'pointer' }}>정규화 결과 (JSON)</summary>
            <pre className="code" style={{ marginTop: 8 }}>{JSON.stringify(d.normalized_json, null, 2)}</pre></details>}
        </>
      )}
    </div>
  )
}

// ───────────── 파싱 실패 ─────────────

function FailuresTab({ range, targets, onMaxDays, canWrite }) {
  const [applied, setApplied] = useState({})
  const { list, page, setPage, error, reload } = useList('/logs/parse-failures', range, applied, onMaxDays)
  const [checked, setChecked] = useState({})   // key → {raw_log_id, received_at}
  const [confirm, setConfirm] = useState(null)   // 'items' | 'all'
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)
  const [sel, setSel] = useState(null)
  useEffect(() => { setChecked({}); setConfirm(null) }, [list])

  const keyOf = (r) => `${r.raw_log_id}-${r.received_at}`
  const items = Object.values(checked)
  const toggle = (r) => setChecked((c) => {
    const n = { ...c }
    if (n[keyOf(r)]) delete n[keyOf(r)]
    else n[keyOf(r)] = { raw_log_id: r.raw_log_id, received_at: r.received_at }
    return n
  })

  async function run() {
    setBusy(true)
    setMsg(null)
    try {
      const body = confirm === 'items' ? { items } : { ...range, ...applied }
      const r = await api('/logs/reparse', { method: 'POST', body })
      setMsg({ text: `${num(r.requested)}건을 다시 파싱하도록 요청했습니다. 처리 결과는 변환 결과 탭에서 확인하세요.` })
      reload()
    } catch (e) {
      setMsg({ text: e.message, error: true })
    } finally {
      setBusy(false)
      setConfirm(null)
    }
  }

  return (
    <div className="split">
      <div className="card" style={{ flex: '999 1 560px' }}>
        <Filters label="파싱 실패 검색 조건" onApply={setApplied} fields={[
          { name: 'fail_reason', label: '실패 사유', options: (list.reasons ?? []).map((r) => [r.code, `${r.code} (${num(r.n)})`]), width: 240 },
          { name: 'target_id', label: '수집 대상', options: targetOptions(targets) },
        ]} />
        {canWrite && (
          <div className="row" style={{ alignItems: 'center', marginBottom: 12 }}>
            {confirm ? (
              <>
                <span role="status">
                  {confirm === 'items' ? `선택한 ${items.length}건` : `조건에 맞는 실패 로그 전체(최대 ${num(list.total)}건)`}를 다시 파싱할까요?
                </span>
                <button className="btn pri sm" disabled={busy} onClick={run}>{busy ? '요청 중…' : '다시 파싱'}</button>
                <button className="btn sm" disabled={busy} onClick={() => setConfirm(null)}>취소</button>
              </>
            ) : (
              <>
                <button className="btn sm" disabled={!items.length} onClick={() => setConfirm('items')}>선택 항목 다시 파싱 ({items.length})</button>
                <button className="btn sm" disabled={!list.total} onClick={() => setConfirm('all')}>조건 전체 다시 파싱</button>
              </>
            )}
          </div>
        )}
        {msg && <p className={msg.error ? 'error' : 'muted'} role={msg.error ? 'alert' : 'status'} style={{ marginBottom: 12 }}>{msg.text}</p>}
        {error && <p className="error" role="alert">{error}</p>}
        <div className="scroll">
          <table>
            <thead><tr>{canWrite && <th><span className="sr-only">선택</span></th>}<th>수집 시각</th><th>수집 대상</th><th>실패 사유</th><th>로그 원문</th><th>상태</th></tr></thead>
            <tbody>
              {list.content.map((r) => (
                <tr key={keyOf(r)} className={sel && keyOf(sel) === keyOf(r) ? 'sel' : undefined}>
                  {canWrite && (
                    <td><input type="checkbox" style={{ width: 18, minHeight: 0, height: 18 }} aria-label={`${formatTime(r.received_at)} ${r.target_name} 선택`}
                               disabled={r.parse_status !== 'FAIL'} checked={!!checked[keyOf(r)]} onChange={() => toggle(r)} /></td>
                  )}
                  <td className="mono">{formatTime(r.received_at)}</td><td>{r.target_name}</td>
                  <td style={{ whiteSpace: 'normal', maxWidth: 260 }}>{r.fail_reason ?? '-'}</td>
                  <td className="mono" style={{ maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    <button className="sw" onClick={() => setSel(r)}><Preview r={r} /></button>
                  </td>
                  <td>{r.parse_status === 'PENDING' ? <span className="b info">재처리 대기</span> : <Badge map={PARSE} value={r.parse_status} />}</td>
                </tr>
              ))}
              {list.content.length === 0 && <tr><td colSpan={canWrite ? 6 : 5} className="muted">파싱 실패 로그가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
        <Pager list={list} page={page} setPage={setPage} />
      </div>
      {sel && <RawDetail item={sel} />}
    </div>
  )
}

// ───────────── 변환 결과 ─────────────

function ResultsTab({ range, onMaxDays, policy }) {
  const [rules, setRules] = useState([])
  const [applied, setApplied] = useState({})
  const { list, page, setPage, error } = useList('/logs/parse-results', range, applied, onMaxDays)
  const [parser, setParser] = useState(null)

  useEffect(() => { api('/logs/rules').then(setRules).catch(() => {}) }, [])
  // 파서 상태 (ui_alert_poll_sec 마다 갱신. 정책을 못 받았으면 한 번만)
  useEffect(() => {
    const load = (background) => api('/logs/parser/status', { background })
      .then((s) => setParser(s.parser)).catch(() => setParser(null))
    load(false)
    if (!policy) return
    const timer = setInterval(() => load(true), policy.ui_alert_poll_sec * 1000)
    return () => clearInterval(timer)
  }, [policy])

  const s = list.summary ?? { success: 0, fail: 0, by_rule: [] }
  const showPattern = rules.some((r) => 'match_pattern' in r)   // 서버가 VIEWER 에게는 패턴을 주지 않는다
  const m = parser?.message ?? {}
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="grid2">
        <div className="card">
          <div className="card-head">
            <h2>파서 상태</h2>
            <span className={`b ${parser?.alive ? 'ok' : 'crit'}`}>{parser?.alive ? '정상' : '중지'}</span>
          </div>
          <dl className="grid2" style={{ margin: 0, gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))' }}>
            <div><dt className="muted small">마지막 heartbeat</dt><dd className="mono" style={{ margin: 0 }}>{formatTime(parser?.last_heartbeat_at)}</dd></div>
            <div><dt className="muted small">누적 처리</dt><dd style={{ margin: 0 }}>{num(m.processed_total)}</dd></div>
            <div><dt className="muted small">성공</dt><dd style={{ margin: 0 }}>{num(m.success_total)}</dd></div>
            <div><dt className="muted small">실패</dt><dd style={{ margin: 0 }}>{num(m.fail_total)}</dd></div>
            <div><dt className="muted small">일반 syslog</dt><dd style={{ margin: 0 }}>{num(m.generic_total)}</dd></div>
          </dl>
        </div>
        <div className="card">
          <h2>기간 내 변환 결과</h2>
          <div className="row" style={{ gap: 24 }}>
            <div><div className="muted small">성공</div><div style={{ fontSize: 22, fontWeight: 700 }}>{num(s.success)}</div></div>
            <div><div className="muted small">실패</div><div style={{ fontSize: 22, fontWeight: 700, color: s.fail ? '#FF8A8A' : undefined }}>{num(s.fail)}</div></div>
          </div>
        </div>
      </div>

      <div className="card">
        <h2>규칙별 건수</h2>
        <div className="scroll">
          <table>
            <thead><tr><th>파싱 규칙</th><th>성공</th><th>실패</th></tr></thead>
            <tbody>
              {s.by_rule.map((r) => (
                <tr key={r.parse_rule_id ?? 'none'}><td>{r.rule_name ?? '일치 규칙 없음'}</td><td>{num(r.success)}</td><td>{num(r.fail)}</td></tr>
              ))}
              {s.by_rule.length === 0 && <tr><td colSpan={3} className="muted">데이터가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <Filters label="변환 결과 검색 조건" onApply={setApplied} fields={[
          { name: 'status', label: '결과', options: [['SUCCESS', '성공'], ['FAIL', '실패']], width: 130 },
          { name: 'rule_id', label: '파싱 규칙', options: rules.map((r) => [r.parse_rule_id, r.name]), width: 240 },
        ]} />
        {error && <p className="error" role="alert">{error}</p>}
        <div className="scroll">
          <table>
            <thead><tr><th>처리 시각</th><th>수집 대상</th><th>규칙</th><th>회차</th><th>결과</th><th>사유</th><th>로그 원문</th></tr></thead>
            <tbody>
              {list.content.map((r) => (
                <tr key={r.parse_result_id}>
                  <td className="mono">{formatTime(r.created_at)}</td><td>{r.target_name ?? '-'}</td><td>{r.rule_name ?? '-'}</td>
                  <td>{r.attempt_no}</td><td><Badge map={PARSE} value={r.status} /></td>
                  <td style={{ whiteSpace: 'normal', maxWidth: 220 }}>{r.fail_reason ?? '-'}</td>
                  <td className="mono" style={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis' }}><Preview r={r} /></td>
                </tr>
              ))}
              {list.content.length === 0 && <tr><td colSpan={7} className="muted">데이터가 없습니다</td></tr>}
            </tbody>
          </table>
        </div>
        <Pager list={list} page={page} setPage={setPage} />

        <details style={{ marginTop: 16 }}>
          <summary style={{ cursor: 'pointer' }}>파싱 규칙 목록 ({rules.length}) · 조회 전용</summary>
          <div className="scroll" style={{ marginTop: 8 }}>
            <table>
              <thead><tr><th>우선순위</th><th>규칙명</th><th>카테고리</th><th>로그 유형</th><th>이벤트 유형</th><th>사용</th>{showPattern && <th>형식 식별 패턴</th>}</tr></thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.parse_rule_id}>
                    <td>{r.priority}</td><td>{r.name}</td><td>{r.category}</td><td>{r.log_type_code}</td>
                    <td className="mono">{r.event_type_code ?? '(원문에서 추출)'}</td>
                    <td><span className={`b ${r.is_active ? 'ok' : 'info'}`}>{r.is_active ? '사용' : '중지'}</span></td>
                    {showPattern && <td className="mono" style={{ whiteSpace: 'normal', wordBreak: 'break-all', maxWidth: 360 }}>{r.match_pattern}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </div>
    </div>
  )
}

function Capped({ list }) {
  if (!list.capped) return null
  return <p className="muted small" role="status">결과가 {num(list.max_rows)}건을 넘어 앞부분만 보여 줍니다. 조건을 좁혀 주세요.</p>
}

function Pager({ list, page, setPage }) {
  if (list.total <= PAGE_SIZE) return null
  const lastPage = Math.ceil(list.total / PAGE_SIZE) - 1
  return (
    <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
      <span className="muted small">{page + 1} / {lastPage + 1} 페이지 · 총 {num(list.total)}건</span>
      <button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
      <button className="btn sm" disabled={page >= lastPage} onClick={() => setPage(page + 1)}>다음</button>
    </div>
  )
}
