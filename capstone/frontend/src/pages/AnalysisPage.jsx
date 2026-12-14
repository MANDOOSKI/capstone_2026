import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { serverPaged, SizeSelect, PageNumbers } from './ListPager.jsx'

const SEVERITIES = [
  { code: 'CRITICAL', label: 'Critical', cls: 'crit' },
  { code: 'HIGH', label: 'High', cls: 'high' },
  { code: 'MEDIUM', label: 'Medium', cls: 'med' },
  { code: 'LOW', label: 'Low', cls: 'low' },
  { code: 'INFO', label: 'Info', cls: 'info' },
]
const STATUS = {
  PENDING: { label: '대기', cls: 'med' },
  APPROVED: { label: '승인', cls: 'ok' },
  REJECTED: { label: '반려', cls: 'crit' },
  CANCELED: { label: '취소', cls: 'info' },
}
const HIST_SIZE = 20
const RELATED_SIZE = 20
const REASON_MAX = 500   // 서버 400 메시지에 한도(N자)가 오면 그 값으로 바꾼다

const sev = (code) => SEVERITIES.find((s) => s.code === code) ?? { label: code ?? '-', cls: 'info' }
const Sev = ({ value }) => <span className={`b ${sev(value).cls}`}>{sev(value).label}</span>
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const HIDDEN = <span className="muted">(숨김)</span>
const show = (v) => v ?? HIDDEN
// VIEWER 에게 서버가 가린 값 (*_masked)
const masked = (flag, v) => (flag ? <span className="muted">(가림)</span> : v ?? '-')
const account = (x) => (x.user_masked ? HIDDEN : x.user_account ?? '-')
// KST 날짜 (YYYY-MM-DD). daysAgo일 전 (LogsPage 와 같음)
const kstDate = (daysAgo = 0) => new Date(Date.now() + 9 * 3600e3 - daysAgo * 86400e3).toISOString().slice(0, 10)
// #analysis?threat=<id>
const hashThreat = () => Number(new URLSearchParams(location.hash.split('?')[1]).get('threat')) || null
const query = (o) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(o)) if (v !== '' && v != null) q.set(k, v)
  return q
}

const kvGrid = { display: 'grid', gridTemplateColumns: '96px minmax(0, 1fr)', gap: '6px 12px', fontSize: 13 }

function Pager({ page, size, total, onPage }) {
  if (total <= size) return null
  const last = Math.ceil(total / size) - 1
  return (
    <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
      <span className="muted small">{page + 1} / {last + 1} 페이지 · 총 {total}건</span>
      <button className="btn sm" disabled={page === 0} onClick={() => onPage(page - 1)}>이전</button>
      <button className="btn sm" disabled={page >= last} onClick={() => onPage(page + 1)}>다음</button>
    </div>
  )
}

export default function AnalysisPage({ me }) {
  const canRequest = me != null && me.role !== 'VIEWER'   // VIEWER: 조회만, 계정 기준 연관 조회도 403
  const [logTypes, setLogTypes] = useState([])
  const [input, setInput] = useState({ from: kstDate(6), to: kstDate(), log_type: '', severity: '' })   // from · to 필수: 기본 최근 7일
  const [search, setSearch] = useState(input)
  const [page, setPage] = useState(0)
  const [size, setSize] = useState(20)
  const [list, setList] = useState({ content: [], total: 0 })
  const [listError, setListError] = useState('')
  const [selId, setSelId] = useState(hashThreat)
  const [detail, setDetail] = useState(null)
  const [detailError, setDetailError] = useState('')
  const [rel, setRel] = useState('ip')
  const [related, setRelated] = useState([])
  const [relError, setRelError] = useState('')
  const [hist, setHist] = useState({ content: [], total: 0 })
  const [histStatus, setHistStatus] = useState('PENDING')
  const [histPage, setHistPage] = useState(0)
  const [histError, setHistError] = useState('')
  const [toSev, setToSev] = useState('')
  const [reason, setReason] = useState('')
  const [reasonMax, setReasonMax] = useState(REASON_MAX)
  const [formError, setFormError] = useState('')
  const [busy, setBusy] = useState(false)
  const [tick, setTick] = useState(0)   // 요청 · 처리 후 목록 · 상세 · 이력을 다시 읽는다
  const reload = () => setTick((t) => t + 1)

  function select(id) {
    setSelId(id)
    setReason('')
    setFormError('')
  }

  useEffect(() => { api('/codes/log-types').then(setLogTypes).catch(() => {}) }, [])

  useEffect(() => {
    const onHash = () => { const id = hashThreat(); if (id) select(id) }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    api('/analysis/threats?' + query({ ...search, page, size }))
      .then((l) => {
        setList(l)
        setListError('')
        setSelId((cur) => cur ?? l.content[0]?.threat_id ?? null)
      })
      .catch((e) => setListError(e.message))
  }, [search, page, size, tick])

  useEffect(() => {
    if (selId == null) return
    let stale = false
    api(`/analysis/threats/${selId}`)
      .then((d) => { if (!stale) { setDetail(d); setDetailError('') } })
      .catch((e) => { if (!stale) { setDetail(null); setDetailError(e.message) } })
    return () => { stale = true }
  }, [selId, tick])

  const byIp = rel === 'ip' || !canRequest
  useEffect(() => {
    if (selId == null) return
    let stale = false
    api(`/analysis/threats/${selId}/related?` + query({ by: byIp ? 'ip' : 'user', size: RELATED_SIZE }))
      .then((r) => { if (!stale) { setRelated(r.content); setRelError('') } })
      .catch((e) => { if (!stale) { setRelated([]); setRelError(e.message) } })
    return () => { stale = true }
  }, [selId, byIp, tick])

  useEffect(() => {
    api('/analysis/overrides?' + query({ status: histStatus, page: histPage, size: HIST_SIZE }))
      .then((h) => { setHist(h); setHistError('') })
      .catch((e) => setHistError(e.message))
  }, [histStatus, histPage, tick])

  // 상세 threat 에 목록 필드가 다 있다. 상세를 받기 전에는 목록 항목으로 먼저 보여 준다
  const fresh = detail?.threat?.threat_id === selId ? detail : null
  const cur = fresh?.threat ?? list.content.find((x) => x.threat_id === selId) ?? null
  const typeName = (code) => logTypes.find((l) => l.log_type_code === code)?.name ?? code
  const target = toSev && toSev !== cur?.severity ? toSev : SEVERITIES.find((s) => s.code !== cur?.severity)?.code

  function submitSearch(e) {
    e.preventDefault()
    setPage(0)
    setSearch(input)
  }
  const changeInput = (e) => setInput({ ...input, [e.target.name]: e.target.value })

  async function submitRequest(e) {
    e.preventDefault()
    if (!reason.trim()) return setFormError('변경 사유를 입력하세요.')
    setBusy(true)
    setFormError('')
    try {
      await api(`/analysis/threats/${selId}/overrides`, { method: 'POST', body: { to_severity: target, reason: reason.trim() } })
      setReason('')
      reload()
    } catch (err) {
      setFormError(err.message)
      const m = err.status === 400 && /(\d+)\s*자/.exec(err.message)
      if (m) setReasonMax(Number(m[1]))
    } finally {
      setBusy(false)
    }
  }

  async function processOverride(o, action) {
    let body = {}
    if (action === 'cancel') {
      if (!confirm(`${o.threat_no} 재정의 요청을 취소합니다.`)) return
    } else {
      const comment = prompt(`${o.threat_no} 재정의 요청을 ${action === 'approve' ? '승인' : '반려'}합니다. 의견을 입력하세요.`, '')
      if (comment === null) return
      body = { comment }
    }
    setHistError('')
    try {
      await api(`/analysis/overrides/${o.override_id}/${action}`, { method: 'POST', body })
      reload()
    } catch (err) {
      setHistError(err.message)
    }
  }

  const ev = fresh?.evidence
  const listPaged = serverPaged(page, setPage, size, setSize, list.total)
  return (
    <>
      <header className="page-header" style={{ alignItems: 'flex-end' }}>
        <div>
          <h1>로그 분석 · 위험 등급</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>이벤트 유형 분류 · 연관 분석 · 위험 등급 부여 및 재정의</div>
        </div>
        <form className="row" style={{ alignItems: 'flex-end' }} onSubmit={submitSearch} aria-label="분석 결과 검색">
          <div className="field" style={{ width: 150 }}><label htmlFor="af">시작일</label>
            <input id="af" name="from" type="date" required value={input.from} onChange={changeInput} /></div>
          <div className="field" style={{ width: 150 }}><label htmlFor="ae">종료일</label>
            <input id="ae" name="to" type="date" required value={input.to} onChange={changeInput} /></div>
          <div className="field" style={{ width: 130 }}><label htmlFor="at">유형</label>
            <select id="at" name="log_type" value={input.log_type} onChange={changeInput}>
              <option value="">전체</option>
              {logTypes.map((l) => <option key={l.log_type_code} value={l.log_type_code}>{l.name}</option>)}
            </select></div>
          <div className="field" style={{ width: 130 }}><label htmlFor="ag">위험 등급</label>
            <select id="ag" name="severity" value={input.severity} onChange={changeInput}>
              <option value="">전체</option>
              {SEVERITIES.map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}
            </select></div>
          <button type="submit" className="btn pri">조회</button>
        </form>
      </header>

      {listError && <p className="error" role="alert">{listError}</p>}

      <div className="split">
        <div className="card" style={{ flex: '1 1 420px', padding: '8px 0' }}>
          <div className="row" style={{ justifyContent: 'flex-end', padding: '4px 12px 8px' }}><SizeSelect p={listPaged} /></div>
          <div className="scroll">
            <table>
              <thead><tr><th>발생 시각</th><th>이벤트</th><th>유형</th><th>위험 등급</th></tr></thead>
              <tbody>
                {list.content.map((e) => (
                  <tr key={e.threat_id} className={e.threat_id === selId ? 'sel' : undefined} onClick={() => select(e.threat_id)}
                      style={{ cursor: 'pointer' }} aria-selected={e.threat_id === selId}>
                    <td className="mono">{formatTime(e.last_event_time ?? e.detected_at)}</td>
                    <td>
                      <button type="button" onClick={() => select(e.threat_id)}
                              style={{ background: 'none', border: 0, padding: 0, color: 'inherit', font: 'inherit', textAlign: 'left', cursor: 'pointer' }}>
                        {e.event_type_name ?? e.rule_name}
                      </button>
                      {e.has_pending_override && <> <span className="b med">재정의 대기</span></>}
                      <div className="muted mono small">{e.source_ip ?? '-'} · {e.user_masked ? '(숨김)' : e.user_account ?? '-'}</div>
                    </td>
                    <td>{typeName(e.log_type_code)}</td>
                    <td><Sev value={e.severity} /></td>
                  </tr>
                ))}
                {!list.content.length && <tr><td colSpan={4} className="muted">조건에 맞는 분석 결과가 없습니다.</td></tr>}
              </tbody>
            </table>
          </div>
          <PageNumbers p={listPaged} />
        </div>

        <div style={{ flex: '999 1 560px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }} aria-live="polite">
            {detailError && <p className="error" role="alert">{detailError}</p>}
            {!cur && !detailError && <p className="muted">{selId == null ? '왼쪽 목록에서 위협을 선택하세요.' : '불러오는 중'}</p>}
            {cur && <>
              <div className="card-head" style={{ marginBottom: 0 }}>
                <div><div className="muted mono small">{cur.threat_no}</div><h2 style={{ margin: '4px 0 0', fontSize: 18 }}>{cur.event_type_name ?? cur.rule_name}</h2></div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  {cur.log_type_code && <span className="b info">{typeName(cur.log_type_code)}</span>}<Sev value={cur.severity} />
                </div>
              </div>
              <div style={{ background: 'var(--summary-bg)', border: '1px solid var(--sel)', borderRadius: 8, padding: '14px 16px' }}>
                <h3 style={{ color: 'var(--blue)' }}>이벤트 흐름 3줄 요약</h3>
                {fresh?.summary?.length
                  ? <ol style={{ margin: 0, paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6, lineHeight: 1.55 }}>
                      {fresh.summary.map((s, i) => <li key={i}>{s}</li>)}
                    </ol>
                  : <p className="muted" style={{ margin: 0 }}>{fresh ? '요약이 없습니다.' : '불러오는 중'}</p>}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 16 }}>
                <div>
                  <h3>발생 원인 및 정보</h3>
                  <div style={kvGrid}>
                    <span className="muted">탐지 시각</span><span className="mono">{formatTime(cur.detected_at)}</span>
                    <span className="muted">발생 구간</span><span className="mono">{formatTime(fresh?.first_event_time ?? cur.first_event_time)} ~ {formatTime(fresh?.last_event_time ?? cur.last_event_time)}</span>
                    <span className="muted">발생 서버</span><span className="mono">{cur.host_name ?? '-'}{cur.target_name && <span className="muted"> · 수집 대상 {cur.target_name} ({cur.target_ip})</span>}</span>
                    <span className="muted">출발지 IP</span><span className="mono">{cur.source_ip ?? '-'}</span>
                    <span className="muted">사용자 계정</span><span className="mono">{account(cur)}</span>
                    <span className="muted">탐지 규칙</span><span><a href="#rules">{cur.rule_name ?? '-'}</a></span>
                    <span className="muted">원인</span><span>{ev ? (ev.cond_masked && !ev.cond ? show(null) : ev.cond ?? '-') : '-'}</span>
                    <span className="muted">관측값</span><span className="mono">{ev ? (ev.observed_masked ? show(null) : ev.observed ?? '-') : '-'}</span>
                    {fresh?.original_severity && fresh.original_severity !== cur.severity && <>
                      <span className="muted">최초 등급</span><span><Sev value={fresh.original_severity} /></span></>}
                    <span className="muted">근거 이벤트</span><span>{fresh?.linked_log_count ?? cur.event_count ?? '-'}건</span>
                    {(fresh?.alert ?? cur.alert_no) && <><span className="muted">경보</span>
                      <span className="mono"><a href="#alerts">{fresh?.alert?.alert_no ?? cur.alert_no}</a></span></>}
                  </div>
                </div>
                <div><h3>관련 로그 원문</h3>
                  <pre className="code">{fresh?.logs?.length
                    ? fresh.logs.map((l) => l.raw_message ?? `${formatTime(l.event_time)} ${l.host_name ?? ''} ${l.event_type_code ?? ''} (원문 숨김)`).join('\n')
                    : '관련 로그가 없습니다.'}</pre>
                  {fresh?.purged_log_count > 0 && <p className="muted small" style={{ margin: '6px 0 0' }}>보관 기간 경과로 삭제된 근거 로그 {fresh.purged_log_count}건</p>}</div>
              </div>
            </>}
          </div>

          <div className="card">
            <div className="card-head" style={{ marginBottom: 8 }}>
              <h2>연관 이벤트</h2>
              <div className="seg sm" role="group" aria-label="연관 기준">
                <button type="button" className={byIp ? 'on' : ''} aria-pressed={byIp} onClick={() => setRel('ip')}>동일 IP</button>
                <button type="button" className={byIp ? '' : 'on'} aria-pressed={!byIp} onClick={() => setRel('user')}
                        disabled={!canRequest} title={canRequest ? undefined : '조회자는 계정 기준 연관 이벤트를 볼 수 없습니다'}>동일 계정</button>
              </div>
            </div>
            {relError && <p className="error" role="alert">{relError}</p>}
            <div className="scroll">
              <table>
                <thead><tr><th>발생 시각</th><th>이벤트</th><th>{byIp ? '출발지 IP' : '계정'}</th><th>위험 등급</th></tr></thead>
                <tbody>
                  {related.map((r, i) => (
                    <tr key={i}>
                      <td className="mono">{formatTime(r.event_time)}</td>
                      <td>{r.event_type_name ?? r.event_type_code}{r.target_name && <div className="muted small">{r.target_name}</div>}</td>
                      <td className="mono">{byIp ? r.source_ip ?? '-' : account(r)}</td>
                      <td>{r.severity ? <Sev value={r.severity} /> : <span className="muted">미부여</span>}</td>
                    </tr>
                  ))}
                  {!related.length && <tr><td colSpan={4} className="muted">연관 이벤트가 없습니다.</td></tr>}
                </tbody>
              </table>
            </div>
          </div>

          <div className="split">
            {canRequest && cur && (
              <form className="card stack" style={{ flex: '1 1 300px', gap: 12 }} aria-label="위험 등급 재정의 요청" onSubmit={submitRequest}>
                <h2>위험 등급 재정의 요청</h2>
                <div className="muted" style={{ fontSize: 13 }}>{cur.threat_no} · 현재 등급 <Sev value={cur.severity} /></div>
                <div className="field"><label htmlFor="ng">변경할 등급</label>
                  <select id="ng" value={target ?? ''} onChange={(e) => setToSev(e.target.value)}>
                    {SEVERITIES.filter((s) => s.code !== cur.severity).map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}
                  </select></div>
                <div className="field"><label htmlFor="rs">변경 사유 (필수)</label>
                  <textarea id="rs" required maxLength={reasonMax} value={reason} aria-describedby="rs-count"
                            onChange={(e) => setReason(e.target.value)} placeholder="예: 내부 점검 계정의 정기 스캔으로 확인됨" />
                  <span id="rs-count" className="muted small" style={{ textAlign: 'right' }}>{reason.length} / {reasonMax}자</span></div>
                {formError && <p className="error" role="alert">{formError}</p>}
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button type="submit" className="btn pri" disabled={busy || !reason.trim()}>요청 등록</button></div>
              </form>
            )}
            <div className="card" style={{ flex: '999 1 420px', padding: '20px 0 8px' }}>
              <div className="card-head" style={{ padding: '0 20px', marginBottom: 8 }}>
                <h2>재정의 요청 이력</h2>
                <div className="seg sm" role="group" aria-label="요청 상태">
                  {[['PENDING', '대기 중만 보기'], ['ALL', '전체']].map(([k, label]) => (
                    <button key={k} type="button" className={histStatus === k ? 'on' : ''} aria-pressed={histStatus === k}
                            onClick={() => { setHistStatus(k); setHistPage(0) }}>{label}</button>
                  ))}
                </div>
              </div>
              {histError && <p className="error" role="alert" style={{ padding: '0 20px' }}>{histError}</p>}
              <div className="scroll">
                <table>
                  <thead><tr><th>요청 일시</th><th>요청자</th><th>대상 이벤트</th><th>변경 전 → 후</th><th>사유</th><th>상태</th><th><span className="sr-only">처리</span></th></tr></thead>
                  <tbody>
                    {hist.content.map((o) => {
                      const st = STATUS[o.status] ?? { label: o.status, cls: 'info' }
                      return (
                        <tr key={o.override_id}>
                          <td className="mono">{formatTime(o.requested_at)}</td><td>{masked(o.actor_masked, o.requested_by)}</td>
                          <td className="mono"><a href={`#analysis?threat=${o.threat_id}`}>{o.threat_no}</a></td>
                          <td><Sev value={o.from_severity} /> → <Sev value={o.to_severity} /></td>
                          <td style={{ whiteSpace: 'normal', minWidth: 180 }}>{masked(o.reason_masked, o.reason)}
                            {(o.process_comment || o.comment_masked) && <div className="muted small">처리 의견({masked(o.actor_masked, o.processed_by)}): {masked(o.comment_masked, o.process_comment)}</div>}</td>
                          <td><span className={`b ${st.cls}`}>{st.label}</span></td>
                          <td style={{ textAlign: 'right' }}>
                            {o.can_process && <><button type="button" className="btn sm" onClick={() => processOverride(o, 'approve')}>승인</button>{' '}
                              <button type="button" className="btn sm" onClick={() => processOverride(o, 'reject')}>반려</button></>}
                            {o.can_cancel && <>{' '}<button type="button" className="btn sm" onClick={() => processOverride(o, 'cancel')}>취소</button></>}
                          </td>
                        </tr>
                      )
                    })}
                    {!hist.content.length && <tr><td colSpan={7} className="muted">재정의 요청이 없습니다.</td></tr>}
                  </tbody>
                </table>
              </div>
              <Pager page={histPage} size={HIST_SIZE} total={hist.total} onPage={setHistPage} />
            </div>
          </div>
        </div>
      </div>
    </>
  )
}
