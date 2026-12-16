import { Fragment, useEffect, useState } from 'react'
import { api } from '../api.js'
import { serverPaged, SizeSelect, PageNumbers } from './ListPager.jsx'

const SEVERITIES = [
  { code: 'CRITICAL', label: 'Critical', cls: 'crit' },
  { code: 'HIGH', label: 'High', cls: 'high' },
  { code: 'MEDIUM', label: 'Medium', cls: 'med' },
  { code: 'LOW', label: 'Low', cls: 'low' },
  { code: 'INFO', label: 'Info', cls: 'info' },
]
// 상태: 미확인 → 확인 → 처리 완료 (한 단계씩)
const STATES = {
  NEW: { label: '미확인', cls: 'st-new', next: 'ACK', nextLabel: '확인' },
  ACK: { label: '확인', cls: 'st-ack', next: 'RESOLVED', nextLabel: '처리 완료' },
  RESOLVED: { label: '처리 완료', cls: 'st-done' },
}

const sev = (code) => SEVERITIES.find((s) => s.code === code) ?? { label: code, cls: 'info' }
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const kvGrid = { display: 'grid', gridTemplateColumns: '110px 1fr', gap: '6px 12px', fontSize: 13 }
// 출발지 IP 가 등록된 수집 대상이면 서버 이름을 붙인다
const withTarget = (a) => (a.source_target_name ? `${a.title} (${a.source_target_name})` : a.title)
// 탐지 위치(발생 서버): 로그를 보낸 수집 대상 이름(예: waf01 (웹 방화벽)). 등록 대상이 없으면 근거 로그의 호스트명
const detectedAt = (a) => a.target_name ?? a.host_name
// 중복 억제 시간 안에 같은 공격이 반복되면 기존 경보의 위협에 이벤트가 붙는다 → '반복 N회 · 마지막 시각'
const timeOnly = (v) => new Date(v).toLocaleTimeString('ko-KR', { hour12: false })

// 경보 행을 펼치면 보이는 위협 상세 (로그 분석 화면과 같은 /analysis/threats/<id> 사용)
function AlertDetail({ a }) {
  const [d, setD] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api(`/analysis/threats/${a.threat_id}?logs=10`).then(setD).catch((e) => setError(e.message))
  }, [a.threat_id])
  if (error) return <p className="error" role="alert">{error}</p>
  if (!d) return <p className="muted" style={{ margin: 0 }}>불러오는 중</p>
  const t = d.threat, ev = d.evidence
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {d.summary?.length > 0 && <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.55 }}>{d.summary.map((s, i) => <li key={i}>{s}</li>)}</ol>}
      <div style={kvGrid}>
        <span className="muted">탐지 규칙</span><span>{t.rule_name ?? '-'}</span>
        <span className="muted">조건</span><span>{ev?.cond ?? (ev?.cond_masked ? '(가림)' : '-')}</span>
        <span className="muted">관측값</span><span className="mono">{ev?.observed ?? (ev?.observed_masked ? '(가림)' : '-')}</span>
        <span className="muted">발생 서버</span><span className="mono">{t.host_name ?? '-'}{t.target_name && <span className="muted"> · 수집 대상 {t.target_name} ({t.target_ip})</span>}</span>
        <span className="muted">출발지 IP</span><span className="mono">{t.source_ip ?? '-'}{a.source_target_name && ` (${a.source_target_name})`}</span>
        <span className="muted">사용자 계정</span><span className="mono">{t.user_masked ? '(가림)' : t.user_account ?? '-'}</span>
        <span className="muted">탐지 시각</span><span className="mono">{formatTime(t.detected_at)}</span>
        <span className="muted">발생 구간</span><span className="mono">{formatTime(d.first_event_time)} ~ {formatTime(d.last_event_time)}</span>
        <span className="muted">이벤트 수</span><span>{t.event_count ?? '-'}건</span>
      </div>
      <pre className="code" style={{ maxHeight: 240, overflow: 'auto' }}>{d.logs?.length
        ? d.logs.map((l) => `${formatTime(l.event_time)}  ${l.raw_message ?? `${l.host_name ?? ''} ${l.event_type_code ?? ''} (원문 숨김)`}`).join('\n')
        : '관련 로그가 없습니다.'}</pre>
    </div>
  )
}

export default function AlertsPage() {
  const [filter, setFilter] = useState('all')          // all | NEW | ACK | RESOLVED | fp
  const [search, setSearch] = useState({ severity: '', from: '', to: '' })   // 검색 버튼으로 적용된 조건
  const [input, setInput] = useState({ severity: '', from: '', to: '' })     // 입력 중인 조건
  const [page, setPage] = useState(0)
  const [size, setSize] = useState(20)
  const [list, setList] = useState({ content: [], total: 0 })
  const [summary, setSummary] = useState(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(null)   // 상세를 펼친 alert_id

  async function load() {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(search)) if (v) q.set(k, v)
    const lq = new URLSearchParams(q)
    if (filter === 'fp') lq.set('is_false_positive', 'true')
    else if (filter !== 'all') lq.set('status', filter)
    lq.set('page', page)
    lq.set('size', size)
    try {
      const [l, s] = await Promise.all([api('/alerts?' + lq), api('/alerts/summary?' + q)])
      setList(l)
      setSummary(s)
      setError('')
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => { load() }, [filter, search, page, size])

  const chips = [
    ['all', '전체', summary?.total],
    ['NEW', '미확인', summary?.new_count],
    ['ACK', '확인', summary?.ack_count],
    ['RESOLVED', '처리 완료', summary?.resolved_count],
    ['fp', '오탐', summary?.false_positive_count],
  ]

  async function advance(a) {
    try {
      await api(`/alerts/${a.alert_id}/status`, { method: 'PATCH', body: JSON.stringify({ status: STATES[a.status].next }) })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  async function toggleFp(a) {
    let comment = null
    if (!a.is_false_positive) {
      comment = prompt(`${a.alert_no} 를 오탐으로 지정합니다. 사유를 입력하세요 (선택).`, '')
      if (comment === null) return   // 취소
    }
    try {
      await api(`/alerts/${a.alert_id}/false-positive`, {
        method: 'PATCH', body: JSON.stringify({ is_false_positive: !a.is_false_positive, comment }),
      })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  function submitSearch(e) {
    e.preventDefault()
    setPage(0)
    setSearch(input)
  }

  const changeInput = (e) => setInput({ ...input, [e.target.name]: e.target.value })
  const paged = serverPaged(page, setPage, size, setSize, list.total)

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>경보 관리</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>탐지 즉시 경보 생성 · 미확인 → 확인 → 처리 완료 · 오탐 지정</div>
      </header>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end', justifyContent: 'space-between' }}>
        <div className="row" role="group" aria-label="상태 필터">
          {chips.map(([key, label, n]) => (
            <button key={key} className={filter === key ? 'chip on' : 'chip'} onClick={() => { setFilter(key); setPage(0) }}>
              {label} <span style={{ fontWeight: 600 }}>{n ?? '-'}</span>
            </button>
          ))}
        </div>
        <form className="row" style={{ alignItems: 'flex-end' }} onSubmit={submitSearch} aria-label="경보 검색">
          <div className="field" style={{ width: 140 }}><label htmlFor="lg">위험 등급</label>
            <select id="lg" name="severity" value={input.severity} onChange={changeInput}>
              <option value="">전체</option>
              {SEVERITIES.map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}
            </select></div>
          <div className="field" style={{ width: 150 }}><label htmlFor="ls">시작일</label><input id="ls" name="from" type="date" value={input.from} onChange={changeInput} /></div>
          <div className="field" style={{ width: 150 }}><label htmlFor="le">종료일</label><input id="le" name="to" type="date" value={input.to} onChange={changeInput} /></div>
          <button type="submit" className="btn pri">검색</button>
        </form>
      </div>

      {error && <p className="error" role="alert">{error}</p>}

      <div className="card" style={{ padding: '8px 0' }}>
        <div className="row" style={{ justifyContent: 'flex-end', padding: '4px 12px 8px' }}><SizeSelect p={paged} /></div>
        <div className="scroll">
          <table>
            <thead><tr><th>경보 ID</th><th>발생 시각</th><th>위험 등급</th><th>탐지 내용</th><th>상태</th><th>오탐</th><th><span className="sr-only">처리</span></th></tr></thead>
            <tbody>
              {list.content.map((a) => {
                const st = STATES[a.status]
                return (
                  <Fragment key={a.alert_id}>
                  <tr className={a.is_false_positive ? 'fp' : undefined}>
                    <td className="mono">{a.alert_no}</td>
                    <td className="mono">{formatTime(a.created_at)}</td>
                    <td><span className={`b ${sev(a.severity).cls}`}>{sev(a.severity).label}</span></td>
                    <td style={{ whiteSpace: 'normal', minWidth: 260 }}>
                      <div>{withTarget(a)}</div>
                      <div className="muted small">{detectedAt(a) && <>탐지: {detectedAt(a)} · </>}규칙: <a href="#rules">{a.rule_name ?? '-'}</a>
                        {a.threat_id != null && <> · 위협: <a href={`#analysis?threat=${a.threat_id}`}>{a.threat_no}</a>
                          {' '}<button type="button" className="btn sm" aria-expanded={open === a.alert_id} onClick={() => setOpen(open === a.alert_id ? null : a.alert_id)}>{open === a.alert_id ? '상세 접기' : '상세 보기'}</button></>}</div>
                      {a.event_count > 1 && <div className="muted small">반복 {a.event_count}회{a.last_event_time && <> · 마지막 {timeOnly(a.last_event_time)}</>}</div>}
                    </td>
                    <td><span className={`b ${st.cls}`}>{st.label}</span></td>
                    <td>{a.is_false_positive && <span className="b info">오탐</span>}</td>
                    <td className="act" style={{ textAlign: 'right' }}>
                      {st.next && <><button className="btn sm" onClick={() => advance(a)}>{st.nextLabel}</button>{' '}</>}
                      <button className="btn sm" onClick={() => toggleFp(a)}>{a.is_false_positive ? '오탐 해제' : '오탐 지정'}</button>
                    </td>
                  </tr>
                  {open === a.alert_id && <tr><td colSpan={7} style={{ whiteSpace: 'normal', background: 'var(--bg-deep)' }}><AlertDetail a={a} /></td></tr>}
                  </Fragment>
                )
              })}
              {!list.content.length && <tr><td colSpan={7} className="muted">조건에 맞는 경보가 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        <PageNumbers p={paged} />
      </div>
    </>
  )
}
