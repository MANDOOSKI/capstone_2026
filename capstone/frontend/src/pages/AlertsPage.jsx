import { useEffect, useState } from 'react'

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
const PAGE_SIZE = 50

const sev = (code) => SEVERITIES.find((s) => s.code === code) ?? { label: code, cls: 'info' }
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')

async function api(path, options = {}) {
  const res = await fetch('/api' + path, { ...options, headers: { 'Content-Type': 'application/json' } })
  if (res.status === 204) return null
  const data = await res.json()
  if (!res.ok) throw new Error(data.error ?? '요청에 실패했습니다')
  return data
}

export default function AlertsPage() {
  const [filter, setFilter] = useState('all')          // all | NEW | ACK | RESOLVED | fp
  const [search, setSearch] = useState({ severity: '', from: '', to: '' })   // 검색 버튼으로 적용된 조건
  const [input, setInput] = useState({ severity: '', from: '', to: '' })     // 입력 중인 조건
  const [page, setPage] = useState(0)
  const [list, setList] = useState({ content: [], total: 0 })
  const [summary, setSummary] = useState(null)
  const [error, setError] = useState('')

  async function load() {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(search)) if (v) q.set(k, v)
    const lq = new URLSearchParams(q)
    if (filter === 'fp') lq.set('is_false_positive', 'true')
    else if (filter !== 'all') lq.set('status', filter)
    lq.set('page', page)
    lq.set('size', PAGE_SIZE)
    try {
      const [l, s] = await Promise.all([api('/alerts?' + lq), api('/alerts/summary?' + q)])
      setList(l)
      setSummary(s)
      setError('')
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => { load() }, [filter, search, page])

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
  const lastPage = Math.max(Math.ceil(list.total / PAGE_SIZE) - 1, 0)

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
        <div className="scroll">
          <table>
            <thead><tr><th>경보 ID</th><th>발생 시각</th><th>위험 등급</th><th>탐지 내용</th><th>상태</th><th>오탐</th><th><span className="sr-only">처리</span></th></tr></thead>
            <tbody>
              {list.content.map((a) => {
                const st = STATES[a.status]
                return (
                  <tr key={a.alert_id} className={a.is_false_positive ? 'fp' : undefined}>
                    <td className="mono">{a.alert_no}</td>
                    <td className="mono">{formatTime(a.created_at)}</td>
                    <td><span className={`b ${sev(a.severity).cls}`}>{sev(a.severity).label}</span></td>
                    <td style={{ whiteSpace: 'normal', minWidth: 260 }}>
                      <div>{a.title}</div>
                      <div className="muted small">규칙: <a href="#rules">{a.rule_name ?? '-'}</a></div>
                    </td>
                    <td><span className={`b ${st.cls}`}>{st.label}</span></td>
                    <td>{a.is_false_positive && <span className="b info">오탐</span>}</td>
                    <td style={{ textAlign: 'right' }}>
                      {st.next && <><button className="btn sm" onClick={() => advance(a)}>{st.nextLabel}</button>{' '}</>}
                      <button className="btn sm" onClick={() => toggleFp(a)}>{a.is_false_positive ? '오탐 해제' : '오탐 지정'}</button>
                    </td>
                  </tr>
                )
              })}
              {!list.content.length && <tr><td colSpan={7} className="muted">조건에 맞는 경보가 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        {list.total > PAGE_SIZE && (
          <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
            <span className="muted small">{page + 1} / {lastPage + 1} 페이지 · 총 {list.total}건</span>
            <button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
            <button className="btn sm" disabled={page >= lastPage} onClick={() => setPage(page + 1)}>다음</button>
          </div>
        )}
      </div>
    </>
  )
}
