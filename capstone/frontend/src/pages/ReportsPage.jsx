import { useEffect, useRef, useState } from 'react'
import { api, download } from '../api.js'

const PAGE_SIZE = 20
const DEBOUNCE_MS = 300
// KST 오늘 기준 날짜 (YYYY-MM-DD)
const kstNow = () => new Date(Date.now() + 9 * 3600e3)
const kstDate = (daysAgo = 0) => new Date(kstNow() - daysAgo * 86400e3).toISOString().slice(0, 10)
const lastMonth = () => { const d = kstNow(); d.setUTCDate(0); return d.toISOString().slice(0, 10) }   // 지난달 말일
const PERIODS = [['DAILY', '일간', () => kstDate(1)], ['WEEKLY', '주간', () => kstDate(7)], ['MONTHLY', '월간', lastMonth]]
const ITEMS = [
  ['EVENT_STATS', '기간별 보안 이벤트 통계', '보안 현황'],
  ['TARGET_LOG_STATS', '수집 대상별 로그 통계', '보안 현황'],
  ['SEVERITY_THREATS', '등급별 위협 발생 현황', '위협 분석'],
  ['ATTACK_TYPES', '공격 유형별 발생 통계', '위협 분석'],
  ['TOP_IPS', '공격 빈도 상위 IP 분석', '위협 분석'],
]
const SEVERITIES = [['CRITICAL', 'Critical', 'crit'], ['HIGH', 'High', 'high'], ['MEDIUM', 'Medium', 'med'], ['LOW', 'Low', 'low'], ['INFO', 'Info', 'info']]
const PERIOD_LABEL = Object.fromEntries(PERIODS.map(([k, l]) => [k, l]))

const num = (v) => (v ?? 0).toLocaleString('ko-KR')
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
// 시리즈 t: 날짜(YYYY-MM-DD)면 MM-DD, 일시면 HH시
const tLabel = (t) => (String(t).length > 10 ? String(new Date(t).getHours()).padStart(2, '0') + '시' : String(t).slice(5))

// 미리보기 종이 색은 테마 변수 (index.css --paper-*)
const ink = 'var(--paper-ink)'
const sub = { fontSize: 12, color: 'var(--paper-sub)' }
const paperTd = { color: ink, borderBottom: '1px solid var(--paper-line)', padding: '6px 0' }
const BAR = 'var(--chart)'

// 미리보기 표 + 막대 (수치가 글자로 보인다)
function PaperTable({ title, rows, mono }) {
  const max = Math.max(1, ...rows.map((r) => r[1]))
  return (
    <div>
      <div style={{ fontWeight: 600, marginBottom: 8 }}>{title}</div>
      {!rows.length ? <div style={sub}>데이터가 없습니다</div> : (
        <table style={{ fontSize: 13 }}>
          <tbody>
            {rows.map(([name, n], i) => (
              <tr key={i}>
                <td style={paperTd} className={mono ? 'mono' : undefined}>{name}</td>
                <td style={{ ...paperTd, width: '35%' }} aria-hidden="true">
                  <div style={{ height: 6, background: 'var(--paper-track)', borderRadius: 3 }}><div style={{ height: '100%', width: (n / max) * 100 + '%', background: BAR, borderRadius: 3 }} /></div>
                </td>
                <td style={{ ...paperTd, textAlign: 'right', width: 80 }}>{num(n)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

function Series({ points }) {
  if (!points?.some((p) => p.count)) return <div style={sub}>데이터가 없습니다</div>
  const max = Math.max(...points.map((p) => p.count))
  const step = Math.ceil(points.length / 8)
  return (
    <>
      <svg viewBox={`0 0 ${points.length * 10} 100`} preserveAspectRatio="none" width="100%" height="110" aria-hidden="true"
           style={{ display: 'block', borderBottom: '1px solid var(--paper-axis)' }}>
        {points.map((p, i) => {
          const h = (p.count / max) * 96
          return <rect key={i} x={i * 10 + 1.5} width={7} y={100 - h} height={h} style={{ fill: BAR }}><title>{`${tLabel(p.t)} · ${num(p.count)}건`}</title></rect>
        })}
      </svg>
      <div style={{ display: 'flex', marginTop: 4 }} aria-hidden="true">
        {points.map((p, i) => <div key={i} style={{ ...sub, flex: '1 1 0', minWidth: 0, textAlign: 'center', fontSize: 10, whiteSpace: 'nowrap' }}>{i % step === 0 ? tLabel(p.t) : ''}</div>)}
      </div>
      <table className="sr-only">
        <caption>기간별 보안 이벤트 건수</caption>
        <tbody>{points.map((p, i) => <tr key={i}><td>{tLabel(p.t)}</td><td>{p.count}</td></tr>)}</tbody>
      </table>
    </>
  )
}

function Reports() {
  const [periodType, setPeriodType] = useState('WEEKLY')
  const [date, setDate] = useState(() => PERIODS[1][2]())
  const [items, setItems] = useState(ITEMS.map(([k]) => k))
  const [preview, setPreview] = useState(null)
  const [previewError, setPreviewError] = useState('')
  const [busy, setBusy] = useState(false)
  const [genError, setGenError] = useState('')
  const [hist, setHist] = useState({ content: [], total: 0 })
  const [page, setPage] = useState(0)
  const [histError, setHistError] = useState('')
  const [tick, setTick] = useState(0)
  const seq = useRef(0)
  const today = kstDate()

  // 조건이 바뀌면 잠시 뒤 미리보기 (늦게 온 응답은 버림)
  useEffect(() => {
    if (!items.length || !date) return
    const n = ++seq.current
    const timer = setTimeout(() => {
      const q = new URLSearchParams({ period_type: periodType, date, items: items.join(',') })
      api('/reports/preview?' + q)
        .then((p) => { if (n === seq.current) { setPreview(p); setPreviewError('') } })
        .catch((e) => { if (n === seq.current) setPreviewError(e.message) })
    }, DEBOUNCE_MS)
    return () => clearTimeout(timer)
  }, [periodType, date, items])

  useEffect(() => {
    api(`/reports?page=${page}&size=${PAGE_SIZE}`)
      .then((h) => { setHist(h); setHistError('') })
      .catch((e) => setHistError(e.message))
  }, [page, tick])

  function choosePeriod(k) {
    setPeriodType(k)
    setDate(PERIODS.find((p) => p[0] === k)[2]())
  }
  const toggleItem = (k) => setItems(items.includes(k) ? items.filter((x) => x !== k) : ITEMS.map(([c]) => c).filter((c) => c === k || items.includes(c)))

  async function generate(format) {
    if (!items.length) return setGenError('포함할 항목을 하나 이상 고르세요.')
    setBusy(true)
    setGenError('')
    try {
      await download('/reports', { method: 'POST', body: { period_type: periodType, date, items, format } })
      setPage(0)
      setTick((t) => t + 1)
    } catch (e) {
      setGenError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function downloadOne(r) {
    setHistError('')
    try { await download(`/reports/${r.report_id}/download`) } catch (e) { setHistError(e.message) }
  }

  const s = preview?.sections ?? {}
  const ev = s.EVENT_STATS
  const lastPage = Math.max(Math.ceil(hist.total / PAGE_SIZE) - 1, 0)
  const groups = [...new Set(ITEMS.map((i) => i[2]))]

  return (
    <>
      <div className="split">
        <form className="card stack" style={{ flex: '1 1 420px', gap: 16 }} aria-label="보고서 생성" onSubmit={(e) => e.preventDefault()}>
          <h2>보고서 생성</h2>
          <div className="field"><span style={{ fontSize: 13, color: 'var(--text-2)' }}>기간 단위</span>
            <div className="seg" role="group" aria-label="기간 단위">
              {PERIODS.map(([k, l]) => (
                <button key={k} type="button" className={periodType === k ? 'on' : ''} aria-pressed={periodType === k} onClick={() => choosePeriod(k)}>{l}</button>
              ))}
            </div>
          </div>
          <div className="field"><label htmlFor="rd">기준일 (해당 {PERIOD_LABEL[periodType].slice(0, 1)}의 아무 날짜)</label>
            <input id="rd" type="date" required max={today} value={date} onChange={(e) => setDate(e.target.value)} /></div>
          {groups.map((g) => (
            <fieldset key={g}>
              <legend>{g}</legend>
              {ITEMS.filter((i) => i[2] === g).map(([k, name]) => (
                <label key={k} className="check"><input type="checkbox" checked={items.includes(k)} onChange={() => toggleItem(k)} /> {name}</label>
              ))}
            </fieldset>
          ))}
          {!items.length && <p className="error" role="alert">포함할 항목을 하나 이상 고르세요.</p>}
          {genError && <p className="error" role="alert">{genError}</p>}
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn" disabled={busy || !items.length} onClick={() => generate('CSV')}>CSV 생성</button>
            <button type="button" className="btn pri" disabled={busy || !items.length} onClick={() => generate('PDF')}>{busy ? '생성 중' : 'PDF 생성'}</button>
          </div>
        </form>

        <div className="card stack" style={{ flex: '999 1 520px', gap: 16 }} aria-live="polite">
          <div className="card-head" style={{ marginBottom: 0 }}><h2>미리보기</h2><span className="muted" style={{ fontSize: 13 }}>{preview?.title ?? ''}</span></div>
          {previewError && <p className="error" role="alert">{previewError}</p>}
          {!preview ? <p className="muted">{items.length ? '불러오는 중' : '항목을 고르면 미리보기가 나옵니다.'}</p> : (
            <div style={{ background: 'var(--paper)', border: '1px solid var(--line-2)', color: ink, borderRadius: 8, padding: '28px 32px', display: 'flex', flexDirection: 'column', gap: 18 }}>
              <div style={{ borderBottom: `2px solid ${ink}`, paddingBottom: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: 8 }}>
                <div><div style={sub}>경보기 SIEM</div><div style={{ fontSize: 20, fontWeight: 700 }}>{preview.title}</div></div>
                <div style={sub}>
                  <span className="mono">{preview.start_date} ~ {preview.end_date}</span>
                  {preview.in_progress && <span style={{ marginLeft: 8, fontWeight: 600, color: 'var(--paper-warn)' }}>진행 중</span>}
                  <div>생성 {formatTime(preview.generated_at)}</div>
                </div>
              </div>
              {ev && <>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(110px, 1fr))', gap: 12 }}>
                  <div><div style={sub}>보안 이벤트</div><div style={{ fontSize: 20, fontWeight: 700 }}>{num(ev.total)}</div></div>
                  {SEVERITIES.map(([c, l]) => (
                    <div key={c}><div style={sub}>{l}</div><div style={{ fontSize: 20, fontWeight: 700, color: c === 'CRITICAL' ? 'var(--paper-crit)' : undefined }}>{num(ev.by_severity?.[c])}</div></div>
                  ))}
                </div>
                <div><div style={{ fontWeight: 600, marginBottom: 8 }}>기간별 보안 이벤트 통계</div><Series points={ev.series} /></div>
              </>}
              {s.TARGET_LOG_STATS && <PaperTable title="수집 대상별 로그 통계" rows={s.TARGET_LOG_STATS.map((t) => [t.name, t.count])} />}
              {s.SEVERITY_THREATS && <PaperTable title="등급별 위협 발생 현황" rows={SEVERITIES.map(([c, l]) => [l, s.SEVERITY_THREATS[c] ?? 0])} />}
              {s.ATTACK_TYPES && <PaperTable title="공격 유형별 발생 통계" rows={s.ATTACK_TYPES.map((t) => [t.name ?? t.attack_type, t.count])} />}
              {s.TOP_IPS && <PaperTable title="공격 빈도 상위 IP 분석" mono rows={s.TOP_IPS.map((t) => [t.source_ip, t.count])} />}
            </div>
          )}
        </div>
      </div>

      <div className="card" style={{ padding: '20px 0 8px' }}>
        <h2 style={{ padding: '0 20px' }}>보고서 이력</h2>
        {histError && <p className="error" role="alert" style={{ padding: '0 20px' }}>{histError}</p>}
        <div className="scroll">
          <table>
            <thead><tr><th>생성 일시</th><th>보고서</th><th>기간</th><th>형식</th><th>생성자</th><th><span className="sr-only">다운로드</span></th></tr></thead>
            <tbody>
              {hist.content.map((h) => (
                <tr key={h.report_id}>
                  <td className="mono">{formatTime(h.created_at)}</td>
                  <td>{h.title}</td>
                  <td className="mono">{h.start_date} ~ {h.end_date}</td>
                  <td><span className="b info">{h.file_format}</span></td>
                  <td>{h.created_by ?? '-'}</td>
                  <td style={{ textAlign: 'right' }}>
                    {h.status === 'FAIL' ? <span className="b crit">생성 실패</span>
                      : <button type="button" className="btn sm" onClick={() => downloadOne(h)} aria-label={`${h.title} ${h.file_format} 다운로드`}>다운로드</button>}
                  </td>
                </tr>
              ))}
              {!hist.content.length && <tr><td colSpan={6} className="muted">생성한 보고서가 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        {hist.total > PAGE_SIZE && (
          <div className="row" style={{ justifyContent: 'flex-end', alignItems: 'center', padding: '12px 12px 4px' }}>
            <span className="muted small">{page + 1} / {lastPage + 1} 페이지 · 총 {hist.total}건</span>
            <button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
            <button className="btn sm" disabled={page >= lastPage} onClick={() => setPage(page + 1)}>다음</button>
          </div>
        )}
      </div>
    </>
  )
}

export default function ReportsPage({ me }) {
  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>보고서</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>보안 현황 · 위협 분석 보고서 생성 및 이력</div>
      </header>
      {/* VIEWER 는 모든 보고서 API 가 403 → 안내만 */}
      {!me ? <p className="muted">확인 중</p>
        : me.role === 'VIEWER' ? <div className="card"><p className="muted" style={{ margin: 0 }}>보고서는 분석가 이상만 사용할 수 있습니다</p></div>
          : <Reports />}
    </>
  )
}
