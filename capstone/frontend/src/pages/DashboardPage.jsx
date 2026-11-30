import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'

const PERIODS = [['1h', '1시간'], ['24h', '24시간'], ['7d', '7일']]
const SEVERITIES = [['CRITICAL', 'Critical', 'crit'], ['HIGH', 'High', 'high'], ['MEDIUM', 'Medium', 'med'], ['LOW', 'Low', 'low'], ['INFO', 'Info', 'info']]
const SEV = Object.fromEntries(SEVERITIES.map(([code, label, cls]) => [code, { label, cls }]))
const ALERT_STATES = { NEW: '미확인', ACK: '확인', RESOLVED: '처리 완료' }
const WIDGETS = {
  collect: '로그 수집 현황',
  events: '보안 이벤트',
  trend: '이벤트 추이',
  severity_ratio: '위험 등급 분포',
  attack_types: '공격 유형 TOP 5',
  top_ips: '주요 공격 IP TOP 5',
  recent_threats: '최근 위협 이벤트',
  recent_alerts: '실시간 경보',
}
const DEFAULT_REFRESH = 30

const num = (v) => (v ?? 0).toLocaleString('ko-KR')
const pad = (n) => String(n).padStart(2, '0')
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')
const hm = (v) => { const d = new Date(v); return `${pad(d.getHours())}:${pad(d.getMinutes())}` }
const md = (v) => { const d = new Date(v); return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}` }
const Sev = ({ value }) => <span className={`b ${SEV[value]?.cls ?? 'info'}`}>{SEV[value]?.label ?? value}</span>
const Empty = () => <p className="muted" style={{ margin: 0 }}>데이터가 없습니다</p>
const pct = (v, max) => Math.max(1, Math.round((v / (max || 1)) * 100)) + '%'

const listStyle = { margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 12 }
const rowStyle = { display: 'flex', justifyContent: 'space-between', gap: 12, fontSize: 13 }
const rankStyle = { display: 'inline-block', width: 20 }

// 화면 낭독기용 수치 표 (차트는 aria-hidden)
function SrTable({ caption, rows }) {
  return (
    <table className="sr-only">
      <caption>{caption}</caption>
      <thead><tr><th>구간</th><th>건수</th></tr></thead>
      <tbody>{rows.map(([k, v], i) => <tr key={i}><td>{k}</td><td>{v}</td></tr>)}</tbody>
    </table>
  )
}

// 막대 추이 (SVG). 툴팁은 <title>
function TrendBars({ points, fmt, caption }) {
  if (!points?.some((p) => p.count)) return <Empty />
  const max = Math.max(...points.map((p) => p.count))
  const step = Math.ceil(points.length / 8)
  return (
    <>
      <svg viewBox={`0 0 ${points.length * 10} 160`} preserveAspectRatio="none" width="100%" height="180"
           aria-hidden="true" style={{ display: 'block', borderBottom: '1px solid var(--line-2)' }}>
        {points.map((p, i) => {
          const h = (p.count / max) * 156
          return <rect key={i} x={i * 10 + 1.5} width={7} y={160 - h} height={h} style={{ fill: 'var(--chart)' }}><title>{`${fmt(p.t)} · ${num(p.count)}건`}</title></rect>
        })}
      </svg>
      <div style={{ display: 'flex', marginTop: 6 }} aria-hidden="true">
        {points.map((p, i) => (
          <div key={i} className="muted" style={{ flex: '1 1 0', minWidth: 0, textAlign: 'center', fontSize: 11, overflow: 'visible', whiteSpace: 'nowrap' }}>
            {i % step === 0 ? fmt(p.t) : ''}
          </div>
        ))}
      </div>
      <SrTable caption={caption} rows={points.map((p) => [fmt(p.t), p.count])} />
    </>
  )
}

// 가로 막대 목록 (TOP 5 · 수집 대상). 수치가 글자로 보이므로 별도 표 불필요
function HBars({ rows, mono, ranked }) {
  if (!rows?.length) return <Empty />
  const max = Math.max(...rows.map((r) => r.count))
  return (
    <ol style={listStyle}>
      {rows.map((r, i) => (
        <li key={i} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <div style={rowStyle}>
            <span>{ranked && <span className="muted" style={rankStyle}>{i + 1}</span>}<span className={mono ? 'mono' : undefined}>{r.label}</span></span>
            <span style={{ fontWeight: 600 }}>{num(r.count)}</span>
          </div>
          <div className="meter" style={{ height: 6, borderRadius: 3 }}><div style={{ background: 'var(--chart)', width: pct(r.count, max), height: '100%' }} /></div>
        </li>
      ))}
    </ol>
  )
}

export default function DashboardPage() {
  const [prefs, setPrefs] = useState(null)
  const [period, setPeriod] = useState(null)   // 저장된 기본 기간을 받은 뒤 정해진다
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [trendMode, setTrendMode] = useState('hour')
  const [panel, setPanel] = useState(null)     // 위젯 표시 설정 편집본 {widgets, period}
  const [panelError, setPanelError] = useState('')
  const seq = useRef(0)                        // 늦게 온 응답 버리기

  useEffect(() => {
    api('/dashboard/preferences')
      .then((p) => { setPrefs(p); setPeriod(p.period ?? '24h') })
      .catch((e) => { setPanelError(e.message); setPeriod('24h') })
  }, [])

  function load(background = true) {
    if (!period) return
    const n = ++seq.current
    api('/dashboard?period=' + period, { background })
      .then((d) => { if (n === seq.current) { setData(d); setError('') } })
      .catch((e) => { if (n === seq.current) setError(e.message) })
  }

  const refreshSec = data?.refresh_sec || DEFAULT_REFRESH
  useEffect(() => {
    if (!period) return
    load()
    // 화면이 가려져 있으면 쉬고, 다시 보이면 바로 갱신
    const timer = setInterval(() => { if (!document.hidden) load() }, refreshSec * 1000)
    const onVisible = () => { if (!document.hidden) load() }
    document.addEventListener('visibilitychange', onVisible)
    return () => { clearInterval(timer); document.removeEventListener('visibilitychange', onVisible) }
  }, [period, refreshSec])

  const shown = (key) => prefs?.widgets?.[key] !== false
  const widgetKeys = prefs?.widget_keys ?? Object.keys(WIDGETS)

  async function savePanel(e) {
    e.preventDefault()
    setPanelError('')
    try {
      await api('/dashboard/preferences', { method: 'PUT', body: panel })
      setPrefs({ ...prefs, ...panel })
      setPanel(null)
    } catch (err) {
      setPanelError(err.message)
    }
  }

  const d = data
  const sev = d?.events?.by_severity ?? {}
  const sevTotal = SEVERITIES.reduce((s, [c]) => s + (sev[c] ?? 0), 0)
  const sevMax = Math.max(0, ...SEVERITIES.map(([c]) => sev[c] ?? 0))
  const daily = period === '7d' && trendMode === 'day' && d?.trend_daily
  const trendFmt = daily ? md : d?.trend?.unit === '1h' && period === '7d' ? (t) => `${md(t)} ${pad(new Date(t).getHours())}시` : hm

  const stats = [
    shown('collect') && { label: '전체 로그 수집 건수', value: num(d?.collect?.total), sub: `수집 대상 ${d?.collect?.by_target?.length ?? 0}개` },
    shown('events') && { label: '보안 이벤트', value: num(d?.events?.total), sub: '정규화 이벤트 기준' },
    { label: '미확인 경보', value: <a href="#alerts" style={{ color: 'inherit' }} aria-label={`미확인 경보 ${num(d?.alerts?.new_count)}건, 경보 관리로 이동`}>{num(d?.alerts?.new_count)}</a>,
      sub: <a href="#alerts">경보 관리로 이동</a>, color: '#FF8A8A' },
    shown('events') && { label: 'Critical · High 이벤트', value: num((sev.CRITICAL ?? 0) + (sev.HIGH ?? 0)), sub: `Critical ${num(sev.CRITICAL)} · High ${num(sev.HIGH)}` },
  ].filter(Boolean)

  return (
    <>
      <header className="page-header">
        <div>
          <h1>대시보드</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>
            마지막 갱신 {formatTime(d?.generated_at)} · {d ? `${formatTime(d.from)} ~ ${formatTime(d.to)}` : '선택한 기간 기준으로 모든 위젯 갱신'}
          </div>
        </div>
        <div className="row" style={{ alignItems: 'center' }}>
          <div className="seg" role="group" aria-label="조회 기간">
            {PERIODS.map(([k, l]) => (
              <button key={k} type="button" className={period === k ? 'on' : ''} aria-pressed={period === k} onClick={() => setPeriod(k)}>{l}</button>
            ))}
          </div>
          <button type="button" className="btn" onClick={() => load(false)}>지금 갱신</button>
          <button type="button" className="btn" aria-expanded={panel != null} aria-controls="widget-panel"
                  onClick={() => { setPanelError(''); setPanel(panel ? null : { widgets: { ...prefs?.widgets }, period: prefs?.period ?? period ?? '24h' }) }}>
            위젯 표시 설정</button>
        </div>
      </header>

      {panel && (
        <form id="widget-panel" className="card stack" style={{ gap: 12 }} aria-label="위젯 표시 설정" onSubmit={savePanel}>
          <h2>위젯 표시 설정</h2>
          <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
            <legend className="muted small" style={{ marginBottom: 8 }}>표시할 위젯</legend>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 8 }}>
              {widgetKeys.map((k) => (
                <label key={k} className="check">
                  <input type="checkbox" checked={panel.widgets[k] !== false}
                         onChange={(e) => setPanel({ ...panel, widgets: { ...panel.widgets, [k]: e.target.checked } })} />
                  {WIDGETS[k] ?? k}
                </label>
              ))}
            </div>
          </fieldset>
          <div className="field" style={{ width: 160 }}><label htmlFor="dp">기본 조회 기간</label>
            <select id="dp" value={panel.period} onChange={(e) => setPanel({ ...panel, period: e.target.value })}>
              {PERIODS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select></div>
          {panelError && <p className="error" role="alert">{panelError}</p>}
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn" onClick={() => setPanel(null)}>닫기</button>
            <button type="submit" className="btn pri">저장</button>
          </div>
        </form>
      )}
      {!panel && panelError && <p className="error" role="alert">위젯 설정을 불러오지 못했습니다: {panelError}</p>}
      {error && <p className="error" role="alert">{error}</p>}

      <section aria-label="요약 지표" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16 }}>
        {stats.map((s) => (
          <div key={s.label} className="card">
            <div className="muted" style={{ fontSize: 13 }}>{s.label}</div>
            <div style={{ fontSize: 30, fontWeight: 700, marginTop: 8, color: s.color }}>{d ? s.value : '-'}</div>
            <div className="muted small" style={{ marginTop: 4 }}>{s.sub}</div>
          </div>
        ))}
      </section>

      {d && <>
        <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: 16 }}>
          {shown('trend') && (
            <div className="card">
              <div className="card-head" style={{ marginBottom: 16 }}>
                <h2>이벤트 추이 <span className="muted small">({daily ? '일별' : d.trend?.unit === '5m' ? '5분 단위' : '시간별'})</span></h2>
                {period === '7d' && d.trend_daily && (
                  <div className="seg sm" role="group" aria-label="추이 단위">
                    <button type="button" className={daily ? '' : 'on'} aria-pressed={!daily} onClick={() => setTrendMode('hour')}>시간별</button>
                    <button type="button" className={daily ? 'on' : ''} aria-pressed={!!daily} onClick={() => setTrendMode('day')}>일별</button>
                  </div>
                )}
              </div>
              <TrendBars points={daily ? d.trend_daily : d.trend?.points} fmt={trendFmt} caption="이벤트 추이 건수" />
            </div>
          )}
          {shown('severity_ratio') && (
            <div className="card">
              <h2>위험 등급 분포</h2>
              {!sevTotal ? <Empty /> : <>
                <div className="meter" style={{ display: 'flex', height: 14, marginBottom: 16 }} aria-hidden="true">
                  {SEVERITIES.map(([c, label, cls]) => sev[c] > 0 && (
                    <div key={c} className={`f-${cls}`} style={{ width: (sev[c] / sevTotal) * 100 + '%' }} title={`${label} ${num(sev[c])}건`} />
                  ))}
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  {SEVERITIES.map(([c, label, cls]) => (
                    <div key={c} style={{ display: 'grid', gridTemplateColumns: '76px minmax(0, 1fr) 96px', alignItems: 'center', gap: 12 }}>
                      <span className={`b ${cls}`} style={{ justifySelf: 'start' }}>{label}</span>
                      <div className="meter" aria-hidden="true"><div className={`f-${cls}`} style={{ width: pct(sev[c] ?? 0, sevMax), height: '100%' }} /></div>
                      <span style={{ textAlign: 'right', fontSize: 13 }}>{num(sev[c])} <span className="muted">{(((sev[c] ?? 0) / sevTotal) * 100).toFixed(1)}%</span></span>
                    </div>
                  ))}
                </div>
              </>}
            </div>
          )}
        </section>

        <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>
          {shown('attack_types') && (
            <div className="card"><h2>공격 유형 TOP 5</h2>
              <HBars ranked rows={d.attack_types?.map((t) => ({ label: t.name ?? t.attack_type, count: t.count }))} /></div>
          )}
          {shown('top_ips') && (
            <div className="card"><h2>주요 공격 IP TOP 5</h2>
              <HBars ranked mono rows={d.top_ips?.map((ip) => ({ label: ip.source_ip, count: ip.count }))} /></div>
          )}
          {shown('collect') && (
            <div className="card"><h2>수집 대상별 로그 건수</h2>
              <HBars rows={d.collect?.by_target?.map((t) => ({ label: t.name, count: t.count }))} /></div>
          )}
        </section>

        <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: 16 }}>
          {shown('recent_threats') && (
            <div className="card">
              <div className="card-head"><h2>최근 위협 이벤트</h2><a href="#analysis" style={{ fontSize: 13 }}>전체 보기</a></div>
              {!d.recent_threats?.length ? <Empty /> : (
                <div className="scroll">
                  <table>
                    <thead><tr><th>탐지 시각</th><th>탐지 규칙</th><th>출발지 IP</th><th>계정</th><th>위험 등급</th></tr></thead>
                    <tbody>
                      {d.recent_threats.map((e) => (
                        <tr key={e.threat_id} style={{ cursor: 'pointer' }} onClick={() => { location.hash = `analysis?threat=${e.threat_id}` }}>
                          <td className="mono">{formatTime(e.detected_at)}</td>
                          <td><a href={`#analysis?threat=${e.threat_id}`}>{e.rule_name ?? e.threat_no}</a></td>
                          <td className="mono">{e.source_ip ?? '-'}</td>
                          <td>{e.user_masked ? <span className="muted">(숨김)</span> : e.user_account ?? '-'}</td>
                          <td><Sev value={e.severity} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
          {shown('recent_alerts') && (
            <div className="card">
              <div className="card-head"><h2>실시간 경보</h2><a href="#alerts" style={{ fontSize: 13 }}>미확인 {num(d.alerts?.new_count)}건</a></div>
              {!d.recent_alerts?.length ? <Empty /> : (
                <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column' }}>
                  {d.recent_alerts.map((a) => (
                    <li key={a.alert_id} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0', borderBottom: '1px solid var(--line)' }}>
                      <Sev value={a.severity} />
                      <div style={{ flex: '1 1 auto', minWidth: 0 }}>
                        <a href="#alerts" style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'inherit' }}>{a.title}</a>
                        <div className="muted mono small">{a.alert_no} · {formatTime(a.created_at)}</div>
                      </div>
                      <span className="muted small">{ALERT_STATES[a.status] ?? a.status}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      </>}
    </>
  )
}
