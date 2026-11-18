import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const HOURLY = [42, 38, 31, 27, 24, 22, 30, 58, 96, 120, 134, 128, 110, 142, 151, 138, 129, 117, 98, 84, 76, 69, 55, 48]
const DAILY = [1840, 2210, 1975, 2630, 2480, 1520, 2914]
const DAYS = ['10-14', '10-15', '10-16', '10-17', '10-18', '10-19', '10-20']
const GRADES = [['Critical', 'crit', 3], ['High', 'high', 41], ['Medium', 'med', 188], ['Low', 'low', 902], ['Info', 'info', 1780]]
const TYPES = [
  { rank: 1, name: 'SSH 로그인 실패 · 반복 인증 시도', count: 412 },
  { rank: 2, name: '운영 시간 외 로그인', count: 57 },
  { rank: 3, name: '관리자 권한 상승(sudo)', count: 33 },
  { rank: 4, name: '계정 생성 · 삭제 · 권한 변경', count: 12 },
  { rank: 5, name: '감사 서비스 중지', count: 2 },
]
const IPS = [
  { rank: 1, addr: '203.0.113.47', count: 318 },
  { rank: 2, addr: '198.51.100.12', count: 96 },
  { rank: 3, addr: '203.0.113.201', count: 41 },
  { rank: 4, addr: '192.0.2.88', count: 19 },
  { rank: 5, addr: '198.51.100.230', count: 8 },
]
const SOURCES = [
  { name: 'web-01 (인증)', count: '48,210', w: 100 },
  { name: 'db-01 (시스템)', count: '31,904', w: 66 },
  { name: 'fw-edge (네트워크)', count: '27,550', w: 57 },
  { name: 'was-02 (웹)', count: '14,320', w: 30 },
  { name: 'bastion (인증)', count: '6,446', w: 13 },
]
const THREATS = [
  { time: '14:31:02', rule: 'SSH 반복 인증 실패', ip: '203.0.113.47', user: 'root', grade: 'Critical', cls: 'crit' },
  { time: '14:12:45', rule: '관리자 권한 상승(sudo)', ip: '192.0.2.88', user: 'deploy', grade: 'High', cls: 'high' },
  { time: '13:58:10', rule: '운영 시간 외 로그인', ip: '198.51.100.12', user: 'kim', grade: 'Medium', cls: 'med' },
  { time: '13:40:33', rule: '계정 생성', ip: '192.0.2.88', user: 'deploy', grade: 'High', cls: 'high' },
  { time: '13:02:19', rule: 'SSH 반복 인증 실패', ip: '203.0.113.201', user: 'admin', grade: 'Low', cls: 'low' },
]
const ALERTS = [
  { title: 'SSH 반복 인증 실패 — 203.0.113.47', time: '14:31:02', grade: 'Critical', cls: 'crit', state: '미확인' },
  { title: '관리자 권한 상승(sudo) — deploy', time: '14:12:45', grade: 'High', cls: 'high', state: '미확인' },
  { title: '감사 서비스 중지 — db-01', time: '13:47:20', grade: 'Critical', cls: 'crit', state: '확인' },
  { title: '계정 생성 — deploy', time: '13:40:33', grade: 'High', cls: 'high', state: '미확인' },
  { title: '운영 시간 외 로그인 — kim', time: '13:58:10', grade: 'Medium', cls: 'med', state: '처리 완료' },
]

const total = GRADES.reduce((s, g) => s + g[2], 0)
const gmax = Math.max(...GRADES.map((g) => g[2]))

const STATS = [
  { label: '전체 로그 수집 건수', value: '128,430', sub: '수집 대상 6개' },
  { label: '보안 이벤트', value: '2,914', sub: '정규화 이벤트 기준' },
  { label: '미확인 경보', value: '7', sub: <a href="#alerts">경보 관리로 이동</a>, color: '#FF8A8A' },
  { label: 'Critical 이벤트', value: '3', sub: 'High 41건' },
]

const listStyle = { margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 12 }
const rowStyle = { display: 'flex', justifyContent: 'space-between', gap: 12 }
const rankStyle = { display: 'inline-block', width: 20 }

export default function DashboardPage() {
  const [period, setPeriod] = useState('24h')
  const [trend, setTrend] = useState('hour')

  const isHour = trend === 'hour'
  const vals = isHour ? HOURLY : DAILY
  const max = Math.max(...vals)
  const bars = vals.map((v, i) => ({
    h: Math.round((v / max) * 160),
    title: (isHour ? i + '시' : DAYS[i]) + ' · ' + v + '건',
    label: isHour ? (i % 3 === 0 ? String(i) : '') : DAYS[i],
  }))

  return (
    <>
      <header className="page-header">
        <div>
          <h1>대시보드</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>마지막 갱신 2026-10-20 14:32 · 선택한 기간 기준으로 모든 위젯 갱신</div>
        </div>
        <div className="row" style={{ alignItems: 'center' }}>
          <div className="seg" role="group" aria-label="조회 기간">
            {[['1h', '1시간'], ['24h', '24시간'], ['7d', '7일']].map(([k, l]) => (
              <button key={k} className={period === k ? 'on' : ''} onClick={() => setPeriod(k)}>{l}</button>
            ))}
          </div>
          <button className="btn">위젯 표시 설정</button>
        </div>
      </header>

      <section aria-label="요약 지표" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16 }}>
        {STATS.map((s) => (
          <div key={s.label} className="card">
            <div className="muted" style={{ fontSize: 13 }}>{s.label}</div>
            <div style={{ fontSize: 30, fontWeight: 700, marginTop: 8, color: s.color }}>{s.value}</div>
            <div className="muted small" style={{ marginTop: 4 }}>{s.sub}</div>
          </div>
        ))}
      </section>

      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: 16 }}>
        <div className="card">
          <div className="card-head" style={{ marginBottom: 16 }}>
            <h2>이벤트 추이</h2>
            <div className="seg" role="group" aria-label="추이 단위">
              <button className={isHour ? 'on' : ''} onClick={() => setTrend('hour')}>시간별</button>
              <button className={isHour ? '' : 'on'} onClick={() => setTrend('day')}>일별</button>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'flex-end', gap: 4, height: 180, borderBottom: '1px solid #263040' }}>
            {bars.map((b, i) => (
              <div key={i} style={{ flex: '1 1 0', minWidth: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'flex-end', height: '100%' }}>
                <div title={b.title} style={{ width: '100%', maxWidth: 28, background: '#4C9AFF', borderRadius: '3px 3px 0 0', height: b.h }} />
              </div>
            ))}
          </div>
          <div style={{ display: 'flex', gap: 4, marginTop: 6 }}>
            {bars.map((b, i) => (
              <div key={i} className="muted" style={{ flex: '1 1 0', minWidth: 0, textAlign: 'center', fontSize: 11 }}>{b.label}</div>
            ))}
          </div>
        </div>
        <div className="card">
          <h2>위험 등급 분포</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {GRADES.map(([name, cls, count]) => (
              <div key={name} style={{ display: 'grid', gridTemplateColumns: '76px minmax(0, 1fr) 72px', alignItems: 'center', gap: 12 }}>
                <span className={`b ${cls}`} style={{ justifySelf: 'start' }}>{name}</span>
                <div className="meter"><div className={`f-${cls}`} style={{ width: Math.max(1, Math.round((count / gmax) * 100)) + '%' }} /></div>
                <span style={{ textAlign: 'right', fontSize: 13 }}>{count.toLocaleString()} <span className="muted">{((count / total) * 100).toFixed(1)}%</span></span>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>
        <div className="card">
          <h2>공격 유형 TOP 5</h2>
          <ol style={listStyle}>
            {TYPES.map((t) => (
              <li key={t.rank} style={rowStyle}><span><span className="muted" style={rankStyle}>{t.rank}</span>{t.name}</span><span style={{ fontWeight: 600 }}>{t.count}</span></li>
            ))}
          </ol>
        </div>
        <div className="card">
          <h2>주요 공격 IP TOP 5</h2>
          <ol style={listStyle}>
            {IPS.map((ip) => (
              <li key={ip.rank} style={rowStyle}><span><span className="muted" style={rankStyle}>{ip.rank}</span><span className="mono">{ip.addr}</span></span><span style={{ fontWeight: 600 }}>{ip.count}</span></li>
            ))}
          </ol>
        </div>
        <div className="card">
          <h2>수집 대상별 로그 건수</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {SOURCES.map((s) => (
              <div key={s.name} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}><span>{s.name}</span><span>{s.count}</span></div>
                <div className="meter" style={{ height: 6, borderRadius: 3 }}><div style={{ background: '#4C9AFF', width: s.w + '%' }} /></div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: 16 }}>
        <div className="card">
          <div className="card-head"><h2>최근 위협 이벤트</h2><a href="#analysis" style={{ fontSize: 13 }}>전체 보기</a></div>
          <div className="scroll">
            <table>
              <thead><tr><th>탐지 시각</th><th>탐지 규칙</th><th>출발지 IP</th><th>계정</th><th>위험 등급</th></tr></thead>
              <tbody>
                {THREATS.map((e) => (
                  <tr key={e.time}><td className="mono">{e.time}</td><td><a href="#analysis">{e.rule}</a></td><td className="mono">{e.ip}</td><td>{e.user}</td><td><span className={`b ${e.cls}`}>{e.grade}</span></td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h2>실시간 경보</h2><span className="muted" style={{ fontSize: 13 }}>미확인 7건</span></div>
          <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column' }}>
            {ALERTS.map((a) => (
              <li key={a.time} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0', borderBottom: '1px solid #1E2733' }}>
                <span className={`b ${a.cls}`}>{a.grade}</span>
                <div style={{ flex: '1 1 auto', minWidth: 0 }}>
                  <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.title}</div>
                  <div className="muted mono small">{a.time}</div>
                </div>
                <span className="muted small">{a.state}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </>
  )
}
