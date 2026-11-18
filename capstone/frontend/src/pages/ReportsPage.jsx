import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const PERIODS = [['d', '일간', '2026-10-20'], ['w', '주간', '2026-10-14'], ['m', '월간', '2026-09-21']]
const ITEMS = [
  ['기간별 보안 이벤트 통계', '보안 현황', true],
  ['수집 대상별 로그 통계', '보안 현황', true],
  ['등급별 위협 발생 현황', '위협 분석', true],
  ['공격 유형별 발생 통계', '위협 분석', true],
  ['공격 빈도 상위 IP 분석', '위협 분석', false],
]
const SUMMARY = [['수집 로그', '128,430'], ['보안 이벤트', '2,914'], ['경보', '11'], ['Critical', '3', '#B42318']]
const ATTACKS = [['SSH 로그인 실패 · 반복 인증 시도', 412], ['운영 시간 외 로그인', 57], ['관리자 권한 상승(sudo)', 33]]
const HISTORY = [
  { time: '10-20 09:00', name: '일간 보안 현황 보고서', range: '10-19 ~ 10-19', fmt: 'PDF', by: 'admin' },
  { time: '10-19 09:00', name: '일간 보안 현황 보고서', range: '10-18 ~ 10-18', fmt: 'PDF', by: 'admin' },
  { time: '10-14 10:12', name: '주간 위협 분석 보고서', range: '10-07 ~ 10-13', fmt: 'PDF', by: 'admin' },
  { time: '10-14 10:10', name: '주간 위협 분석 보고서', range: '10-07 ~ 10-13', fmt: 'CSV', by: 'admin' },
  { time: '10-01 09:30', name: '월간 보안 현황 보고서', range: '09-01 ~ 09-30', fmt: 'PDF', by: 'admin' },
]

const ink = '#1A1F27'
const sub = { fontSize: 12, color: '#4A5462' }
const paperTd = { color: ink, borderBottom: '1px solid #D9DEE5', padding: '6px 0' }

export default function ReportsPage() {
  const [period, setPeriod] = useState('w')
  const [, label, start] = PERIODS.find((p) => p[0] === period)

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>보고서</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>보안 현황 · 위협 분석 보고서 생성 및 이력</div>
      </header>

      <div className="split">
        <form className="card stack" style={{ flex: '1 1 420px', gap: 16 }} aria-label="보고서 생성" onSubmit={(e) => e.preventDefault()}>
          <h2>보고서 생성</h2>
          <div className="field"><span style={{ fontSize: 13, color: '#AEB7C4' }}>기간 단위</span>
            <div className="seg" role="group" aria-label="기간 단위">
              {PERIODS.map(([k, l]) => (
                <button key={k} type="button" className={period === k ? 'on' : ''} onClick={() => setPeriod(k)}>{l}</button>
              ))}
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
            {/* key로 기간 변경 시 시작일 기본값을 다시 채운다 */}
            <div className="field"><label htmlFor="rs">시작일</label><input key={start} id="rs" type="date" defaultValue={start} /></div>
            <div className="field"><label htmlFor="re">종료일</label><input id="re" type="date" defaultValue="2026-10-20" /></div>
          </div>
          <fieldset>
            <legend>포함할 항목</legend>
            {ITEMS.map(([name, grp, checked]) => (
              <label key={name} className="check"><input type="checkbox" defaultChecked={checked} /> {name}<span className="grp">{grp}</span></label>
            ))}
          </fieldset>
          <div className="row" style={{ justifyContent: 'flex-end' }}><button type="button" className="btn">CSV 생성</button><button type="button" className="btn pri">PDF 생성</button></div>
        </form>

        <div className="card stack" style={{ flex: '999 1 520px', gap: 16 }}>
          <div className="card-head" style={{ marginBottom: 0 }}><h2>미리보기</h2><span className="muted" style={{ fontSize: 13 }}>{label} 보안 현황 보고서</span></div>
          <div style={{ background: '#F7F8FA', color: ink, borderRadius: 8, padding: '28px 32px', display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ borderBottom: `2px solid ${ink}`, paddingBottom: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: 8 }}>
              <div><div style={sub}>경보기 SIEM</div><div style={{ fontSize: 20, fontWeight: 700 }}>{label} 보안 현황 보고서</div></div>
              <div className="mono" style={sub}>{start} ~ 2026-10-20</div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 12 }}>
              {SUMMARY.map(([k, v, color]) => (
                <div key={k}><div style={sub}>{k}</div><div style={{ fontSize: 20, fontWeight: 700, color }}>{v}</div></div>
              ))}
            </div>
            <div>
              <div style={{ fontWeight: 600, marginBottom: 8 }}>공격 유형별 발생 통계</div>
              <table style={{ fontSize: 13 }}>
                <tbody>
                  {ATTACKS.map(([name, n]) => (
                    <tr key={name}><td style={paperTd}>{name}</td><td style={{ ...paperTd, textAlign: 'right' }}>{n}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={sub}>— 1 / [N] 페이지 —</div>
          </div>
        </div>
      </div>

      <div className="card" style={{ padding: '20px 0 8px' }}>
        <h2 style={{ padding: '0 20px' }}>보고서 이력</h2>
        <div className="scroll">
          <table>
            <thead><tr><th>생성 일시</th><th>보고서</th><th>기간</th><th>형식</th><th>생성자</th><th><span className="sr-only">다운로드</span></th></tr></thead>
            <tbody>
              {HISTORY.map((h) => (
                <tr key={h.time}><td className="mono">{h.time}</td><td>{h.name}</td><td className="mono">{h.range}</td><td><span className="b info">{h.fmt}</span></td><td>{h.by}</td><td style={{ textAlign: 'right' }}><button className="btn sm">다운로드</button></td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  )
}
