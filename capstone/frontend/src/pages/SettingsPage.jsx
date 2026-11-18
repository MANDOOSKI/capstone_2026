import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const COLUMNS = [['출발지 IP', true], ['사용자 계정', true], ['수집 대상', true], ['원본 로그 미리보기', false]]
const ALERT_RULES = [
  ['Critical', 'crit', ['즉시 경보', '경보 안 함'], '즉시 경보'],
  ['High', 'high', ['즉시 경보', '경보 안 함'], '즉시 경보'],
  ['Medium', 'med', ['즉시 경보', '1시간 내 3회 이상', '경보 안 함'], '1시간 내 3회 이상'],
  ['Low', 'low', ['즉시 경보', '경보 안 함'], '경보 안 함'],
  ['Info', 'info', ['경보 안 함'], '경보 안 함'],
]
const SERVICES = [
  { name: 'Syslog 수신기', state: '정상', cls: 'ok' },
  { name: '파싱 · 정규화 엔진', state: '정상', cls: 'ok' },
  { name: '탐지 엔진', state: '정상', cls: 'ok' },
  { name: 'REST API 수집기', state: '비정상', cls: 'crit' },
  { name: '데이터베이스', state: '정상', cls: 'ok' },
]
const WORK = [
  { time: '10-20 14:20', by: 'admin', menu: '위협 탐지 규칙', change: '“웹 관리자 경로 403 반복” 임계값 10 → 20회' },
  { time: '10-20 11:40', by: 'admin', menu: '위험 등급 재정의', change: 'EVT-0288 High → Critical 승인' },
  { time: '10-20 10:02', by: 'admin', menu: '로그 수집 관리', change: '수집 대상 was-02 수집 방식 Syslog → REST API' },
  { time: '10-19 17:50', by: 'admin', menu: '위험 등급 재정의', change: 'EVT-0251 Low → Info 반려' },
  { time: '10-19 09:12', by: 'admin', menu: '시스템 설정', change: '로그 보관 기간 30일 → 90일' },
]
const LOGINS = [
  { time: '10-20 09:01:12', user: 'admin', ip: '192.0.2.200', result: '성공', cls: 'ok' },
  { time: '10-20 09:00:47', user: 'admin', ip: '192.0.2.200', result: '실패', cls: 'crit' },
  { time: '10-20 03:14:09', user: 'admin', ip: '203.0.113.47', result: '실패 · 잠금', cls: 'crit' },
  { time: '10-19 18:30:55', user: 'admin', ip: '192.0.2.200', result: '로그아웃', cls: 'info' },
  { time: '10-19 08:58:02', user: 'admin', ip: '192.0.2.200', result: '성공', cls: 'ok' },
]

const caption = { fontSize: 13, color: '#AEB7C4' }
const SaveRow = () => <div style={{ display: 'flex', justifyContent: 'flex-end' }}><button className="btn pri">저장</button></div>

export default function SettingsPage() {
  const [theme, setTheme] = useState('dark')
  const [hist, setHist] = useState('work')

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>시스템 설정</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>화면 · 로그 보관 · 경보 기준 · 시스템 정보 · 관리자 이력</div>
      </header>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16, alignItems: 'start' }}>
        <section className="card stack" aria-label="화면 설정">
          <h2>화면 설정</h2>
          <div className="field"><span style={caption}>테마</span>
            <div className="seg" role="group" aria-label="테마">
              <button className={theme === 'light' ? 'on' : ''} onClick={() => setTheme('light')}>라이트</button>
              <button className={theme === 'dark' ? 'on' : ''} onClick={() => setTheme('dark')}>다크</button>
            </div>
          </div>
          <fieldset style={{ gap: 0 }}>
            <legend>목록 표시 항목</legend>
            {COLUMNS.map(([name, checked]) => (
              <label key={name} className="check plain"><input type="checkbox" defaultChecked={checked} /> {name}</label>
            ))}
          </fieldset>
          <SaveRow />
        </section>

        <section className="card stack" aria-label="로그 관리 설정">
          <h2>로그 관리</h2>
          <div className="field"><label htmlFor="ret">로그 보관 기간</label>
            <select id="ret" defaultValue="90일"><option>30일</option><option>90일</option><option>180일</option><option>1년</option></select></div>
          <div className="muted small">보관 기간이 지난 로그는 매일 [HH:MM]에 삭제됩니다.</div>
          <div className="field">
            <span style={caption}>저장 공간</span>
            <div className="meter"><div style={{ width: '62%', background: '#4C9AFF' }} /></div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}><span>사용 31.0 GB</span><span className="muted">잔여 19.0 GB / 50 GB</span></div>
          </div>
          <SaveRow />
        </section>

        <section className="card stack" aria-label="경보 설정">
          <h2>경보 설정</h2>
          <div className="muted small">위험 등급별 경보 발생 조건</div>
          <div>
            {ALERT_RULES.map(([grade, cls, options, value]) => (
              <div key={grade} className="kv-row">
                <span className={`b ${cls}`}>{grade}</span>
                <select aria-label={`${grade} 경보 조건`} defaultValue={value} style={{ width: 180 }}>
                  {options.map((o) => <option key={o}>{o}</option>)}
                </select>
              </div>
            ))}
          </div>
          <div className="field"><label htmlFor="thr">기본 탐지 임계값 (반복 행위, 회 / 분)</label>
            <div style={{ display: 'flex', gap: 8 }}>
              <input id="thr" type="number" defaultValue="10" aria-label="횟수" />
              <input type="number" defaultValue="5" aria-label="분" />
            </div>
          </div>
          <SaveRow />
        </section>

        <section className="card stack" aria-label="시스템 정보">
          <h2>시스템 정보</h2>
          <div>
            {SERVICES.map((s) => (
              <div key={s.name} className="kv-row"><span>{s.name}</span><span className={`b ${s.cls}`}>{s.state}</span></div>
            ))}
          </div>
          <div className="muted" style={{ fontSize: 13 }}>경보기 SIEM 버전 <span className="mono" style={{ color: '#E6EAF0' }}>v0.2.0</span> · 빌드 <span className="mono">2026-10-20</span></div>
        </section>
      </div>

      <section className="card" style={{ padding: '8px 0' }} aria-label="관리자 이력">
        <div className="tabs" role="tablist" aria-label="관리자 이력" style={{ padding: '0 12px' }}>
          <button role="tab" className={hist === 'work' ? 'on' : ''} onClick={() => setHist('work')}>작업 이력</button>
          <button role="tab" className={hist === 'login' ? 'on' : ''} onClick={() => setHist('login')}>로그인 이력</button>
        </div>
        <div className="scroll">
          {hist === 'work' ? (
            <table>
              <thead><tr><th>일시</th><th>작업자</th><th>메뉴</th><th>변경 내용</th></tr></thead>
              <tbody>
                {WORK.map((w) => <tr key={w.time}><td className="mono">{w.time}</td><td>{w.by}</td><td>{w.menu}</td><td>{w.change}</td></tr>)}
              </tbody>
            </table>
          ) : (
            <table>
              <thead><tr><th>일시</th><th>계정</th><th>접속 IP</th><th>결과</th></tr></thead>
              <tbody>
                {LOGINS.map((l) => <tr key={l.time}><td className="mono">{l.time}</td><td>{l.user}</td><td className="mono">{l.ip}</td><td><span className={`b ${l.cls}`}>{l.result}</span></td></tr>)}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </>
  )
}
