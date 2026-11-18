import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const LOGS = [
  { time: '14:31:02', target: 'bastion', ip: '192.0.2.5', type: '인증', raw: 'Oct 20 14:31:02 bastion sshd[2231]: Failed password for root from 203.0.113.47 port 52211 ssh2', ts: '2026-10-20T14:31:02+09:00', src: '203.0.113.47', user: 'root', event: 'ssh_auth_failed', grade: 'Critical', gcls: 'crit', parse: '성공', pcls: 'ok' },
  { time: '14:12:45', target: 'db-01', ip: '192.0.2.21', type: '시스템', raw: 'Oct 20 14:12:45 db-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash', ts: '2026-10-20T14:12:45+09:00', src: '192.0.2.88', user: 'deploy', event: 'sudo_exec', grade: 'High', gcls: 'high', parse: '성공', pcls: 'ok' },
  { time: '13:58:10', target: 'web-01', ip: '192.0.2.10', type: '인증', raw: 'Oct 20 13:58:10 web-01 sshd[811]: Accepted publickey for kim from 198.51.100.12 port 40022 ssh2', ts: '2026-10-20T13:58:10+09:00', src: '198.51.100.12', user: 'kim', event: 'ssh_login_success', grade: 'Medium', gcls: 'med', parse: '성공', pcls: 'ok' },
  { time: '13:47:20', target: 'db-01', ip: '192.0.2.21', type: '시스템', raw: 'Oct 20 13:47:20 db-01 systemd[1]: Stopped Security Auditing Service.', ts: '2026-10-20T13:47:20+09:00', src: '-', user: 'root', event: 'auditd_stopped', grade: 'Critical', gcls: 'crit', parse: '성공', pcls: 'ok' },
  { time: '13:40:33', target: 'db-01', ip: '192.0.2.21', type: '시스템', raw: 'Oct 20 13:40:33 db-01 useradd[3012]: new user: name=backup2, UID=1005, GID=1005', ts: '2026-10-20T13:40:33+09:00', src: '192.0.2.88', user: 'deploy', event: 'user_created', grade: 'High', gcls: 'high', parse: '성공', pcls: 'ok' },
  { time: '13:21:09', target: 'fw-edge', ip: '192.0.2.1', type: '네트워크', raw: 'Oct 20 13:21:09 fw-edge kernel: DROP IN=eth0 SRC=203.0.113.201 DST=192.0.2.10 PROTO=TCP DPT=22', ts: '2026-10-20T13:21:09+09:00', src: '203.0.113.201', user: '-', event: 'fw_drop', grade: 'Low', gcls: 'low', parse: '성공', pcls: 'ok' },
  { time: '13:05:44', target: 'was-02', ip: '192.0.2.32', type: '웹', raw: '198.51.100.230 - - [20/Oct/2026:13:05:44 +0900] "GET /admin HTTP/1.1" 403 512', ts: '2026-10-20T13:05:44+09:00', src: '198.51.100.230', user: '-', event: 'http_403', grade: 'Info', gcls: 'info', parse: '성공', pcls: 'ok' },
  { time: '12:58:31', target: 'legacy-ftp', ip: '192.0.2.40', type: '시스템', raw: 'Tue Oct 20 12:58:31 2026 1 192.0.2.77 2048 /pub/a.bin b _ o r anon ftp 0 * c', ts: '-', src: '-', user: '-', event: '-', grade: '미부여', gcls: 'info', parse: '실패', pcls: 'crit' },
  { time: '12:40:02', target: 'web-01', ip: '192.0.2.10', type: '인증', raw: 'Oct 20 12:40:02 web-01 sshd[790]: Failed password for invalid user test from 203.0.113.47 port 51002 ssh2', ts: '2026-10-20T12:40:02+09:00', src: '203.0.113.47', user: 'test', event: 'ssh_auth_failed', grade: 'Medium', gcls: 'med', parse: '성공', pcls: 'ok' },
  { time: '12:31:55', target: 'bastion', ip: '192.0.2.5', type: '인증', raw: 'Oct 20 12:31:55 bastion sshd[2101]: pam_unix(sshd:session): session opened for user ops', ts: '2026-10-20T12:31:55+09:00', src: '-', user: 'ops', event: 'session_opened', grade: 'Info', gcls: 'info', parse: '성공', pcls: 'ok' },
]
const FAILS = [
  { target: 'legacy-ftp', type: '시스템', time: '10-20 12:58:31', reason: '알 수 없는 로그 형식 — 일치하는 파싱 규칙 없음', raw: LOGS[7].raw },
  { target: 'was-02', type: '웹', time: '10-20 11:12:07', reason: '시간 필드 형식 불일치', raw: '198.51.100.9 - - [20-10-2026 11:12:07] "POST /login" 200 -' },
  { target: 'fw-edge', type: '네트워크', time: '10-20 09:44:51', reason: 'SRC 필드 누락', raw: 'Oct 20 09:44:51 fw-edge kernel: DROP IN=eth0 DST=192.0.2.10 PROTO=UDP' },
]

const toJson = (l) => (l.parse === '실패'
  ? '파싱 실패 — 정규화 결과 없음'
  : JSON.stringify({ timestamp: l.ts, source_ip: l.src, user: l.user, event_type: l.event, category: l.type, collector: l.target }, null, 2))

export default function LogsPage() {
  const [tab, setTab] = useState('raw')
  const [sel, setSel] = useState(0)
  const isNorm = tab === 'norm'
  const cur = LOGS[sel]

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>로그 조회 · 파싱</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>원본 로그 → 형식 분석 → 필드 추출 → 공통 형식(JSON) 정규화</div>
      </header>

      <div className="tabs" role="tablist" aria-label="로그 조회 탭">
        <button role="tab" className={tab === 'raw' ? 'on' : ''} onClick={() => setTab('raw')}>원본 로그</button>
        <button role="tab" className={isNorm ? 'on' : ''} onClick={() => setTab('norm')}>정규화 이벤트</button>
        <button role="tab" className={tab === 'fail' ? 'on' : ''} onClick={() => setTab('fail')}>파싱 오류 <span className="b crit">3</span></button>
      </div>

      <div className="card" style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end' }}>
        <div className="field" style={{ width: 160 }}><label htmlFor="fs">시작일</label><input id="fs" type="date" defaultValue="2026-10-20" /></div>
        <div className="field" style={{ width: 160 }}><label htmlFor="fe">종료일</label><input id="fe" type="date" defaultValue="2026-10-20" /></div>
        <div className="field" style={{ width: 170 }}><label htmlFor="ft">수집 대상</label>
          <select id="ft"><option>전체</option><option>web-01</option><option>db-01</option><option>fw-edge</option><option>bastion</option></select></div>
        <div className="field" style={{ width: 150 }}><label htmlFor="fy">로그 유형</label>
          <select id="fy"><option>전체</option><option>인증</option><option>시스템</option><option>네트워크</option><option>웹</option></select></div>
        {isNorm && (
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <div className="field" style={{ width: 170 }}><label htmlFor="fip">출발지 IP</label><input id="fip" type="text" placeholder="203.0.113.47" /></div>
            <div className="field" style={{ width: 150 }}><label htmlFor="fg">위험 등급</label>
              <select id="fg"><option>전체</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
          </div>
        )}
        <button className="btn pri">검색</button>
      </div>

      {tab === 'fail' ? (
        <div className="card">
          <h2>파싱 실패 로그</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {FAILS.map((f) => (
              <div key={f.time} style={{ border: '1px solid #3A2A2D', background: '#1D1517', borderRadius: 8, padding: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 8 }}>
                  <span><span className="b crit">실패</span> <span style={{ fontWeight: 600, marginLeft: 6 }}>{f.target}</span> <span className="muted">· {f.type}</span></span>
                  <span className="mono muted">{f.time}</span>
                </div>
                <div style={{ color: '#FFB3B3', fontSize: 13 }}>실패 사유: {f.reason}</div>
                <pre className="code">{f.raw}</pre>
                <div style={{ display: 'flex', gap: 8 }}><button className="btn">파싱 재시도</button><button className="btn">로그 유형 변경</button></div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px', padding: '8px 0 12px' }}>
            <div className="scroll">
              <table>
                <thead><tr><th>수집 시각</th><th>수집 대상</th><th>유형</th><th>{isNorm ? '이벤트 · 출발지 IP · 계정' : '로그 원문'}</th><th>파싱</th></tr></thead>
                <tbody>
                  {LOGS.map((l, i) => (
                    <tr key={l.time} className={i === sel ? 'sel' : undefined} onClick={() => setSel(i)} style={{ cursor: 'pointer' }}>
                      <td className="mono">{l.time}</td><td>{l.target}</td><td>{l.type}</td>
                      <td className="mono" style={{ maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {isNorm ? `${l.event} · ${l.src} · ${l.user}` : l.raw}
                      </td>
                      <td><span className={`b ${l.pcls}`}>{l.parse}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="muted" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px 0' }}>
              <span style={{ fontSize: 13 }}>1–10 / 128,430건 · 시간순</span>
              <div style={{ display: 'flex', gap: 4 }}><button className="btn" aria-label="이전 페이지">이전</button><button className="btn" aria-label="다음 페이지">다음</button></div>
            </div>
          </div>
          <div className="card stack" style={{ flex: '1 1 380px' }}>
            <div className="card-head" style={{ marginBottom: 0 }}><h2>상세 · 원본과 정규화 비교</h2><span className={`b ${cur.pcls}`}>{cur.parse}</span></div>
            <div className="muted" style={{ fontSize: 13 }}>수집 시각 <span className="mono">{cur.time}</span> · 수집 대상 {cur.target} ({cur.ip})</div>
            <div className="field"><label>원본 로그</label><pre className="code">{cur.raw}</pre></div>
            <div className="field"><label>정규화 필드</label>
              <div style={{ display: 'grid', gridTemplateColumns: '110px minmax(0, 1fr)', gap: '8px 12px', fontSize: 13 }}>
                <span className="muted">발생 시간</span><span className="mono">{cur.ts}</span>
                <span className="muted">출발지 IP</span><span className="mono">{cur.src}</span>
                <span className="muted">사용자 계정</span><span className="mono">{cur.user}</span>
                <span className="muted">이벤트 유형</span><span className="mono">{cur.event}</span>
                <span className="muted">분류</span><span>{cur.type}</span>
                <span className="muted">위험 등급</span><span><span className={`b ${cur.gcls}`}>{cur.grade}</span></span>
              </div>
            </div>
            <div className="field"><label>정규화 결과(JSON)</label><pre className="code">{toJson(cur)}</pre></div>
          </div>
        </div>
      )}
    </>
  )
}
