import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const EVENTS = [
  { id: '0412', time: '14:31:02', name: 'SSH 반복 인증 실패', src: '203.0.113.47', user: 'root', type: '인증', grade: 'Critical', cls: 'crit', rule: 'SSH 반복 인증 실패 (5분 내 10회)', cause: '5분 동안 동일 IP에서 root 계정 인증 실패 318회', raw: 'Oct 20 14:31:02 bastion sshd[2231]: Failed password for root from 203.0.113.47 port 52211 ssh2', s1: '13:02부터 203.0.113.47에서 bastion·web-01로 SSH 접속을 시도했습니다.', s2: 'root, admin, test 계정으로 1시간 반 동안 인증 실패가 318회 발생했습니다.', s3: '로그인 성공 이력은 없으며 방화벽에서 같은 IP의 22번 포트 차단이 41회 기록되었습니다.' },
  { id: '0398', time: '14:12:45', name: '관리자 권한 상승(sudo)', src: '192.0.2.88', user: 'deploy', type: '시스템', grade: 'High', cls: 'high', rule: 'sudo root 셸 실행', cause: 'deploy 계정이 sudo로 root 셸을 실행', raw: 'Oct 20 14:12:45 db-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash', s1: '13:38에 deploy 계정이 192.0.2.88에서 db-01에 로그인했습니다.', s2: '13:40에 신규 계정 backup2를 만들고 13:47에 감사 서비스가 중지되었습니다.', s3: '14:12에 sudo로 root 셸을 실행했습니다 — 계정 탈취 후 흔적 은폐 가능성이 있습니다.' },
  { id: '0371', time: '13:58:10', name: '운영 시간 외 로그인', src: '198.51.100.12', user: 'kim', type: '인증', grade: 'Medium', cls: 'med', rule: '운영 시간 외 로그인', cause: '[운영 시간] 외 시간대 로그인', raw: 'Oct 20 13:58:10 web-01 sshd[811]: Accepted publickey for kim from 198.51.100.12 port 40022 ssh2', s1: 'kim 계정이 외부 IP 198.51.100.12에서 web-01에 공개키로 로그인했습니다.', s2: '같은 IP의 최근 7일 접속 이력은 없습니다.', s3: '로그인 이후 권한 변경이나 sudo 실행은 없었습니다.' },
  { id: '0366', time: '13:47:20', name: '감사 서비스 중지', src: '-', user: 'root', type: '시스템', grade: 'Critical', cls: 'crit', rule: '감사 로그 설정 변경 · 서비스 중지', cause: 'auditd 서비스 중지', raw: 'Oct 20 13:47:20 db-01 systemd[1]: Stopped Security Auditing Service.', s1: 'db-01에서 감사 서비스(auditd)가 중지되었습니다.', s2: '직전 7분 안에 deploy 계정의 계정 생성 이벤트가 있습니다.', s3: '이후 감사 로그 수집이 끊겨 해당 서버의 추적이 불가능한 상태입니다.' },
  { id: '0360', time: '13:40:33', name: '계정 생성', src: '192.0.2.88', user: 'deploy', type: '시스템', grade: 'High', cls: 'high', rule: '사용자 계정 생성 · 삭제 · 권한 변경', cause: '신규 계정 backup2 생성', raw: 'Oct 20 13:40:33 db-01 useradd[3012]: new user: name=backup2, UID=1005, GID=1005', s1: 'deploy 계정이 db-01에서 신규 계정 backup2를 생성했습니다.', s2: '변경 관리 기록과 일치하는 작업은 확인되지 않았습니다.', s3: '7분 뒤 감사 서비스가 중지되었습니다.' },
  { id: '0344', time: '13:21:09', name: '방화벽 차단', src: '203.0.113.201', user: '-', type: '네트워크', grade: 'Low', cls: 'low', rule: '-', cause: '외부 IP의 22번 포트 접근 차단', raw: 'Oct 20 13:21:09 fw-edge kernel: DROP IN=eth0 SRC=203.0.113.201 DST=192.0.2.10 PROTO=TCP DPT=22', s1: '203.0.113.201에서 web-01의 22번 포트로 접근했습니다.', s2: '방화벽 정책으로 차단되었습니다.', s3: '같은 IP의 추가 시도는 2회입니다.' },
]
const RELATED_IP = [
  { time: '14:31:02', name: 'SSH 반복 인증 실패', grade: 'Critical', cls: 'crit' },
  { time: '13:21:09', name: '방화벽 차단', grade: 'Low', cls: 'low' },
  { time: '12:40:02', name: 'SSH 인증 실패', grade: 'Medium', cls: 'med' },
  { time: '12:11:47', name: 'SSH 인증 실패', grade: 'Medium', cls: 'med' },
]
const RELATED_USER = [
  { time: '14:12:45', name: '관리자 권한 상승(sudo)', grade: 'High', cls: 'high' },
  { time: '13:40:33', name: '계정 생성', grade: 'High', cls: 'high' },
  { time: '13:38:02', name: 'SSH 로그인 성공', grade: 'Info', cls: 'info' },
]
const REQUESTS = [
  { time: '10-20 14:20', by: 'analyst01', evt: 'EVT-0371', from: 'Medium', fromCls: 'med', to: 'Low', toCls: 'low', state: '대기', sCls: 'med', pending: true },
  { time: '10-20 11:05', by: 'analyst02', evt: 'EVT-0288', from: 'High', fromCls: 'high', to: 'Critical', toCls: 'crit', state: '승인', sCls: 'ok', pending: false },
  { time: '10-19 17:42', by: 'analyst01', evt: 'EVT-0251', from: 'Low', fromCls: 'low', to: 'Info', toCls: 'info', state: '반려', sCls: 'crit', pending: false },
  { time: '10-19 09:30', by: 'analyst02', evt: 'EVT-0190', from: 'Medium', fromCls: 'med', to: 'High', toCls: 'high', state: '승인', sCls: 'ok', pending: false },
]

const kvGrid = { display: 'grid', gridTemplateColumns: '96px minmax(0, 1fr)', gap: '6px 12px', fontSize: 13 }

export default function AnalysisPage() {
  const [sel, setSel] = useState(0)
  const [rel, setRel] = useState('ip')
  const cur = EVENTS[sel]
  const byIp = rel === 'ip'
  const related = byIp ? RELATED_IP : RELATED_USER

  return (
    <>
      <header className="page-header" style={{ alignItems: 'flex-end' }}>
        <div>
          <h1>로그 분석 · 위험 등급</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>이벤트 유형 분류 · 연관 분석 · 위험 등급 부여 및 재정의</div>
        </div>
        <div className="row" style={{ alignItems: 'flex-end' }}>
          <div className="field" style={{ width: 150 }}><label htmlFor="as">기간</label>
            <select id="as"><option>최근 24시간</option><option>최근 7일</option><option>직접 지정</option></select></div>
          <div className="field" style={{ width: 130 }}><label htmlFor="at">유형</label>
            <select id="at"><option>전체</option><option>인증</option><option>시스템</option><option>네트워크</option><option>웹</option></select></div>
          <div className="field" style={{ width: 130 }}><label htmlFor="ag">위험 등급</label>
            <select id="ag"><option>전체</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
          <button className="btn pri">조회</button>
        </div>
      </header>

      <div className="split">
        <div className="card" style={{ flex: '1 1 420px', padding: '8px 0' }}>
          <div className="scroll">
            <table>
              <thead><tr><th>발생 시각</th><th>이벤트</th><th>유형</th><th>위험 등급</th></tr></thead>
              <tbody>
                {EVENTS.map((e, i) => (
                  <tr key={e.id} className={i === sel ? 'sel' : undefined} onClick={() => setSel(i)} style={{ cursor: 'pointer' }}>
                    <td className="mono">{e.time}</td>
                    <td><div>{e.name}</div><div className="muted mono small">{e.src} · {e.user}</div></td>
                    <td>{e.type}</td>
                    <td><span className={`b ${e.cls}`}>{e.grade}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div style={{ flex: '999 1 560px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div className="card-head" style={{ marginBottom: 0 }}>
              <div><div className="muted mono small">EVT-20261020-{cur.id}</div><h2 style={{ margin: '4px 0 0', fontSize: 18 }}>{cur.name}</h2></div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}><span className="b info">{cur.type}</span><span className={`b ${cur.cls}`}>{cur.grade}</span></div>
            </div>
            <div style={{ background: '#12202F', border: '1px solid #1F3A5F', borderRadius: 8, padding: '14px 16px' }}>
              <h3 style={{ color: '#8EC0FF' }}>이벤트 흐름 3줄 요약</h3>
              <ol style={{ margin: 0, paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6, lineHeight: 1.55 }}>
                <li>{cur.s1}</li><li>{cur.s2}</li><li>{cur.s3}</li>
              </ol>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 16 }}>
              <div>
                <h3>발생 원인 및 정보</h3>
                <div style={kvGrid}>
                  <span className="muted">발생 시각</span><span className="mono">2026-10-20 {cur.time}</span>
                  <span className="muted">출발지 IP</span><span className="mono">{cur.src}</span>
                  <span className="muted">사용자 계정</span><span className="mono">{cur.user}</span>
                  <span className="muted">탐지 규칙</span><span><a href="#rules">{cur.rule}</a></span>
                  <span className="muted">원인</span><span>{cur.cause}</span>
                </div>
              </div>
              <div><h3>관련 로그 원문</h3><pre className="code">{cur.raw}</pre></div>
            </div>
          </div>

          <div className="card">
            <div className="card-head" style={{ marginBottom: 8 }}>
              <h2>연관 이벤트</h2>
              <div className="seg sm" role="group" aria-label="연관 기준">
                <button className={byIp ? 'on' : ''} onClick={() => setRel('ip')}>동일 IP</button>
                <button className={byIp ? '' : 'on'} onClick={() => setRel('user')}>동일 계정</button>
              </div>
            </div>
            <div className="scroll">
              <table>
                <thead><tr><th>발생 시각</th><th>이벤트</th><th>{byIp ? '출발지 IP' : '계정'}</th><th>위험 등급</th></tr></thead>
                <tbody>
                  {related.map((r) => (
                    <tr key={r.time}><td className="mono">{r.time}</td><td>{r.name}</td><td className="mono">{byIp ? cur.src : cur.user}</td><td><span className={`b ${r.cls}`}>{r.grade}</span></td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="split">
            <form className="card stack" style={{ flex: '1 1 300px', gap: 12 }} aria-label="위험 등급 재정의 요청" onSubmit={(e) => e.preventDefault()}>
              <h2>위험 등급 재정의 요청</h2>
              <div className="muted" style={{ fontSize: 13 }}>현재 등급 <span className={`b ${cur.cls}`}>{cur.grade}</span></div>
              <div className="field"><label htmlFor="ng">변경할 등급</label>
                <select id="ng" defaultValue="High"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
              <div className="field"><label htmlFor="rs">변경 사유 (필수)</label>
                <textarea id="rs" required placeholder="예: 내부 점검 계정의 정기 스캔으로 확인됨" /></div>
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}><button type="button" className="btn pri">요청 등록</button></div>
            </form>
            <div className="card" style={{ flex: '999 1 420px', padding: '20px 0 8px' }}>
              <h2 style={{ padding: '0 20px' }}>재정의 요청 이력</h2>
              <div className="scroll">
                <table>
                  <thead><tr><th>요청 일시</th><th>요청자</th><th>대상 이벤트</th><th>변경 전 → 후</th><th>상태</th><th><span className="sr-only">처리</span></th></tr></thead>
                  <tbody>
                    {REQUESTS.map((q) => (
                      <tr key={q.evt}>
                        <td className="mono">{q.time}</td><td>{q.by}</td><td className="mono">{q.evt}</td>
                        <td><span className={`b ${q.fromCls}`}>{q.from}</span> → <span className={`b ${q.toCls}`}>{q.to}</span></td>
                        <td><span className={`b ${q.sCls}`}>{q.state}</span></td>
                        <td>{q.pending && <><button className="btn sm">승인</button> <button className="btn sm">반려</button></>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  )
}
