import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const RULES = [
  { name: 'SSH 반복 인증 실패', desc: '무차별 대입 시도', kind: '반복 행위', cond: 'ssh_auth_failed ≥ 10회 / 5분 · 출발지 IP', grade: 'Critical', cls: 'crit' },
  { name: '운영 시간 외 로그인', desc: '[운영 시간] 외 접속', kind: '조건 기반', cond: 'ssh_login_success AND hour ∉ [09–18]', grade: 'Medium', cls: 'med' },
  { name: 'sudo root 셸 실행', desc: '관리자 권한 상승', kind: '조건 기반', cond: 'sudo_exec AND USER=root AND COMMAND~/bin/(ba)?sh', grade: 'High', cls: 'high' },
  { name: '사용자 계정 생성 · 삭제 · 권한 변경', desc: '계정 변경 감시', kind: '조건 기반', cond: 'event_type ∈ {user_created, user_deleted, usermod}', grade: 'High', cls: 'high' },
  { name: '감사 로그 설정 변경 · 서비스 중지', desc: 'auditd 무력화', kind: '조건 기반', cond: 'event_type ∈ {auditd_stopped, audit_rule_changed}', grade: 'Critical', cls: 'crit' },
  { name: '웹 관리자 경로 403 반복', desc: '관리자 페이지 탐색', kind: '반복 행위', cond: 'http_403 AND path=/admin ≥ 20회 / 10분', grade: 'Low', cls: 'low' },
]
const RESULTS = [
  { time: '14:31:02', rule: RULES[0].name, key: '203.0.113.47', grade: 'Critical', cls: 'crit', cond: RULES[0].cond, observed: '318회 / 5분', alert: 'ALT-0091 (미확인)', logs: 'Oct 20 14:31:02 bastion sshd[2231]: Failed password for root from 203.0.113.47 port 52211 ssh2\nOct 20 14:31:01 bastion sshd[2230]: Failed password for root from 203.0.113.47 port 52209 ssh2\nOct 20 14:31:00 bastion sshd[2229]: Failed password for admin from 203.0.113.47 port 52207 ssh2' },
  { time: '14:12:45', rule: RULES[2].name, key: 'deploy@db-01', grade: 'High', cls: 'high', cond: RULES[2].cond, observed: 'COMMAND=/bin/bash', alert: 'ALT-0090 (미확인)', logs: 'Oct 20 14:12:45 db-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash' },
  { time: '13:58:10', rule: RULES[1].name, key: 'kim@web-01', grade: 'Medium', cls: 'med', cond: RULES[1].cond, observed: 'hour=13 (주말)', alert: 'ALT-0088 (처리 완료)', logs: 'Oct 20 13:58:10 web-01 sshd[811]: Accepted publickey for kim from 198.51.100.12 port 40022 ssh2' },
  { time: '13:47:20', rule: RULES[4].name, key: 'db-01', grade: 'Critical', cls: 'crit', cond: RULES[4].cond, observed: 'auditd_stopped', alert: 'ALT-0087 (확인)', logs: 'Oct 20 13:47:20 db-01 systemd[1]: Stopped Security Auditing Service.' },
  { time: '13:40:33', rule: RULES[3].name, key: 'deploy@db-01', grade: 'High', cls: 'high', cond: RULES[3].cond, observed: 'user_created: backup2', alert: 'ALT-0086 (미확인)', logs: 'Oct 20 13:40:33 db-01 useradd[3012]: new user: name=backup2, UID=1005, GID=1005' },
]

const twoCol = { display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }

export default function RulesPage() {
  const [tab, setTab] = useState('rules')
  const [off, setOff] = useState({ 4: true })
  const [sel, setSel] = useState(0)
  const cur = RESULTS[sel]

  return (
    <>
      <header className="page-header">
        <div>
          <h1>위협 탐지 규칙</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>활성화된 규칙만 정규화 이벤트에 적용 · 조건 충족 시 위협 이벤트와 경보 생성</div>
        </div>
        <button className="btn pri" onClick={() => setTab('rules')}>규칙 등록</button>
      </header>

      <div className="tabs" role="tablist" aria-label="탐지 탭">
        <button role="tab" className={tab === 'rules' ? 'on' : ''} onClick={() => setTab('rules')}>탐지 규칙 <span className="muted">{RULES.length}</span></button>
        <button role="tab" className={tab === 'results' ? 'on' : ''} onClick={() => setTab('results')}>탐지 결과</button>
      </div>

      {tab === 'rules' && (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px', padding: '8px 0' }}>
            <div className="scroll">
              <table>
                <thead><tr><th>규칙 이름</th><th>탐지 방식</th><th>조건 · 임계값</th><th>기본 등급</th><th>상태</th><th><span className="sr-only">작업</span></th></tr></thead>
                <tbody>
                  {RULES.map((r, i) => {
                    const on = !off[i]
                    return (
                      <tr key={r.name}>
                        <td><div style={{ fontWeight: 600 }}>{r.name}</div><div className="muted small">{r.desc}</div></td>
                        <td>{r.kind}</td>
                        <td className="mono" style={{ fontSize: 12 }}>{r.cond}</td>
                        <td><span className={`b ${r.cls}`}>{r.grade}</span></td>
                        <td>
                          <button className={on ? 'sw on' : 'sw'} aria-pressed={on} onClick={() => setOff({ ...off, [i]: on })}>
                            <span className="track"><span className="knob" /></span>{on ? '활성' : '비활성'}
                          </button>
                        </td>
                        <td style={{ textAlign: 'right' }}><button className="btn sm">수정</button>{' '}<button className="btn sm danger">삭제</button></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>
          <form className="card stack" style={{ flex: '1 1 340px', gap: 12 }} aria-label="탐지 규칙 등록" onSubmit={(e) => e.preventDefault()}>
            <h2>규칙 등록</h2>
            <div className="field"><label htmlFor="rn">규칙 이름 (필수)</label><input id="rn" type="text" required placeholder="예: SSH 반복 인증 실패" /></div>
            <div className="field"><label htmlFor="rd">설명</label><textarea id="rd" placeholder="규칙의 목적" style={{ minHeight: 64 }} /></div>
            <div className="field"><label htmlFor="rk">탐지 방식</label>
              <select id="rk"><option>반복 행위 탐지 (시간 내 횟수)</option><option>조건 기반 탐지 (패턴 일치)</option></select></div>
            <div style={twoCol}>
              <div className="field"><label htmlFor="rt">로그 유형</label>
                <select id="rt"><option>인증</option><option>시스템</option><option>네트워크</option><option>웹</option></select></div>
              <div className="field"><label htmlFor="re">이벤트 유형</label>
                <select id="re"><option>ssh_auth_failed</option><option>sudo_exec</option><option>user_created</option><option>auditd_stopped</option></select></div>
            </div>
            <div className="field"><label htmlFor="rg">그룹 기준</label>
              <select id="rg"><option>출발지 IP</option><option>사용자 계정</option><option>수집 대상</option></select></div>
            <div style={twoCol}>
              <div className="field"><label htmlFor="rw">시간 창 (분)</label><input id="rw" type="number" defaultValue="5" /></div>
              <div className="field"><label htmlFor="rc">임계 횟수</label><input id="rc" type="number" defaultValue="10" /></div>
            </div>
            <div className="field"><label htmlFor="rgr">기본 위험 등급</label>
              <select id="rgr" defaultValue="High"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
            <div className="row" style={{ justifyContent: 'flex-end' }}><button type="button" className="btn">취소</button><button type="button" className="btn pri">등록</button></div>
          </form>
        </div>
      )}

      {tab === 'results' && (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px', padding: '8px 0' }}>
            <div className="scroll">
              <table>
                <thead><tr><th>탐지 시각</th><th>규칙</th><th>대상</th><th>위험 등급</th></tr></thead>
                <tbody>
                  {RESULTS.map((d, i) => (
                    <tr key={d.time} className={i === sel ? 'sel' : undefined} onClick={() => setSel(i)} style={{ cursor: 'pointer' }}>
                      <td className="mono">{d.time}</td><td>{d.rule}</td><td className="mono">{d.key}</td><td><span className={`b ${d.cls}`}>{d.grade}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <div className="card stack" style={{ flex: '1 1 380px' }}>
            <h2>탐지 근거</h2>
            <div style={{ display: 'grid', gridTemplateColumns: '96px minmax(0, 1fr)', gap: '6px 12px', fontSize: 13 }}>
              <span className="muted">규칙</span><span>{cur.rule}</span>
              <span className="muted">적용 조건</span><span className="mono">{cur.cond}</span>
              <span className="muted">관측값</span><span className="mono" style={{ color: '#FFB677' }}>{cur.observed}</span>
              <span className="muted">경보</span><span><a href="#alerts">{cur.alert}</a></span>
            </div>
            <div className="field"><label>관련 로그 원문 (최근 3건)</label><pre className="code">{cur.logs}</pre></div>
          </div>
        </div>
      )}
    </>
  )
}
