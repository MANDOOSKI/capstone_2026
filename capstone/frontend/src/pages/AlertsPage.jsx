import { useState } from 'react'

// 목업 데이터 (백엔드 연동 전)
const ALERTS = [
  { id: 'ALT-0091', time: '14:31:02', grade: 'Critical', cls: 'crit', title: 'SSH 반복 인증 실패 — 203.0.113.47 → bastion (318회 / 5분)', rule: 'SSH 반복 인증 실패' },
  { id: 'ALT-0090', time: '14:12:45', grade: 'High', cls: 'high', title: 'deploy 계정 sudo root 셸 실행 — db-01', rule: 'sudo root 셸 실행' },
  { id: 'ALT-0089', time: '14:02:13', grade: 'Medium', cls: 'med', title: 'SSH 반복 인증 실패 — 203.0.113.201 → web-01', rule: 'SSH 반복 인증 실패' },
  { id: 'ALT-0088b', time: '13:59:40', grade: 'Low', cls: 'low', title: '/admin 경로 403 반복 — 198.51.100.230', rule: '웹 관리자 경로 403 반복' },
  { id: 'ALT-0088', time: '13:58:10', grade: 'Medium', cls: 'med', title: 'kim 계정 운영 시간 외 로그인 — web-01', rule: '운영 시간 외 로그인' },
  { id: 'ALT-0087', time: '13:47:20', grade: 'Critical', cls: 'crit', title: '감사 서비스(auditd) 중지 — db-01', rule: '감사 로그 설정 변경 · 서비스 중지' },
  { id: 'ALT-0086', time: '13:40:33', grade: 'High', cls: 'high', title: '신규 계정 backup2 생성 — db-01', rule: '사용자 계정 생성 · 삭제 · 권한 변경' },
  { id: 'ALT-0085', time: '12:20:05', grade: 'Medium', cls: 'med', title: 'ops 계정 운영 시간 외 로그인 — bastion (정기 점검)', rule: '운영 시간 외 로그인' },
  { id: 'ALT-0084', time: '11:48:51', grade: 'High', cls: 'high', title: 'root 계정 권한 변경 — was-02', rule: '사용자 계정 생성 · 삭제 · 권한 변경' },
  { id: 'ALT-0083', time: '10:05:12', grade: 'Low', cls: 'low', title: '/admin 경로 403 반복 — 198.51.100.9', rule: '웹 관리자 경로 403 반복' },
  { id: 'ALT-0082', time: '09:31:44', grade: 'Medium', cls: 'med', title: 'SSH 반복 인증 실패 — 192.0.2.77 → legacy-ftp', rule: 'SSH 반복 인증 실패' },
]
// 상태: 0 미확인 → 1 확인 → 2 처리 완료
const STATE_NAMES = ['미확인', '확인', '처리 완료']
const STATE_CLS = ['st-new', 'st-ack', 'st-done']
const NEXT_LABELS = ['확인', '처리 완료']

export default function AlertsPage() {
  const [filter, setFilter] = useState('all')
  const [st, setSt] = useState([0, 0, 1, 0, 2, 0, 0, 2, 0, 0, 1])
  const [fp, setFp] = useState({ 7: true })

  const all = ALERTS.map((a, i) => ({ ...a, i, s: st[i], isFp: !!fp[i] }))
  const count = (pred) => all.filter(pred).length
  const match = (a) => filter === 'all' || (filter === 'fp' ? a.isFp : a.s === filter)
  const chips = [
    ['all', '전체', all.length],
    [0, '미확인', count((a) => a.s === 0)],
    [1, '확인', count((a) => a.s === 1)],
    [2, '처리 완료', count((a) => a.s === 2)],
    ['fp', '오탐', count((a) => a.isFp)],
  ]

  const advance = (i) => setSt(st.map((s, j) => (j === i ? s + 1 : s)))

  return (
    <>
      <header>
        <h1 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>경보 관리</h1>
        <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>탐지 즉시 경보 생성 · 미확인 → 확인 → 처리 완료 · 오탐 지정</div>
      </header>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end', justifyContent: 'space-between' }}>
        <div className="row" role="group" aria-label="상태 필터">
          {chips.map(([key, label, n]) => (
            <button key={key} className={filter === key ? 'chip on' : 'chip'} onClick={() => setFilter(key)}>
              {label} <span style={{ fontWeight: 600 }}>{n}</span>
            </button>
          ))}
        </div>
        <div className="row" style={{ alignItems: 'flex-end' }}>
          <div className="field" style={{ width: 140 }}><label htmlFor="lg">위험 등급</label>
            <select id="lg"><option>전체</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></div>
          <div className="field" style={{ width: 150 }}><label htmlFor="ls">시작일</label><input id="ls" type="date" defaultValue="2026-10-20" /></div>
          <div className="field" style={{ width: 150 }}><label htmlFor="le">종료일</label><input id="le" type="date" defaultValue="2026-10-20" /></div>
          <button className="btn pri">검색</button>
        </div>
      </div>

      <div className="card" style={{ padding: '8px 0' }}>
        <div className="scroll">
          <table>
            <thead><tr><th>경보 ID</th><th>발생 시각</th><th>위험 등급</th><th>탐지 내용</th><th>상태</th><th>오탐</th><th><span className="sr-only">처리</span></th></tr></thead>
            <tbody>
              {all.filter(match).map((a) => (
                <tr key={a.id} className={a.isFp ? 'fp' : undefined}>
                  <td className="mono">{a.id}</td>
                  <td className="mono">{a.time}</td>
                  <td><span className={`b ${a.cls}`}>{a.grade}</span></td>
                  <td style={{ whiteSpace: 'normal', minWidth: 260 }}>
                    <div>{a.title}</div>
                    <div className="muted small">규칙: <a href="#rules">{a.rule}</a></div>
                  </td>
                  <td><span className={`b ${STATE_CLS[a.s]}`}>{STATE_NAMES[a.s]}</span></td>
                  <td>{a.isFp && <span className="b info">오탐</span>}</td>
                  <td style={{ textAlign: 'right' }}>
                    {a.s < 2 && <><button className="btn sm" onClick={() => advance(a.i)}>{NEXT_LABELS[a.s]}</button>{' '}</>}
                    <button className="btn sm" onClick={() => setFp({ ...fp, [a.i]: !a.isFp })}>{a.isFp ? '오탐 해제' : '오탐 지정'}</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  )
}
