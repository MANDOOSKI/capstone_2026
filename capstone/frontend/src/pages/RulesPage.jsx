import { useEffect, useState } from 'react'
import { api } from '../api.js'

const SEVERITIES = [
  { code: 'CRITICAL', label: 'Critical', cls: 'crit' },
  { code: 'HIGH', label: 'High', cls: 'high' },
  { code: 'MEDIUM', label: 'Medium', cls: 'med' },
  { code: 'LOW', label: 'Low', cls: 'low' },
  { code: 'INFO', label: 'Info', cls: 'info' },
]
const METHODS = [
  { code: 'THRESHOLD', label: '반복 행위', option: '반복 행위 탐지 (시간 내 횟수)' },
  { code: 'CONDITION', label: '조건 기반', option: '조건 기반 탐지 (패턴 일치)' },
]
const GROUPS = [
  { code: 'SOURCE_IP', label: '출발지 IP' },
  { code: 'USER_ACCOUNT', label: '사용자 계정' },
  { code: 'TARGET', label: '수집 대상' },
]
const ALERT_STATUS = { NEW: '미확인', ACK: '확인', RESOLVED: '처리 완료' }
const EMPTY_FORM = {
  name: '', description: '', detect_method: 'THRESHOLD', log_type_code: 'AUTH', event_type_code: '',
  group_by: 'SOURCE_IP', window_min: '5', threshold_count: '10', severity: 'HIGH',
}

const sev = (code) => SEVERITIES.find((s) => s.code === code) ?? { label: code, cls: 'info' }
const methodName = (code) => METHODS.find((m) => m.code === code)?.label ?? code
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')

const twoCol = { display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }

export default function RulesPage({ me }) {
  // 영역5 보강(D1): 규칙 변경은 ADMIN 만. 화면 처리는 편의용이고 최종 판정은 서버
  const isAdmin = me?.role === 'ADMIN'
  const [tab, setTab] = useState('rules')
  const [rules, setRules] = useState([])
  const [logTypes, setLogTypes] = useState([])
  const [eventTypes, setEventTypes] = useState([])
  const [form, setForm] = useState(EMPTY_FORM)
  const [editing, setEditing] = useState(null)   // 수정 중인 규칙 (null이면 등록)
  const [error, setError] = useState('')
  const [threats, setThreats] = useState([])
  const [sel, setSel] = useState(null)           // 선택한 위협 이벤트 ID
  const [detail, setDetail] = useState(null)

  async function loadRules() {
    try {
      setRules(await api('/rules'))
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => {
    loadRules()
    Promise.all([api('/codes/log-types'), api('/codes/event-types')])
      .then(([l, e]) => { setLogTypes(l); setEventTypes(e) })
      .catch((e) => setError(e.message))
  }, [])

  useEffect(() => {
    if (tab !== 'results') return
    api('/threats?size=100')
      .then((page) => {
        setThreats(page.content)
        if (page.content.length && !page.content.some((t) => t.threat_id === sel)) setSel(page.content[0].threat_id)
      })
      .catch((e) => setError(e.message))
  }, [tab])

  useEffect(() => {
    if (sel == null) return
    setDetail(null)
    api(`/threats/${sel}`).then(setDetail).catch((e) => setError(e.message))
  }, [sel])

  const change = (e) => setForm({ ...form, [e.target.name]: e.target.value })
  const threshold = form.detect_method === 'THRESHOLD'

  function startNew() {
    setTab('rules')
    setEditing(null)
    setForm(EMPTY_FORM)
    setError('')
  }

  function startEdit(r) {
    setEditing(r)
    setError('')
    setForm({
      name: r.name, description: r.description ?? '', detect_method: r.detect_method,
      log_type_code: r.log_type_code ?? '', event_type_code: r.event_type_code ?? '',
      group_by: r.group_by ?? '',
      window_min: r.time_window_sec ? String(r.time_window_sec / 60) : '5',
      threshold_count: r.threshold_count ? String(r.threshold_count) : '10',
      severity: r.severity,
    })
  }

  async function submit(e) {
    e.preventDefault()
    // 폼에 없는 항목(추가 조건 · 예외 · 중복 억제 · ATT&CK)은 수정 시 기존 값을 유지
    const base = editing
      ? { conditions: editing.conditions, exceptions: editing.exceptions, suppress_sec: editing.suppress_sec, mitre_technique: editing.mitre_technique }
      : {}
    const payload = {
      ...base,
      name: form.name, description: form.description, detect_method: form.detect_method,
      log_type_code: form.log_type_code, event_type_code: form.event_type_code, group_by: form.group_by,
      time_window_sec: threshold ? Math.round(Number(form.window_min) * 60) : null,
      threshold_count: threshold ? form.threshold_count : null,
      severity: form.severity,
    }
    try {
      if (editing) await api(`/rules/${editing.rule_id}`, { method: 'PUT', body: JSON.stringify(payload) })
      else await api('/rules', { method: 'POST', body: JSON.stringify(payload) })
      startNew()
      loadRules()
    } catch (err) {
      setError(err.message)
    }
  }

  async function toggle(r) {
    try {
      await api(`/rules/${r.rule_id}/active`, { method: 'PATCH', body: JSON.stringify({ is_active: !r.is_active }) })
      loadRules()
    } catch (e) {
      setError(e.message)
    }
  }

  async function remove(r) {
    if (!confirm(`'${r.name}' 규칙을 삭제할까요?\n삭제된 규칙은 탐지에 적용되지 않으며, 과거 탐지 결과는 보존됩니다.`)) return
    try {
      await api(`/rules/${r.rule_id}`, { method: 'DELETE' })
      if (editing?.rule_id === r.rule_id) startNew()
      loadRules()
    } catch (e) {
      setError(e.message)
    }
  }

  const eventOptions = eventTypes.filter((t) => !form.log_type_code || t.log_type_code === form.log_type_code)

  return (
    <>
      <header className="page-header">
        <div>
          <h1>위협 탐지 규칙</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>활성화된 규칙만 정규화 이벤트에 적용 · 조건 충족 시 위협 이벤트와 경보 생성</div>
        </div>
        {isAdmin && <button className="btn pri" onClick={startNew}>규칙 등록</button>}
      </header>

      <div className="tabs" role="tablist" aria-label="탐지 탭">
        <button role="tab" className={tab === 'rules' ? 'on' : ''} onClick={() => setTab('rules')}>탐지 규칙 <span className="muted">{rules.length}</span></button>
        <button role="tab" className={tab === 'results' ? 'on' : ''} onClick={() => setTab('results')}>탐지 결과</button>
      </div>

      {error && <p className="error" role="alert">{error}</p>}

      {tab === 'rules' && (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px', padding: '8px 0' }}>
            <div className="scroll">
              <table>
                <thead><tr><th>규칙 이름</th><th>탐지 방식</th><th>조건 · 임계값</th><th>기본 등급</th><th>상태</th><th><span className="sr-only">작업</span></th></tr></thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.rule_id} className={editing?.rule_id === r.rule_id ? 'sel' : undefined}>
                      <td><div style={{ fontWeight: 600 }}>{r.name}</div><div className="muted small">{r.description}</div></td>
                      <td>{methodName(r.detect_method)}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{r.condition_text}</td>
                      <td><span className={`b ${sev(r.severity).cls}`}>{sev(r.severity).label}</span></td>
                      <td>
                        {isAdmin ? (
                          <button className={r.is_active ? 'sw on' : 'sw'} aria-pressed={r.is_active} onClick={() => toggle(r)}>
                            <span className="track"><span className="knob" /></span>{r.is_active ? '활성' : '비활성'}
                          </button>
                        ) : <span className={`b ${r.is_active ? 'ok' : 'info'}`}>{r.is_active ? '활성' : '비활성'}</span>}
                      </td>
                      <td style={{ textAlign: 'right' }}>{isAdmin && <><button className="btn sm" onClick={() => startEdit(r)}>수정</button>{' '}<button className="btn sm danger" onClick={() => remove(r)}>삭제</button></>}</td>
                    </tr>
                  ))}
                  {!rules.length && <tr><td colSpan={6} className="muted">등록된 탐지 규칙이 없습니다.</td></tr>}
                </tbody>
              </table>
            </div>
          </div>
          {!isAdmin ? (
            <div className="card" style={{ flex: '1 1 340px' }}>
              <p className="muted" style={{ margin: 0 }}>탐지 규칙 변경은 관리자만 할 수 있습니다</p>
            </div>
          ) : (
          <form className="card stack" style={{ flex: '1 1 340px', gap: 12 }} aria-label={editing ? '탐지 규칙 수정' : '탐지 규칙 등록'} onSubmit={submit}>
            <h2>{editing ? `규칙 수정 (v${editing.version})` : '규칙 등록'}</h2>
            <div className="field"><label htmlFor="rn">규칙 이름 (필수)</label><input id="rn" name="name" type="text" required maxLength={100} placeholder="예: SSH 반복 인증 실패" value={form.name} onChange={change} /></div>
            <div className="field"><label htmlFor="rd">설명</label><textarea id="rd" name="description" maxLength={500} placeholder="규칙의 목적" style={{ minHeight: 64 }} value={form.description} onChange={change} /></div>
            <div className="field"><label htmlFor="rk">탐지 방식</label>
              <select id="rk" name="detect_method" value={form.detect_method}
                      onChange={(e) => setForm({ ...form, detect_method: e.target.value,
                        group_by: e.target.value === 'THRESHOLD' && !form.group_by ? 'SOURCE_IP' : form.group_by })}>
                {METHODS.map((m) => <option key={m.code} value={m.code}>{m.option}</option>)}
              </select></div>
            <div style={twoCol}>
              <div className="field"><label htmlFor="rt">로그 유형</label>
                <select id="rt" name="log_type_code" value={form.log_type_code}
                        onChange={(e) => setForm({ ...form, log_type_code: e.target.value, event_type_code: '' })}>
                  <option value="">전체</option>
                  {logTypes.map((t) => <option key={t.log_type_code} value={t.log_type_code}>{t.name}</option>)}
                </select></div>
              <div className="field"><label htmlFor="re">이벤트 유형</label>
                <select id="re" name="event_type_code" value={form.event_type_code} onChange={change}>
                  <option value="">전체</option>
                  {eventOptions.map((t) => <option key={t.event_type_code} value={t.event_type_code}>{t.event_type_code}</option>)}
                </select></div>
            </div>
            <div className="field"><label htmlFor="rg">그룹 기준</label>
              <select id="rg" name="group_by" value={form.group_by} onChange={change}>
                {!threshold && <option value="">없음 (호스트 기준)</option>}
                {GROUPS.map((g) => <option key={g.code} value={g.code}>{g.label}</option>)}
              </select></div>
            <div style={twoCol}>
              <div className="field"><label htmlFor="rw">시간 창 (분)</label><input id="rw" name="window_min" type="number" min="1" disabled={!threshold} value={form.window_min} onChange={change} /></div>
              <div className="field"><label htmlFor="rc">임계 횟수 (초과 시 탐지)</label><input id="rc" name="threshold_count" type="number" min="1" disabled={!threshold} value={form.threshold_count} onChange={change} /></div>
            </div>
            <div className="field"><label htmlFor="rgr">기본 위험 등급</label>
              <select id="rgr" name="severity" value={form.severity} onChange={change}>
                {SEVERITIES.map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}
              </select></div>
            <div className="row" style={{ justifyContent: 'flex-end' }}><button type="button" className="btn" onClick={startNew}>취소</button><button type="submit" className="btn pri">{editing ? '저장' : '등록'}</button></div>
          </form>
          )}
        </div>
      )}

      {tab === 'results' && (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px', padding: '8px 0' }}>
            <div className="scroll">
              <table>
                <thead><tr><th>탐지 시각</th><th>규칙</th><th>대상</th><th>위험 등급</th></tr></thead>
                <tbody>
                  {threats.map((d) => (
                    <tr key={d.threat_id} className={d.threat_id === sel ? 'sel' : undefined} onClick={() => setSel(d.threat_id)} style={{ cursor: 'pointer' }}>
                      <td className="mono">{formatTime(d.detected_at)}</td><td>{d.rule_name}</td><td className="mono">{d.group_key_masked ? <span className="muted">(숨김)</span> : (d.group_key ?? '-')}</td><td><span className={`b ${sev(d.severity).cls}`}>{sev(d.severity).label}</span></td>
                    </tr>
                  ))}
                  {!threats.length && <tr><td colSpan={4} className="muted">탐지된 위협이 없습니다.</td></tr>}
                </tbody>
              </table>
            </div>
          </div>
          {detail && (
            <div className="card stack" style={{ flex: '1 1 380px' }}>
              <h2>탐지 근거</h2>
              <div style={{ display: 'grid', gridTemplateColumns: '96px minmax(0, 1fr)', gap: '6px 12px', fontSize: 13 }}>
                <span className="muted">규칙</span><span>{detail.threat.rule_name} <span className="muted small">v{detail.rule_version}</span></span>
                <span className="muted">적용 조건</span><span className="mono">{detail.evidence?.cond ?? '-'}</span>
                <span className="muted">관측값</span><span className="mono" style={{ color: '#FFB677' }}>{detail.evidence?.observed_masked ? '(숨김)' : (detail.evidence?.observed ?? '-')}</span>
                <span className="muted">경보</span>
                <span>{detail.alert ? <a href="#alerts">{detail.alert.alert_no} ({ALERT_STATUS[detail.alert.status]}{detail.alert.is_false_positive ? ' · 오탐' : ''})</a> : '경보 없음 (경보 정책)'}</span>
              </div>
              <div className="field"><label>관련 로그 원문 (최근 {detail.logs.length}건 / 전체 {detail.linked_log_count}건)</label>
                {detail.logs.some((l) => l.masked)
                  ? <p className="muted" role="status" style={{ margin: 0 }}>원문은 분석가 이상만 볼 수 있습니다</p>
                  : <pre className="code">{detail.logs.map((l) => l.raw_message ?? '(원문 없음)').join('\n')}</pre>}</div>
            </div>
          )}
        </div>
      )}
    </>
  )
}
