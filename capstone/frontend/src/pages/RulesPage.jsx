import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { PageNumbers, SizeSelect, hashQuery, usePaged } from './ListPager.jsx'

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
// 조건 필드 · 연산자 (서버 검증: backend/services/rules.py FIELDS · OPS). extra.* 는 파싱 규칙이 뽑은 값
// message = 로그 원문 한 줄. 파싱 규칙이 없는 로그도 내용(포함 · 정규식)으로 잡는다
const FIELDS = ['message', 'source_ip', 'dest_ip', 'dest_port', 'user_account', 'host_name', 'target_id', 'event_time', 'extra.']
const MESSAGE_OPS = ['contains', 'regex']
const opsFor = (field) => field === 'event_time' ? OPS.filter((o) => HOUR_OPS.includes(o.code))
  : field === 'message' ? OPS.filter((o) => MESSAGE_OPS.includes(o.code))
  : OPS.filter((o) => !HOUR_OPS.includes(o.code))
const OPS = [
  { code: 'eq', label: '같음', hint: '값' },
  { code: 'ne', label: '다름', hint: '값' },
  { code: 'contains', label: '포함', hint: '찾을 문자열' },
  { code: 'regex', label: '정규식', hint: '예: ^admin' },
  { code: 'in', label: '목록 중 하나', hint: '쉼표로 구분: 1, 2' },
  { code: 'between', label: '범위 안', hint: '시작-끝 (끝 제외): 1-1024' },
  { code: 'not_between', label: '범위 밖', hint: '시작-끝: 1-1024' },
  { code: 'hour_between', label: '시각 범위 안', hint: '시-시 (KST): 9-18' },
  { code: 'hour_not_between', label: '시각 범위 밖', hint: '시-시 (KST): 9-18' },
]
const HOUR_OPS = ['hour_between', 'hour_not_between']
const splitList = (text) => text.split(',').map((x) => x.trim()).filter(Boolean)
// 서버 값 → 폼 행 (목록은 쉼표 문자열로). orig: 손대지 않은 목록은 원래 값 그대로 보낸다(요소 안의 쉼표 · 공백 보존)
const toCondRows = (list) => (list ?? []).map((c) => {
  const value = Array.isArray(c.value) ? c.value.join(', ') : String(c.value ?? '')
  return { field: c.field, op: c.op, value, orig: { op: c.op, value, list: c.value } }
})
const toExceptRows = (obj) => Object.entries(obj ?? {}).map(([field, values]) => {
  const value = (values ?? []).join(', ')
  return { field, value, orig: { value, list: values ?? [] } }
})
// 폼 행 → 목록. 원래 목록에서 바뀌지 않았으면 원래 값을 쓴다
const rowList = (row) => (row.orig && row.orig.value === row.value && Array.isArray(row.orig.list) ? row.orig.list : splitList(row.value))
const ALERT_STATUS = { NEW: '미확인', ACK: '확인', RESOLVED: '처리 완료' }
const EMPTY_FORM = {
  name: '', description: '', detect_method: 'THRESHOLD', log_type_code: 'AUTH', event_type_code: '',
  group_by: 'SOURCE_IP', window_min: '5', threshold_count: '10', severity: 'HIGH',
  conditions: [], exceptions: [], suppress_sec: '0', mitre_technique: '',
}

const sev = (code) => SEVERITIES.find((s) => s.code === code) ?? { label: code, cls: 'info' }
const methodName = (code) => METHODS.find((m) => m.code === code)?.label ?? code
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')

const condRow = { display: 'grid', gridTemplateColumns: 'minmax(0, 1.2fr) minmax(0, 1fr) minmax(0, 1.4fr) auto', gap: 6, marginBottom: 6 }
const exceptRow = { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 2fr) auto', gap: 6, marginBottom: 6 }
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
  // 등록 · 수정은 별도 페이지: #rules?new / #rules?edit=<id>
  const readRoute = () => { const q = hashQuery(); return q.has('new') ? 'new' : (Number(q.get('edit')) || null) }
  const [route, setRoute] = useState(readRoute)
  const paged = usePaged(rules)

  useEffect(() => {
    const onHash = () => setRoute(readRoute())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  // 페이지가 바뀌면 폼을 채운다. 수정 중 목록이 다시 와도 입력 중인 값은 덮지 않는다
  useEffect(() => {
    setError('')
    if (route === 'new') { setEditing(null); setForm(EMPTY_FORM) }
    else if (route) { const r = rules.find((x) => x.rule_id === route); if (r && editing?.rule_id !== r.rule_id) fillForm(r) }
  }, [route, rules])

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

  const goList = () => { location.hash = 'rules' }
  const startNew = () => { location.hash = 'rules?new' }
  const startEdit = (r) => { location.hash = `rules?edit=${r.rule_id}` }

  function fillForm(r) {
    setEditing(r)
    setError('')
    setForm({
      name: r.name, description: r.description ?? '', detect_method: r.detect_method,
      log_type_code: r.log_type_code ?? '', event_type_code: r.event_type_code ?? '',
      group_by: r.group_by ?? '',
      window_min: r.time_window_sec ? String(r.time_window_sec / 60) : '5',
      threshold_count: r.threshold_count ? String(r.threshold_count) : '10',
      severity: r.severity,
      conditions: toCondRows(r.conditions), exceptions: toExceptRows(r.exceptions),
      suppress_sec: String(r.suppress_sec ?? 0), mitre_technique: r.mitre_technique ?? '',
    })
  }

  // 조건 · 예외 행 편집 (key: 'conditions' | 'exceptions')
  const setRow = (key, i, patch) => setForm({ ...form, [key]: form[key].map((row, j) => (j === i ? { ...row, ...patch } : row)) })
  const addRow = (key, row) => setForm({ ...form, [key]: [...form[key], row] })
  const removeRow = (key, i) => setForm({ ...form, [key]: form[key].filter((_, j) => j !== i) })

  async function submit(e) {
    e.preventDefault()
    // 값은 자르지 않는다 (regex · contains 의 앞뒤 공백도 조건이다). 서버도 그대로 저장
    const conditions = form.conditions.map((c) => ({
      field: c.field.trim(), op: c.op,
      value: c.op === 'in' ? (c.orig?.op === 'in' ? rowList(c) : splitList(c.value)) : c.value,
    }))
    const exceptions = {}
    for (const x of form.exceptions) {
      const field = x.field.trim()
      if (field) exceptions[field] = [...(exceptions[field] ?? []), ...rowList(x)]
    }
    const payload = {
      conditions, exceptions, suppress_sec: form.suppress_sec === '' ? 0 : form.suppress_sec,
      mitre_technique: form.mitre_technique,
      name: form.name, description: form.description, detect_method: form.detect_method,
      log_type_code: form.log_type_code, event_type_code: form.event_type_code, group_by: form.group_by,
      time_window_sec: threshold ? Math.round(Number(form.window_min) * 60) : null,
      threshold_count: threshold ? form.threshold_count : null,
      severity: form.severity,
    }
    try {
      if (editing) await api(`/rules/${editing.rule_id}`, { method: 'PUT', body: JSON.stringify(payload) })
      else await api('/rules', { method: 'POST', body: JSON.stringify(payload) })
      goList()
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
        {isAdmin && !route && <button className="btn pri" onClick={startNew}>규칙 등록</button>}
      </header>

      {!route && <div className="tabs" role="tablist" aria-label="탐지 탭">
        <button role="tab" className={tab === 'rules' ? 'on' : ''} onClick={() => setTab('rules')}>탐지 규칙 <span className="muted">{rules.length}</span></button>
        <button role="tab" className={tab === 'results' ? 'on' : ''} onClick={() => setTab('results')}>탐지 결과</button>
      </div>}

      {error && <p className="error" role="alert">{error}</p>}

      {!route && tab === 'rules' && (
        <div className="split">
          <div className="card" style={{ flex: '1 1 100%', padding: '8px 0' }}>
            <div className="card-head" style={{ padding: '4px 12px 0', marginBottom: 4 }}>
              <span className="muted small">활성 {rules.filter((r) => r.is_active).length} / 전체 {rules.length}</span>
              <SizeSelect p={paged} />
            </div>
            <div className="scroll">
              <table>
                <thead><tr><th>규칙 이름</th><th>탐지 방식</th><th>조건 · 임계값</th><th>기본 등급</th><th>상태</th><th><span className="sr-only">작업</span></th></tr></thead>
                <tbody>
                  {paged.rows.map((r) => (
                    <tr key={r.rule_id}>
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
                      <td className="act" style={{ textAlign: 'right' }}>{isAdmin && <><button className="btn sm" onClick={() => startEdit(r)}>수정</button>{' '}<button className="btn sm danger" onClick={() => remove(r)}>삭제</button></>}</td>
                    </tr>
                  ))}
                  {!rules.length && <tr><td colSpan={6} className="muted">등록된 탐지 규칙이 없습니다.</td></tr>}
                </tbody>
              </table>
            </div>
            <PageNumbers p={paged} />
          </div>
        </div>
      )}

      {route && (
        <div className="split">
          {!isAdmin ? (
            <div className="card" style={{ flex: '1 1 100%' }}>
              <p className="muted" style={{ margin: 0 }}>탐지 규칙 변경은 관리자만 할 수 있습니다</p>
            </div>
          ) : (
          <form className="card stack" style={{ flex: '1 1 100%', maxWidth: 820, gap: 12 }} aria-label={editing ? '탐지 규칙 수정' : '탐지 규칙 등록'} onSubmit={submit}>
            <div className="card-head" style={{ marginBottom: 0 }}>
              <h2>{editing ? `규칙 수정 (v${editing.version})` : '규칙 등록'}</h2>
              <button type="button" className="btn sm" onClick={goList}>← 목록으로</button>
            </div>
            {route !== 'new' && !editing && <p className="muted" role="status">규칙을 불러오는 중이거나 찾을 수 없습니다.</p>}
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
            <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
              <legend>추가 조건 <span className="muted small">(모두 만족해야 탐지)</span></legend>
              {form.conditions.map((c, i) => {
                const op = OPS.find((o) => o.code === c.op)
                return (
                  <div key={i} style={condRow}>
                    <input aria-label={`조건 ${i + 1} 필드`} list="rule-fields" required maxLength={100} placeholder="필드 (예: extra.sid)"
                           value={c.field} onChange={(e) => {
                             const allowed = opsFor(e.target.value).map((o) => o.code)
                             setRow('conditions', i, { field: e.target.value, op: allowed.includes(c.op) ? c.op : allowed[0] })
                           }} />
                    <select aria-label={`조건 ${i + 1} 연산자`} value={c.op} onChange={(e) => setRow('conditions', i, { op: e.target.value })}>
                      {opsFor(c.field).map((o) => <option key={o.code} value={o.code}>{o.label}</option>)}
                    </select>
                    <input aria-label={`조건 ${i + 1} 값`} required placeholder={op?.hint} value={c.value}
                           onChange={(e) => setRow('conditions', i, { value: e.target.value })} />
                    <button type="button" className="btn sm" aria-label={`조건 ${i + 1} 삭제`} onClick={() => removeRow('conditions', i)}>✕</button>
                  </div>
                )
              })}
              <datalist id="rule-fields">{FIELDS.map((f) => <option key={f} value={f} />)}</datalist>
              <p className="muted small" style={{ margin: 0 }}>
                <code>message</code> = 로그 원문 한 줄(포함 · 정규식만, 앞부분만 검사: 설정 detect.match_max_chars, 기본 1024자). 파싱 규칙이 없는 로그도 내용으로 잡습니다.
              </p>
              <div><button type="button" className="btn sm" onClick={() => addRow('conditions', { field: '', op: 'eq', value: '' })}>조건 추가</button></div>
            </fieldset>
            <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
              <legend>예외 <span className="muted small">(값이 목록 중 하나면 탐지 제외 · IP 필드는 CIDR 가능)</span></legend>
              {form.exceptions.map((x, i) => (
                <div key={i} style={exceptRow}>
                  <input aria-label={`예외 ${i + 1} 필드`} list="rule-fields" required maxLength={100} placeholder="필드 (예: source_ip)"
                         value={x.field} onChange={(e) => setRow('exceptions', i, { field: e.target.value })} />
                  <input aria-label={`예외 ${i + 1} 값`} required placeholder="쉼표로 구분: 10.0.0.0/8, 192.168.1.5" value={x.value}
                         onChange={(e) => setRow('exceptions', i, { value: e.target.value })} />
                  <button type="button" className="btn sm" aria-label={`예외 ${i + 1} 삭제`} onClick={() => removeRow('exceptions', i)}>✕</button>
                </div>
              ))}
              <div><button type="button" className="btn sm" onClick={() => addRow('exceptions', { field: 'source_ip', value: '' })}>예외 추가</button></div>
            </fieldset>
            <div style={twoCol}>
              <div className="field"><label htmlFor="rs">중복 억제 (초)</label><input id="rs" name="suppress_sec" type="number" min="0" value={form.suppress_sec} onChange={change} /></div>
              <div className="field"><label htmlFor="rm">ATT&amp;CK 기법</label><input id="rm" name="mitre_technique" type="text" maxLength={20} placeholder="예: T1110" value={form.mitre_technique} onChange={change} /></div>
            </div>
            <div className="field"><label htmlFor="rgr">기본 위험 등급</label>
              <select id="rgr" name="severity" value={form.severity} onChange={change}>
                {SEVERITIES.map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}
              </select></div>
            <div className="row" style={{ justifyContent: 'flex-end' }}><button type="button" className="btn" onClick={goList}>취소</button><button type="submit" className="btn pri">{editing ? '저장' : '등록'}</button></div>
          </form>
          )}
        </div>
      )}

      {!route && tab === 'results' && (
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
