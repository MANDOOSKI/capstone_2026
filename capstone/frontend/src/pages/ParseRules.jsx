import { useEffect, useState } from 'react'
import { api } from '../api.js'

// 파싱 규칙 목록 · 등록 · 수정 · 사용/중지 · 시험 (LogsPage '변환 결과' 탭). 변경은 ADMIN 만, 최종 판정은 서버.
// 서버: routes/logs.py /api/logs/rules, services/parse_rules.py
const STD_FIELDS = [
  ['source_ip', '출발지 IP'], ['dest_ip', '목적지 IP'], ['dest_port', '목적지 포트'],
  ['user_account', '사용자 계정'], ['host_name', '호스트 이름'],
]
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const EMPTY = {
  name: '', category: '', log_type_code: 'SYSTEM', event_type_code: '', priority: '500',
  program_pattern: '', match_pattern: '', extract_pattern: '', time_format: '', mapping: [],
}
const EMPTY_TYPE = { event_type_code: '', name: '', attack_type: '', default_severity: 'INFO' }
const half = { display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }
const mapRow = { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) auto', gap: 6, marginBottom: 6 }
// 추출 패턴의 (?P<이름>...) 그룹 이름 (매핑 후보 안내용)
const groupNames = (pattern) => [...new Set([...pattern.matchAll(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/g)].map((m) => m[1]))]
// 바꿀 수 없는 규칙: SIEM 자체 기록 · 마지막 안전망 (서버 parse_rules._protected 와 같음)
const locked = (r) => r.category === 'SIEM_AUDIT' || r.priority > 31999

export default function ParseRules({ isAdmin, logTypes }) {
  const [rules, setRules] = useState([])
  const [eventTypes, setEventTypes] = useState([])
  const [form, setForm] = useState(null)        // null 이면 편집 닫힘
  const [editingId, setEditingId] = useState(null)
  const [seedName, setSeedName] = useState(false)   // 시드 규칙은 이름을 바꿀 수 없다 (서버도 막음)
  const [sample, setSample] = useState('')
  const [result, setResult] = useState(null)
  const [newType, setNewType] = useState(null)
  const [error, setError] = useState('')

  const load = () => api('/logs/rules').then(setRules).catch((e) => setError(e.message))
  const loadTypes = () => api('/logs/event-types').then(setEventTypes).catch(() => {})
  useEffect(() => { load(); loadTypes() }, [])

  const showPattern = rules.some((r) => 'match_pattern' in r)   // 서버가 VIEWER 에게는 패턴을 주지 않는다
  const change = (e) => setForm({ ...form, [e.target.name]: e.target.value })

  function open(r) {
    setError(''); setResult(null); setNewType(null)
    if (!r) { setEditingId(null); setSeedName(false); setForm(EMPTY); return }
    setEditingId(r.parse_rule_id)
    setSeedName(Boolean(r.is_seed))
    setForm({
      name: r.name, category: r.category, log_type_code: r.log_type_code, event_type_code: r.event_type_code ?? '',
      priority: String(r.priority), program_pattern: r.program_pattern ?? '', match_pattern: r.match_pattern ?? '',
      extract_pattern: r.extract_pattern ?? '', time_format: r.time_format ?? '',
      mapping: Object.entries(r.field_mapping ?? {}).filter(([k]) => !k.startsWith('_')).map(([group, field]) => ({ group, field })),
    })
  }

  function payload() {
    const field_mapping = {}
    for (const m of form.mapping) if (m.group.trim()) field_mapping[m.group.trim()] = m.field
    const { mapping, ...rest } = form
    return { ...rest, priority: Number(form.priority), field_mapping }
  }

  async function save(e) {
    e.preventDefault()
    setError('')
    try {
      if (editingId) await api(`/logs/rules/${editingId}`, { method: 'PUT', body: JSON.stringify(payload()) })
      else await api('/logs/rules', { method: 'POST', body: JSON.stringify(payload()) })
      setForm(null); setEditingId(null); setResult(null)
      load()
    } catch (err) { setError(err.message) }
  }

  async function runTest() {
    setError(''); setResult(null)
    try {
      setResult(await api('/logs/rules/test', {
        method: 'POST', body: JSON.stringify({ ...payload(), parse_rule_id: editingId, sample }),
      }))
    } catch (err) { setError(err.message) }
  }

  async function toggle(r) {
    try {
      await api(`/logs/rules/${r.parse_rule_id}/active`, { method: 'PATCH', body: JSON.stringify({ is_active: !r.is_active }) })
      load()
    } catch (err) { setError(err.message) }
  }

  async function addType(e) {
    e.preventDefault()
    setError('')
    try {
      const t = await api('/logs/event-types', { method: 'POST', body: JSON.stringify({ ...newType, log_type_code: form.log_type_code }) })
      await loadTypes()
      setForm({ ...form, event_type_code: t.event_type_code })
      setNewType(null)
    } catch (err) { setError(err.message) }
  }

  const setMap = (i, patch) => setForm({ ...form, mapping: form.mapping.map((m, j) => (j === i ? { ...m, ...patch } : m)) })
  const groups = form ? groupNames(form.extract_pattern) : []

  return (
    <details style={{ marginTop: 16 }} open={form != null || undefined}>
      <summary style={{ cursor: 'pointer' }}>파싱 규칙 ({rules.length}){isAdmin ? '' : ' · 조회 전용'}</summary>
      {error && <p className="error" role="alert" style={{ marginTop: 8 }}>{error}</p>}
      {isAdmin && !form && <div style={{ marginTop: 8 }}><button className="btn sm pri" onClick={() => open(null)}>파싱 규칙 등록</button></div>}

      {form && (
        <form className="card stack" style={{ marginTop: 12, gap: 12 }} aria-label={editingId ? '파싱 규칙 수정' : '파싱 규칙 등록'} onSubmit={save}>
          <h2 style={{ margin: 0 }}>{editingId ? '파싱 규칙 수정' : '파싱 규칙 등록'}</h2>
          <p className="muted small" style={{ margin: 0 }}>
            로그 한 줄 → ① 프로그램 패턴(헤더의 program 이름) → ② 판별 패턴(이 규칙 대상인지) → ③ 추출 패턴의 (?P&lt;이름&gt;…) 그룹으로 값을 잘라
            → 매핑한 그룹은 공통 칸, 나머지는 extra.이름 으로 저장. 우선순위가 작은 규칙부터 시도하고 처음 맞는 규칙 하나만 적용합니다.
            저장하면 30초 안에 파서에 반영되고, 웹에서 고친 규칙은 업그레이드 때 덮어쓰지 않습니다.
          </p>
          <div style={half}>
            <div className="field"><label htmlFor="pr-name">규칙 이름 (필수)</label><input id="pr-name" name="name" required maxLength={100} value={form.name} onChange={change} readOnly={seedName} title={seedName ? '기본 규칙은 이름을 바꿀 수 없습니다' : undefined} placeholder="예: Squid 접근 거부" /></div>
            <div className="field"><label htmlFor="pr-cat">분류</label><input id="pr-cat" name="category" required maxLength={30} list="pr-cats" value={form.category} onChange={change} placeholder="예: NETWORK_FW" />
              <datalist id="pr-cats">{[...new Set(rules.map((r) => r.category))].filter((c) => c !== 'SIEM_AUDIT').map((c) => <option key={c} value={c} />)}</datalist></div>
          </div>
          <div style={half}>
            <div className="field"><label htmlFor="pr-lt">로그 유형</label>
              <select id="pr-lt" name="log_type_code" value={form.log_type_code} onChange={change}>
                {logTypes.map((t) => <option key={t.log_type_code} value={t.log_type_code}>{t.name}</option>)}
              </select></div>
            <div className="field"><label htmlFor="pr-et">이벤트 유형 (맞으면 붙일 이름)</label>
              <div className="row" style={{ gap: 6 }}>
                <select id="pr-et" name="event_type_code" required value={form.event_type_code} onChange={change}>
                  <option value="">선택</option>
                  {eventTypes.filter((t) => !t.event_type_code.startsWith('siren_') && (t.log_type_code === form.log_type_code || t.event_type_code === form.event_type_code))
                    .map((t) => <option key={t.event_type_code} value={t.event_type_code}>{t.event_type_code} · {t.name}</option>)}
                </select>
                <button type="button" className="btn sm" onClick={() => setNewType(newType ? null : EMPTY_TYPE)}>새 유형</button>
              </div></div>
          </div>
          {newType && (
            <div className="card" style={{ background: 'var(--bg)' }}>
              <div style={half}>
                <div className="field"><label htmlFor="nt-code">유형 코드</label><input id="nt-code" maxLength={50} placeholder="예: proxy_denied" value={newType.event_type_code} onChange={(e) => setNewType({ ...newType, event_type_code: e.target.value })} /></div>
                <div className="field"><label htmlFor="nt-name">이름</label><input id="nt-name" maxLength={100} placeholder="예: 프록시 접근 거부" value={newType.name} onChange={(e) => setNewType({ ...newType, name: e.target.value })} /></div>
                <div className="field"><label htmlFor="nt-att">공격 유형 (비우면 공격 통계 제외)</label><input id="nt-att" maxLength={50} value={newType.attack_type} onChange={(e) => setNewType({ ...newType, attack_type: e.target.value })} /></div>
                <div className="field"><label htmlFor="nt-sev">기본 등급</label>
                  <select id="nt-sev" value={newType.default_severity} onChange={(e) => setNewType({ ...newType, default_severity: e.target.value })}>
                    {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                  </select></div>
              </div>
              <div className="row" style={{ justifyContent: 'flex-end', marginTop: 8 }}><button type="button" className="btn sm pri" onClick={addType}>유형 추가 ({form.log_type_code})</button></div>
            </div>
          )}
          <div style={half}>
            <div className="field"><label htmlFor="pr-pri">우선순위 (1~31999, 작을수록 먼저)</label><input id="pr-pri" name="priority" type="number" min="1" max="31999" required value={form.priority} onChange={change} /></div>
            <div className="field"><label htmlFor="pr-prog">프로그램 패턴 (헤더 program 이름 · 비우면 헤더 없는 업로드 전용)</label><input id="pr-prog" name="program_pattern" className="mono" maxLength={200} value={form.program_pattern} onChange={change} placeholder="예: squid|squid3" /></div>
          </div>
          <div className="field"><label htmlFor="pr-match">판별 패턴 (본문 앞부분, 이 규칙 대상인지)</label><input id="pr-match" name="match_pattern" className="mono" required maxLength={2000} value={form.match_pattern} onChange={change} placeholder="예: ^\d{1,10}\.\d{3} +\d{1,10} \S{1,45} TCP_DENIED/" /></div>
          <div className="field"><label htmlFor="pr-ext">추출 패턴 ((?P&lt;이름&gt;…) 그룹, time 그룹은 발생 시각)</label><textarea id="pr-ext" name="extract_pattern" className="mono" required maxLength={2000} value={form.extract_pattern} onChange={change} /></div>
          <div className="field"><label htmlFor="pr-tf">시각 형식 (time 그룹이 있을 때, 비우면 자동)</label><input id="pr-tf" name="time_format" className="mono" maxLength={50} value={form.time_format} onChange={change} placeholder="예: %d/%b/%Y:%H:%M:%S %z 또는 EPOCH" /></div>
          <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
            <legend>필드 매핑 <span className="muted small">(그룹 → 공통 칸. 매핑하지 않은 그룹은 extra.그룹이름){groups.length ? ` · 그룹: ${groups.join(', ')}` : ''}</span></legend>
            {form.mapping.map((m, i) => (
              <div key={i} style={mapRow}>
                <input aria-label={`매핑 ${i + 1} 그룹`} list="pr-groups" required value={m.group} onChange={(e) => setMap(i, { group: e.target.value })} placeholder="그룹 이름" />
                <select aria-label={`매핑 ${i + 1} 공통 칸`} value={m.field} onChange={(e) => setMap(i, { field: e.target.value })}>
                  {STD_FIELDS.map(([v, l]) => <option key={v} value={v}>{l} ({v})</option>)}
                </select>
                <button type="button" className="btn sm" aria-label={`매핑 ${i + 1} 삭제`} onClick={() => setForm({ ...form, mapping: form.mapping.filter((_, j) => j !== i) })}>✕</button>
              </div>
            ))}
            <datalist id="pr-groups">{groups.map((g) => <option key={g} value={g} />)}</datalist>
            <div><button type="button" className="btn sm" onClick={() => setForm({ ...form, mapping: [...form.mapping, { group: '', field: 'source_ip' }] })}>매핑 추가</button></div>
          </fieldset>

          <div className="field"><label htmlFor="pr-sample">시험할 로그 한 줄 (Syslog 헤더 포함 · 저장 전 확인)</label>
            <textarea id="pr-sample" className="mono" maxLength={8192} value={sample} onChange={(e) => setSample(e.target.value)}
                      placeholder="<134>Dec 14 10:00:05 proxy squid[123]: 1702512005.123 45 10.0.0.5 TCP_DENIED/403 …" /></div>
          {result && (
            <div className="card" role="status" style={{ background: 'var(--bg)' }}>
              {result.ok ? (
                <>
                  <div><span className={`b ${result.this_rule ? 'ok' : 'med'}`}>{result.this_rule ? '이 규칙으로 정규화됨' : `다른 규칙이 먼저 받음: ${result.rule}`}</span></div>
                  <pre className="mono small" style={{ whiteSpace: 'pre-wrap', margin: '8px 0 0' }}>{JSON.stringify(result.event, null, 2)}</pre>
                </>
              ) : (
                <div><span className="b high">실패</span> {result.rule && <>{result.this_rule ? '이 규칙' : result.rule}: </>}{result.reason}</div>
              )}
            </div>
          )}
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn" onClick={runTest} disabled={!sample.trim()}>시험</button>
            <button type="button" className="btn" onClick={() => { setForm(null); setEditingId(null); setResult(null) }}>취소</button>
            <button type="submit" className="btn pri">{editingId ? '저장' : '등록'}</button>
          </div>
        </form>
      )}

      <div className="scroll" style={{ marginTop: 8 }}>
        <table>
          <thead><tr><th>우선순위</th><th>규칙명</th><th>카테고리</th><th>로그 유형</th><th>이벤트 유형</th><th>사용</th>{showPattern && <th>형식 식별 패턴</th>}{isAdmin && <th><span className="sr-only">작업</span></th>}</tr></thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.parse_rule_id} className={editingId === r.parse_rule_id ? 'sel' : undefined}>
                <td>{r.priority}</td>
                <td>{r.name}{r.is_custom && <span className="muted small"> · 직접 수정</span>}</td>
                <td>{r.category}</td><td>{r.log_type_code}</td>
                <td className="mono">{r.event_type_code ?? '(원문에서 추출)'}</td>
                <td>
                  {isAdmin && !locked(r) ? (
                    <button className={r.is_active ? 'sw on' : 'sw'} aria-pressed={r.is_active} onClick={() => toggle(r)}>
                      <span className="track"><span className="knob" /></span>{r.is_active ? '사용' : '중지'}
                    </button>
                  ) : <span className={`b ${r.is_active ? 'ok' : 'info'}`}>{r.is_active ? '사용' : '중지'}</span>}
                </td>
                {showPattern && <td className="mono" style={{ whiteSpace: 'normal', wordBreak: 'break-all', maxWidth: 360 }}>{r.match_pattern}</td>}
                {isAdmin && <td style={{ textAlign: 'right' }}>{!locked(r) && <button className="btn sm" onClick={() => open(r)}>수정</button>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}
