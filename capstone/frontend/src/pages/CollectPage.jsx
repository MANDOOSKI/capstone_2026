import { useEffect, useState } from 'react'

const METHODS = [
  { code: 'SYSLOG', label: 'Syslog 수신', short: 'Syslog' },
  { code: 'REST_API', label: 'REST API 수집', short: 'REST API' },
  { code: 'FILE_UPLOAD', label: '파일 업로드', short: '파일 업로드' },
]
const EMPTY_FORM = { name: '', ip_address: '', description: '', log_type_code: 'AUTH', collect_method: 'SYSLOG' }

const methodName = (code) => METHODS.find((m) => m.code === code)?.short ?? code
const formatTime = (v) => (v ? new Date(v).toLocaleString('ko-KR') : '-')

function stateOf(t) {
  if (!t.is_active) return { label: '중지', cls: 'info' }
  if (t.collect_method === 'FILE_UPLOAD') return { label: '수동', cls: 'info' }
  return { label: '활성', cls: 'ok' }
}

async function api(path, options = {}) {
  const res = await fetch('/api' + path, { ...options, headers: { 'Content-Type': 'application/json' } })
  if (res.status === 204) return null
  const data = await res.json()
  if (!res.ok) throw new Error(data.error ?? '요청에 실패했습니다')
  return data
}

export default function CollectPage() {
  const [tab, setTab] = useState('targets')
  const [targets, setTargets] = useState([])
  const [logTypes, setLogTypes] = useState([])
  const [search, setSearch] = useState('')
  const [form, setForm] = useState(EMPTY_FORM)
  const [editing, setEditing] = useState(null)   // 수정 중인 대상 (null이면 등록)
  const [error, setError] = useState('')

  async function load() {
    try {
      const [t, l] = await Promise.all([api('/collect-targets'), api('/log-types')])
      setTargets(t)
      setLogTypes(l)
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => { load() }, [])

  const change = (e) => setForm({ ...form, [e.target.name]: e.target.value })

  function startNew() {
    setTab('targets')
    setEditing(null)
    setForm(EMPTY_FORM)
    setError('')
  }

  function startEdit(t) {
    setEditing(t)
    setForm({ name: t.name, ip_address: t.ip_address, description: t.description ?? '',
              log_type_code: t.log_type_code, collect_method: t.collect_method })
    setError('')
  }

  async function submit(e) {
    e.preventDefault()
    // 수정 시 화면에 없는 항목(api_url 등)은 기존 값 유지
    const body = { ...(editing ?? {}), ...form }
    if (body.collect_method === 'SYSLOG' && !body.syslog_protocol) body.syslog_protocol = 'UDP'
    try {
      if (editing) {
        await api(`/collect-targets/${editing.target_id}`, { method: 'PUT', body: JSON.stringify(body) })
      } else {
        await api('/collect-targets', { method: 'POST', body: JSON.stringify(body) })
      }
      startNew()
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  async function remove(t) {
    if (!window.confirm(`'${t.name}' 수집 대상을 삭제할까요?`)) return
    try {
      await api(`/collect-targets/${t.target_id}`, { method: 'DELETE' })
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  const q = search.trim()
  const shown = targets.filter((t) => t.name.includes(q) || t.ip_address.includes(q))

  return (
    <>
      <header className="page-header">
        <div>
          <h1>로그 수집 관리</h1>
          <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>수집 대상 등록 · 자동/수동 수집 · 수집 상태 및 이력</div>
        </div>
        <div className="row">
          <button className="btn">로그 파일 업로드</button>
          <button className="btn pri" onClick={startNew}>수집 대상 등록</button>
        </div>
      </header>

      <div className="tabs" role="tablist" aria-label="수집 관리 탭">
        <button role="tab" className={tab === 'targets' ? 'on' : ''} onClick={() => setTab('targets')}>수집 대상</button>
        <button role="tab" className={tab === 'status' ? 'on' : ''} onClick={() => setTab('status')}>수집 상태</button>
        <button role="tab" className={tab === 'history' ? 'on' : ''} onClick={() => setTab('history')}>수집 이력</button>
      </div>

      {tab === 'targets' && (
        <div className="split">
          <div className="card" style={{ flex: '999 1 560px' }}>
            <div className="card-head">
              <h2>등록된 수집 대상 <span className="muted" style={{ fontWeight: 400 }}>{targets.length}</span></h2>
              <div style={{ width: 240 }}>
                <input type="search" aria-label="대상명 또는 IP 검색" placeholder="대상명 또는 IP 검색"
                       value={search} onChange={(e) => setSearch(e.target.value)} />
              </div>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr><th>대상명</th><th>IP</th><th>로그 유형</th><th>수집 방식</th><th>최근 수집</th><th>상태</th><th><span className="sr-only">작업</span></th></tr>
                </thead>
                <tbody>
                  {shown.map((t) => {
                    const s = stateOf(t)
                    return (
                      <tr key={t.target_id}>
                        <td><div style={{ fontWeight: 600 }}>{t.name}</div><div className="muted small">{t.description}</div></td>
                        <td className="mono">{t.ip_address}</td>
                        <td>{t.log_type_name}</td>
                        <td>{methodName(t.collect_method)}</td>
                        <td className="mono">{formatTime(t.last_collected_at)}</td>
                        <td><span className={`b ${s.cls}`}>{s.label}</span></td>
                        <td style={{ textAlign: 'right' }}>
                          <button className="btn sm" onClick={() => startEdit(t)}>수정</button>{' '}
                          <button className="btn sm danger" onClick={() => remove(t)}>삭제</button>
                        </td>
                      </tr>
                    )
                  })}
                  {shown.length === 0 && <tr><td colSpan={7} className="muted">등록된 수집 대상이 없습니다</td></tr>}
                </tbody>
              </table>
            </div>
          </div>

          <form className="card" style={{ flex: '1 1 320px', display: 'flex', flexDirection: 'column', gap: 14 }}
                aria-label="수집 대상 등록" onSubmit={submit}>
            <h2 style={{ margin: 0 }}>{editing ? '수집 대상 수정' : '수집 대상 등록'}</h2>
            <div className="field"><label htmlFor="tname">대상 이름</label>
              <input id="tname" name="name" placeholder="예: web-01" value={form.name} onChange={change} /></div>
            <div className="field"><label htmlFor="tip">IP</label>
              <input id="tip" name="ip_address" placeholder="예: 192.0.2.10" value={form.ip_address} onChange={change} /></div>
            <div className="field"><label htmlFor="tdesc">설명</label>
              <textarea id="tdesc" name="description" placeholder="서버 역할, 담당자 등" value={form.description} onChange={change} /></div>
            <div className="field"><label htmlFor="ttype">로그 유형</label>
              <select id="ttype" name="log_type_code" value={form.log_type_code} onChange={change}>
                {logTypes.map((l) => <option key={l.log_type_code} value={l.log_type_code}>{l.name}</option>)}
              </select></div>
            <fieldset>
              <legend>수집 방식</legend>
              {METHODS.map((m) => (
                <label key={m.code} className="radio">
                  <input type="radio" name="collect_method" value={m.code}
                         checked={form.collect_method === m.code} onChange={change} /> {m.label}
                  {m.code === 'SYSLOG' && <span className="muted mono small" style={{ marginLeft: 'auto' }}>UDP/514</span>}
                </label>
              ))}
            </fieldset>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={startNew}>취소</button>
              <button type="submit" className="btn pri">{editing ? '저장' : '등록'}</button>
            </div>
          </form>
        </div>
      )}

      {tab === 'status' && (
        <div className="grid2">
          <div className="card">
            <div className="card-head">
              <h2>대상별 수집 건수</h2>
              <div className="row" style={{ alignItems: 'center' }}>
                <input type="date" aria-label="시작일" style={{ width: 150 }} />
                <span className="muted">~</span>
                <input type="date" aria-label="종료일" style={{ width: 150 }} />
              </div>
            </div>
            <EmptyTable cols={['수집 대상', '수집 건수', '중복 제외']} />
          </div>
          <div className="card">
            <h2>수집 오류</h2>
            <p className="muted" style={{ margin: 0 }}>수집 오류가 없습니다</p>
          </div>
        </div>
      )}

      {tab === 'history' && (
        <div className="card">
          <div className="filters">
            <div className="field" style={{ width: 160 }}><label htmlFor="hs">시작일</label><input id="hs" type="date" /></div>
            <div className="field" style={{ width: 160 }}><label htmlFor="he">종료일</label><input id="he" type="date" /></div>
            <div className="field" style={{ width: 200 }}><label htmlFor="ht">수집 대상</label>
              <select id="ht">
                <option value="">전체</option>
                {targets.map((t) => <option key={t.target_id} value={t.target_id}>{t.name}</option>)}
              </select></div>
            <button className="btn pri">조회</button>
          </div>
          <EmptyTable cols={['수집 일시', '수집 대상', '수집 방식', '수집 건수', '결과']} />
        </div>
      )}
    </>
  )
}

function EmptyTable({ cols }) {
  return (
    <div className="scroll">
      <table>
        <thead><tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
        <tbody><tr><td colSpan={cols.length} className="muted">데이터가 없습니다</td></tr></tbody>
      </table>
    </div>
  )
}
