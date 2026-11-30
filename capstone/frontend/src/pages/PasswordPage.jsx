import { useState } from 'react'
import { api } from '../api.js'

const EMPTY = { current_password: '', new_password: '', new_password_confirm: '' }

// 입력 중 미리 보여 주는 규칙. 최종 판정은 서버가 한다.
function checklist(f, policy, loginId) {
  const pw = f.new_password
  const min = policy.password_min_length
  const max = policy.password_max_length
  return [
    [`${min}~${max}자`, pw.length >= min && pw.length <= max],
    ['영문 1개 이상', /[A-Za-z]/.test(pw)],
    ['숫자 1개 이상', /[0-9]/.test(pw)],
    ['특수문자 1개 이상', /[!-/:-@[-`{-~]/.test(pw)],
    ['아이디 포함 금지', !!pw && !!loginId && !pw.toLowerCase().includes(loginId.toLowerCase())],
    ['현재 비밀번호와 다름', !!pw && pw !== f.current_password],
    ['새 비밀번호 확인 일치', !!pw && pw === f.new_password_confirm],
  ]
}

export default function PasswordPage({ me, policy }) {
  const [form, setForm] = useState(EMPTY)
  const [error, setError] = useState(null)   // { message, problems }
  const [done, setDone] = useState('')
  const [busy, setBusy] = useState(false)

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
  const rules = policy ? checklist(form, policy, me?.login_id) : null   // 정책을 받기 전에는 표시 안 함

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const res = await api('/auth/password', { method: 'POST', body: form })
      setForm(EMPTY)
      setDone(res?.message ?? '비밀번호가 변경되었습니다.')
      setTimeout(() => { location.hash = 'dashboard' }, policy.ui_notice_redirect_ms)
    } catch (err) {
      setError({ message: err.message, problems: err.problems })
      setBusy(false)
    }
  }

  return (
    <div style={{ maxWidth: 480 }}>
      <h1 style={{ margin: '0 0 16px', fontSize: 24, fontWeight: 700 }}>비밀번호 변경</h1>
      <form className="card" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div className="field"><label htmlFor="pw-cur">현재 비밀번호</label>
          <input id="pw-cur" type="password" autoComplete="current-password" required
                 value={form.current_password} onChange={set('current_password')} /></div>
        <div className="field"><label htmlFor="pw-new">새 비밀번호</label>
          <input id="pw-new" type="password" autoComplete="new-password" required aria-describedby="pw-rules"
                 value={form.new_password} onChange={set('new_password')} /></div>
        <div className="field"><label htmlFor="pw-new2">새 비밀번호 확인</label>
          <input id="pw-new2" type="password" autoComplete="new-password" required
                 value={form.new_password_confirm} onChange={set('new_password_confirm')} /></div>

        {!rules && <p id="pw-rules" className="muted small" style={{ margin: 0 }}>비밀번호 규칙을 불러오는 중…</p>}
        {rules && <ul id="pw-rules" className="small" style={{ margin: 0, paddingLeft: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 4 }}>
          {rules.map(([label, ok]) => (
            <li key={label} style={{ color: ok ? '#7FD69B' : 'var(--muted)' }}>
              <span aria-hidden="true">{ok ? '✓' : '·'}</span> {label}
              <span className="sr-only">
                {ok ? ' (충족)' : ' (미충족)'}
              </span>
            </li>
          ))}
        </ul>}

        {error && (
          <div role="alert" className="error">
            {error.message}
            {error.problems?.length > 0 && (
              <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                {error.problems.map((p) => <li key={p}>{p}</li>)}
              </ul>
            )}
          </div>
        )}
        {done && <div role="status" style={{ color: '#7FD69B', fontSize: 13 }}>{done} 대시보드로 이동합니다.</div>}

        <button type="submit" className="btn pri" disabled={busy || !!done || !policy}>
          {busy && !done ? '변경 중…' : '비밀번호 변경'}
        </button>
      </form>
    </div>
  )
}
