import { useEffect, useState } from 'react'
import { api, takeSession } from '../api.js'

const alertBox = { background: '#2A1416', border: '1px solid #5C2328', color: '#FFB3B3', borderRadius: 8, padding: '10px 12px', fontSize: 13, lineHeight: 1.5 }
const infoBox = { background: '#14202A', border: '1px solid #23405C', color: '#B3D4FF', borderRadius: 8, padding: '10px 12px', fontSize: 13, lineHeight: 1.5 }

export default function LoginPage({ policy }) {
  const [loginId, setLoginId] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')   // 만료 · 로그아웃 안내

  useEffect(() => {
    // StrictMode에서 초기화 함수가 두 번 불려도 메시지를 잃지 않도록 effect에서 꺼낸다
    const msg = takeSession('loginMessage')
    if (msg) setNotice(msg)
  }, [])

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api('/auth/login', { method: 'POST', body: { login_id: loginId, password } })
      location.hash = takeSession('returnTo') || 'dashboard'
    } catch (err) {
      setError({ message: err.message, status: err.status })
      setPassword('')
      setBusy(false)
    }
  }

  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '40px 16px', boxSizing: 'border-box' }}>
      <div style={{ width: '100%', maxWidth: 400, display: 'flex', flexDirection: 'column', gap: 24 }}>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12, textAlign: 'center' }}>
          <div className="logo" style={{ width: 52, height: 52, borderRadius: 13 }}>
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" strokeWidth="2"
                 strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" />
              <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" />
            </svg>
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 26, fontWeight: 700 }}>경보기</h1>
            <div className="muted" style={{ marginTop: 4 }}>SIEM 관리자 로그인</div>
          </div>
        </div>
        <form className="card" style={{ borderRadius: 12, padding: 28, display: 'flex', flexDirection: 'column', gap: 16 }}
              onSubmit={submit}>
          <div className="field"><label htmlFor="uid">관리자 ID</label>
            <input id="uid" type="text" autoComplete="username" required style={{ minHeight: 44 }}
                   value={loginId} onChange={(e) => setLoginId(e.target.value)} /></div>
          <div className="field"><label htmlFor="upw">비밀번호</label>
            <input id="upw" type="password" autoComplete="current-password" required style={{ minHeight: 44 }}
                   value={password} onChange={(e) => setPassword(e.target.value)} /></div>
          {notice && !error && <div role="status" style={infoBox}>{notice}</div>}
          {error && (
            <div role="alert" style={alertBox}>
              {error.message}
              {error.status === 401 && policy && (<><br />
                <span style={{ color: '#E8A3A3' }}>{policy.lock_fail_count}회 연속 실패 시 {policy.lock_minutes}분간 로그인이 제한됩니다.</span></>)}
            </div>
          )}
          <button type="submit" className="btn pri" style={{ minHeight: 46, fontWeight: 600 }} disabled={busy}>
            {busy ? '로그인 중…' : '로그인'}
          </button>
        </form>
        <div className="muted" style={{ textAlign: 'center', fontSize: 12, lineHeight: 1.6 }}>
          비밀번호는 Argon2id/bcrypt 해시로만 저장됩니다.{policy && <><br />{policy.session_idle_min}분 동안 활동이 없으면 자동 로그아웃됩니다.</>}
        </div>
      </div>
    </div>
  )
}
