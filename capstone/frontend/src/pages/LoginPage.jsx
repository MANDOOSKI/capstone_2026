// 인증 백엔드 연동 전: 로그인 버튼은 대시보드로 이동만 한다. showError는 인증 실패 시 표시.
export default function LoginPage({ showError = false }) {
  function submit(e) {
    e.preventDefault()
    location.hash = 'dashboard'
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
            <input id="uid" type="text" autoComplete="username" style={{ minHeight: 44 }} /></div>
          <div className="field"><label htmlFor="upw">비밀번호</label>
            <input id="upw" type="password" autoComplete="current-password" style={{ minHeight: 44 }} /></div>
          {showError && (
            <div role="alert" style={{ background: '#2A1416', border: '1px solid #5C2328', color: '#FFB3B3', borderRadius: 8, padding: '10px 12px', fontSize: 13, lineHeight: 1.5 }}>
              아이디 또는 비밀번호가 올바르지 않습니다.<br />
              <span style={{ color: '#E8A3A3' }}>[N]회 연속 실패 시 [M]분간 로그인이 제한됩니다.</span>
            </div>
          )}
          <button type="submit" className="btn pri" style={{ minHeight: 46, fontWeight: 600 }}>로그인</button>
        </form>
        <div className="muted" style={{ textAlign: 'center', fontSize: 12, lineHeight: 1.6 }}>
          비밀번호는 Argon2id/bcrypt 해시로만 저장됩니다.<br />[N]분 동안 활동이 없으면 자동 로그아웃됩니다.
        </div>
      </div>
    </div>
  )
}
