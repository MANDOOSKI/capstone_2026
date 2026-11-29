// 공통 API 래퍼. body는 객체 또는 JSON 문자열. background면 세션 활동으로 치지 않는다(자동 폴링용).
export async function api(path, { method = 'GET', body, background = false } = {}) {
  const headers = { 'Content-Type': 'application/json' }
  if (background) headers['X-Background'] = '1'
  // 서버는 POST/PUT/PATCH에 JSON 본문을 요구한다(없으면 415)
  if (body === undefined && ['POST', 'PUT', 'PATCH'].includes(method)) body = {}
  if (body !== undefined && typeof body !== 'string') body = JSON.stringify(body)

  const res = await fetch('/api' + path, { method, headers, body })
  if (res.status === 204) return null
  const data = await res.json().catch(() => ({}))
  if (res.status === 401 && path !== '/auth/login') {
    const hash = location.hash.slice(1)
    if (hash && hash !== 'login') setSession('returnTo', hash)
    if (data.error) setSession('loginMessage', data.error)
    location.hash = 'login'
  }
  if (!res.ok) {
    const err = new Error(data.error ?? '요청에 실패했습니다')
    err.status = res.status
    err.problems = data.problems
    throw err
  }
  return data
}

// sessionStorage 읽고 지우기 (로그인 화면 안내 메시지, 복귀 경로)
export function takeSession(key) {
  try {
    const v = sessionStorage.getItem(key)
    sessionStorage.removeItem(key)
    return v
  } catch {
    return null
  }
}

export function setSession(key, value) {
  try { sessionStorage.setItem(key, value) } catch { /* 무시 */ }
}
