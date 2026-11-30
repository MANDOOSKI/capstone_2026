// 공통 API 래퍼. body는 객체 또는 JSON 문자열. background면 세션 활동으로 치지 않는다(자동 폴링용).
// form(FormData)을 주면 multipart로 보낸다(파일 업로드). Content-Type은 브라우저가 boundary와 함께 붙인다
export async function api(path, { method = 'GET', body, background = false, form } = {}) {
  const headers = form ? {} : { 'Content-Type': 'application/json' }
  if (background) headers['X-Background'] = '1'
  if (form) body = form
  // 서버는 POST/PUT/PATCH에 JSON 본문을 요구한다(없으면 415)
  else if (body === undefined && ['POST', 'PUT', 'PATCH'].includes(method)) body = {}
  if (body !== undefined && !form && typeof body !== 'string') body = JSON.stringify(body)

  const res = await fetch('/api' + path, { method, headers, body })
  if (res.status === 204) return null
  const data = await res.json().catch(() => ({}))
  if (!res.ok) fail(res, data, path)
  return data
}

// 오류 응답 공통 처리: 401 이면 로그인 화면으로 보내고, 서버 메시지(error)로 예외를 던진다
function fail(res, data, path) {
  if (res.status === 401 && path !== '/auth/login') {
    const hash = location.hash.slice(1)
    if (hash && hash !== 'login') setSession('returnTo', hash)
    if (data.error) setSession('loginMessage', data.error)
    location.hash = 'login'
  }
  const err = new Error(data.error ?? '요청에 실패했습니다')
  err.status = res.status
  err.problems = data.problems
  throw err
}

// 파일 응답을 받아 저장한다 (보고서). 오류는 api()와 같게 JSON 메시지로 던진다
export async function download(path, { method = 'GET', body } = {}) {
  const init = { method, headers: { 'Content-Type': 'application/json' } }
  if (method !== 'GET') init.body = JSON.stringify(body ?? {})
  const res = await fetch('/api' + path, init)
  if (!res.ok) fail(res, await res.json().catch(() => ({})), path)
  const blob = await res.blob()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = filenameOf(res.headers.get('Content-Disposition')) ?? 'report'
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

// Content-Disposition: filename*=UTF-8''… 우선, 없으면 filename="…"
function filenameOf(cd) {
  if (!cd) return null
  const star = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(cd)
  if (star) {
    try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, '')) } catch { /* filename 으로 */ }
  }
  return /filename\s*=\s*"?([^";]+)"?/i.exec(cd)?.[1]?.trim() ?? null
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

// 테마 적용 (light/dark/system). index.html 이 다음 접속 첫 화면에 쓰도록 localStorage 에도 둔다
const THEMES = ['light', 'dark', 'system']
export function applyTheme(theme) {
  let t = String(theme ?? '').toLowerCase()
  if (!THEMES.includes(t)) t = 'system'   // 허용 목록 밖 값은 쓰지 않는다
  document.documentElement.dataset.theme = t
  try { localStorage.setItem('theme', t) } catch { /* 무시 */ }
}
