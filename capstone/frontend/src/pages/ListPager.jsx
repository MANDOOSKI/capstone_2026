// 목록 공통: 표시 개수 선택 + 페이지 번호 이동 (규칙 · 수집 대상 · 로그 분석 · 경보)
import { useState } from 'react'

export const PAGE_SIZES = [10, 20, 50, 100]

// 목록 → 현재 페이지 조각. 목록이 줄어 페이지가 사라지면 마지막 페이지로
export function usePaged(list, initial = 20) {
  const [size, setSize] = useState(initial)
  const [page, setPage] = useState(0)
  const pages = Math.max(1, Math.ceil(list.length / size))
  const cur = Math.min(page, pages - 1)
  return {
    rows: list.slice(cur * size, cur * size + size), page: cur, pages, size, total: list.length,
    setPage, setSize: (n) => { setSize(n); setPage(0) },
  }
}

// 서버가 페이지를 나눠 주는 목록 (page · size 를 쿼리로 보냄). 개수를 바꾸면 첫 페이지로
export function serverPaged(page, setPage, size, setSize, total) {
  return { page, pages: Math.max(1, Math.ceil(total / size)), size, total, setPage, setSize: (n) => { setSize(n); setPage(0) } }
}

export function SizeSelect({ p, label = '표시 개수' }) {
  return (
    <label className="row muted small" style={{ alignItems: 'center', gap: 6 }}>
      총 {p.total}건 · {label}
      <select value={p.size} onChange={(e) => p.setSize(Number(e.target.value))} style={{ width: 'auto' }}>
        {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}개씩</option>)}
      </select>
    </label>
  )
}

export function PageNumbers({ p }) {
  if (p.pages <= 1) return null
  const start = Math.max(0, Math.min(p.page - 4, p.pages - 10))
  const nums = Array.from({ length: Math.min(10, p.pages - start) }, (_, i) => start + i)
  const go = (i) => p.setPage(Math.max(0, Math.min(p.pages - 1, i)))
  return (
    <nav className="row" aria-label="페이지 이동" style={{ justifyContent: 'center', gap: 4, padding: '12px 12px 4px', flexWrap: 'wrap' }}>
      <button className="btn sm" disabled={p.page === 0} onClick={() => go(0)} aria-label="첫 페이지">«</button>
      <button className="btn sm" disabled={p.page === 0} onClick={() => go(p.page - 1)} aria-label="이전 페이지">‹</button>
      {nums.map((i) => (
        <button key={i} className={i === p.page ? 'btn sm pri' : 'btn sm'} aria-current={i === p.page ? 'page' : undefined}
                onClick={() => go(i)}>{i + 1}</button>
      ))}
      <button className="btn sm" disabled={p.page >= p.pages - 1} onClick={() => go(p.page + 1)} aria-label="다음 페이지">›</button>
      <button className="btn sm" disabled={p.page >= p.pages - 1} onClick={() => go(p.pages - 1)} aria-label="마지막 페이지">»</button>
    </nav>
  )
}

// #rules?new · #rules?edit=5 처럼 해시 쿼리로 '등록 · 수정 페이지'를 연다 (뒤로 가기 지원)
export function hashQuery() {
  return new URLSearchParams(location.hash.split('?')[1] || '')
}
