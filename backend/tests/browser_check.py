"""실제 Vite/Flask/PostgreSQL 연결 후 Playwright로 사용자 흐름을 검증합니다."""
import json
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(ROOT / '.playwright'))
RESULTS = ROOT / 'test-results'
RESULTS.mkdir(exist_ok=True)


def main():
    base = os.getenv('APP_URL', 'http://127.0.0.1:5173')
    # 더미 데이터 문서에 공개된 테스트 전용 계정. 변경했다면 환경변수로 지정합니다.
    login_id = os.getenv('E2E_LOGIN_ID', 'admin')
    password = os.getenv('E2E_PASSWORD', 'Siem!Test2026')
    checks = []
    errors = []
    with sync_playwright() as browser_tool:
        browser = browser_tool.chromium.launch(headless=True)
        page = browser.new_page(viewport={'width': 1440, 'height': 1000}, locale='ko-KR')
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto(base)
        page.get_by_label('아이디', exact=True).fill(login_id)
        page.get_by_label('비밀번호', exact=True).fill(password)
        page.get_by_role('button', name='로그인', exact=True).click()
        page.get_by_role('heading', name='보안 대시보드', exact=True).wait_for()
        page.get_by_text('DB 적재 데이터 전체 기간', exact=True).wait_for()
        assert page.locator('.stat-card').count() == 4
        assert page.locator('.alert-panel tbody tr').count() > 0
        assert not page.get_by_role('alert').count()
        page.screenshot(path=str(RESULTS / 'dashboard-desktop.png'), full_page=True)
        checks.append('실제 DB 로그인 및 대시보드 조회')
        cookie = next(cookie for cookie in page.context.cookies() if cookie['name'] == 'siem_session')
        assert cookie['httpOnly'] and cookie['sameSite'] == 'Lax'
        checks.append('HttpOnly·SameSite 세션 쿠키')
        page.reload()
        page.get_by_role('heading', name='보안 대시보드', exact=True).wait_for()
        checks.append('새로고침 후 세션 유지')
        page.get_by_role('button', name='접속 이력', exact=False).click()
        page.get_by_role('heading', name='접속 이력', exact=True).wait_for()
        page.locator('tbody tr').first.wait_for()
        page.get_by_label('인증 결과 필터').select_option('SUCCESS')
        assert page.locator('tbody tr').count() > 0
        assert all('로그인 성공' in text for text in page.locator('tbody tr').all_text_contents())
        page.get_by_label('아이디 또는 IP 검색').fill('nonexistent-search-term')
        page.get_by_text('조회 조건에 해당하는 이력이 없습니다.').wait_for()
        checks.append('접속 이력 조회·결과 필터·검색')
        page.get_by_role('button', name='인증 상태', exact=False).click()
        page.get_by_role('heading', name='인증 상태', exact=True).wait_for()
        page.get_by_role('heading', name='현재 브라우저 세션', exact=True).wait_for()
        page.get_by_text('bcrypt 형식 확인', exact=True).wait_for()
        page.get_by_text('계정 해시에 포함', exact=True).wait_for()
        page.get_by_text('미사용 만료 예정 시각', exact=True).wait_for()
        page.get_by_text('만료까지 남은 시간', exact=True).wait_for()
        assert '$2b$' not in page.locator('main').inner_text()
        checks.append('인증 상태·세션 시각·bcrypt 메타데이터 표시(해시 원문 제외)')
        page.get_by_role('button', name='비밀번호 변경', exact=False).first.click()
        page.get_by_role('heading', name='비밀번호 변경', exact=True).wait_for()
        page.get_by_label('현재 비밀번호', exact=True).fill('wrong-current-password')
        page.get_by_label('새 비밀번호', exact=True).fill('Example!Pass2026')
        page.get_by_label('새 비밀번호 확인', exact=True).fill('Example!Pass2026')
        page.get_by_role('button', name='비밀번호 변경', exact=True).click()
        page.get_by_role('alert').get_by_text('현재 비밀번호가 올바르지 않습니다.').wait_for()
        page.get_by_role('button', name='입력 초기화').click()
        assert page.get_by_label('새 비밀번호', exact=True).input_value() == ''
        checks.append('잘못된 현재 암호 차단·입력 초기화(원래 암호 유지)')
        for mode in ('dark', 'light'):
            page.get_by_label('테마', exact=True).select_option(mode)
            assert page.locator('html').get_attribute('data-theme') == mode
        checks.append('라이트·다크 테마 전환')
        page.set_viewport_size({'width': 390, 'height': 844})
        page.get_by_role('button', name='보안 대시보드', exact=False).click()
        page.get_by_role('heading', name='보안 대시보드', exact=True).wait_for()
        page.get_by_text('DB 적재 데이터 전체 기간', exact=True).wait_for()
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        page.screenshot(path=str(RESULTS / 'dashboard-mobile.png'), full_page=True)
        checks.append('390px 모바일 화면 가로 넘침 없음')
        page.get_by_role('button', name='로그아웃', exact=True).click()
        page.get_by_role('heading', name='워크스페이스 로그인').wait_for()
        assert not any(cookie['name'] == 'siem_session' for cookie in page.context.cookies())
        page.reload()
        page.get_by_role('heading', name='워크스페이스 로그인').wait_for()
        checks.append('로그아웃 및 재접근 차단')
        assert not errors, errors
        browser.close()
    result = {'result': 'PASS', 'checks': checks, 'console_errors': errors}
    (RESULTS / 'browser-results.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
