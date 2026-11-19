# 경보기 SIEM 프론트엔드

React + Vite로 구현한 인증 관리 및 보안 대시보드입니다.

```bash
npm run dev -- --host 127.0.0.1
npm run lint
npm run build
```

`http://127.0.0.1:5173`에 접속합니다. `/api`는 `vite.config.js`에서 Flask(`127.0.0.1:5000`)로 프록시하므로 백엔드를 먼저 실행해야 합니다. DB 연결 설정과 더미 데이터 적재는 [프로젝트 README](../README.md)를 참고하세요.

신규 프론트 패키지는 추가하지 않았습니다. 로그인·대시보드·접속 이력·비밀번호 변경, 모바일 반응형, 시스템/라이트/다크 테마를 제공합니다. 비밀번호와 세션 토큰을 localStorage에 저장하지 않습니다.

## 테스트

정적 검증은 `npm run lint`, `npm run build`입니다. 브라우저 테스트는 Python Playwright를 사용하며 파일명은 `backend/tests/browser_check.py`입니다. API·보안 테스트는 표준 unittest의 `test_*.py` 명명 규칙을 사용합니다.

프로젝트 루트에서:

```bash
PYTHONPATH=backend .venv/bin/python -m unittest discover -s backend/tests -v
.venv/bin/python backend/tests/browser_check.py
```

브라우저 테스트에는 Playwright·Chromium 설치와 실제 DB, Flask 및 Vite 서버가 필요합니다. 실행 결과와 스크린샷은 `test-results/`에 저장합니다. 상세 설치법·검증 범위는 루트 README에 있습니다.
