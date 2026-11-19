# Repository Guidelines

## Project Structure & Module Organization

This repository contains a React application built with Vite in `frontend/`. Run application commands from that directory.

- `frontend/src/main.jsx` initializes React and loads global styles.
- `frontend/src/App.jsx` contains the main interface; `App.css` holds its styles, and `index.css` defines global styles and theme variables.
- `frontend/src/assets/` contains imported images and SVGs.
- `frontend/public/` contains static files served directly, including the favicon and icon sprite.
- `frontend/vite.config.js` configures Vite; `.oxlintrc.json` configures linting.

## Build, Test, and Development Commands

From `frontend/`, use:

- `npm ci`: install dependencies from the committed `package-lock.json`.
- `npm run dev`: start Vite with hot module replacement.
- `npm run build`: generate the production application in `dist/`.
- `npm run preview`: serve the production build locally after building.
- `npm run lint`: check source code with Oxlint.

## Coding Style & Naming Conventions

Follow the existing JavaScript ES module and JSX style: two-space indentation, single-quoted JavaScript strings, no JavaScript statement semicolons, and double-quoted JSX attributes. Use functional React components and hooks. Name components in PascalCase, such as `App.jsx`, and variables and functions in camelCase. Keep CSS declarations terminated with semicolons and reuse existing theme variables. Follow `.oxlintrc.json`; no dedicated formatter is configured.

## Testing Guidelines

No automated test framework, test script, or coverage threshold is currently configured. Before submitting changes, run `npm run lint` and `npm run build`. Manually verify affected interactions using the development server, including the counter when relevant, responsive layouts, and light/dark appearance. If adding automated tests, document the chosen framework, test naming convention, and execution command in `frontend/README.md`.

## Commit & Pull Request Guidelines

Git history is unavailable in this checkout, so no existing commit convention can be verified. Use concise, imperative commit subjects, such as `Fix counter button spacing`, and keep changes focused. Pull requests should describe the change, link related issues when applicable, list validation performed, and include screenshots for visual changes. Commit dependency lockfile updates alongside package changes; exclude `node_modules/` and generated `dist/` output.

# SIEM Capstone Project

## Language
- 모든 답변과 작업 결과는 한국어로 작성한다.
- 변수명, 함수명, 파일명은 영어로 작성한다.
- 코드 설명은 한국어로 작성한다.

## Technology Stack
- OS: Ubuntu 24.04 LTS
- Backend: Python + Flask
- Frontend: React + Vite + Node.js
- Database: PostgreSQL 16

## Development Rules
- 기존 프로젝트 구조를 유지한다.
- 코드 수정 전 변경 내용을 설명한다.
- 신규 패키지 설치 전 사용자 승인을 요청한다.
- 데이터베이스 삭제 및 초기화는 승인 없이 실행하지 않는다.
- 작업 후 변경 파일과 테스트 결과를 한국어로 요약한다.
- 환경변수와 인증 정보는 Git에 커밋하지 않는다.

## Project Structure
- backend/: Flask API
- frontend/: React UI
- database/: SQL 및 스키마
- docs/: 프로젝트 문서
