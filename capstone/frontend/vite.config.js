import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// VITE_API_TARGET: 개발 서버(npm run dev)가 /api 를 넘길 백엔드 주소 (.env, 기본값은 아래 한 곳)
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  return {
    plugins: [react()],
    server: {
      host: true,
      proxy: { '/api': env.VITE_API_TARGET || 'http://localhost:31345' },
    },
  }
})
