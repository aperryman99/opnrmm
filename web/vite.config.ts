import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// During `npm run dev`, API and agent calls are proxied to a local server on :8080.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': 'http://localhost:8080',
      '/install.sh': 'http://localhost:8080',
      '/install.ps1': 'http://localhost:8080',
      '/download': 'http://localhost:8080',
    },
  },
  build: { outDir: 'dist', emptyOutDir: true },
})
