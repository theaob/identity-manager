import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  // The server replaces this with a new value for each page. See WebConfig.kt.
  html: { cspNonce: '__CSP_NONCE__' },
  // The security policy only allows fonts that are files, not ones written into the CSS.
  build: { assetsInlineLimit: 0, chunkSizeWarningLimit: 900 },
  // `npm run dev` serves the interface and passes API calls to a server started with `./gradlew bootRun`.
  server: { proxy: Object.fromEntries(['/api', '/oauth2', '/connect', '/userinfo', '/.well-known'].map((path) => [path, 'http://localhost:8080'])) },
})
