import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  // `npm run dev` serves the interface and passes API calls to a server started with `./gradlew bootRun`.
  server: { proxy: { '/api': 'http://localhost:8080' } },
})
