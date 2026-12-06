// Demo/dev-server variant: Vite on :5174 proxying to an isolated API on :8001.
// Intentionally kept (documented in frontend/README.md) for showcasing the
// dashboard against a throwaway database without disturbing the :5173 -> :8000
// development pair.
import base from './vite.config.js'

export default {
  ...base,
  server: {
    ...base.server,
    port: 5174,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8001', changeOrigin: true },
      '/health': { target: 'http://127.0.0.1:8001', changeOrigin: true },
    },
  },
}
