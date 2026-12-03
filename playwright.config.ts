import { existsSync } from 'node:fs'
import path from 'node:path'
import { defineConfig } from '@playwright/test'

const localPython = path.resolve('.venv/Scripts/python.exe')
const python = process.env.PYTHON || (process.platform === 'win32' && existsSync(localPython) ? localPython : 'python')
const pythonCommand = python === 'python' ? python : `"${python}"`
const pythonDirectory = python === 'python' ? undefined : path.dirname(python)
const serverPath = pythonDirectory
  ? `${pythonDirectory}${path.delimiter}${process.env.PATH || ''}`
  : process.env.PATH

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 240_000,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:4173',
    browserName: 'chromium',
    headless: true,
    trace: 'retain-on-failure',
  },
  webServer: [
    {
      command: `${pythonCommand} -m alembic upgrade head && ${pythonCommand} -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000`,
      url: 'http://127.0.0.1:8000/health',
      reuseExistingServer: false,
      timeout: 120_000,
      env: {
        APP_ENV: 'test',
        DATABASE_URL: process.env.SCA_E2E_DATABASE_URL || 'sqlite:///./playwright-e2e.sqlite',
        JWT_SECRET_KEY: 'playwright-test-secret-key-at-least-thirty-two-characters',
        FRONTEND_URL: 'http://127.0.0.1:4173',
        LLM_PROVIDER: 'none',
        SCAN_TIMEOUT: '10',
        PATH: serverPath,
      },
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --port 4173 --strictPort',
      url: 'http://127.0.0.1:4173',
      reuseExistingServer: false,
      timeout: 120_000,
      env: {
        VITE_API_BASE_URL: 'http://127.0.0.1:8000',
      },
    },
  ],
})
