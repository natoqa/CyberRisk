import { defineConfig, devices } from '@playwright/test'

const python = process.env.E2E_PYTHON ? JSON.stringify(process.env.E2E_PYTHON) : 'python'

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  timeout: 35000,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { baseURL: 'http://127.0.0.1:5173', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'],
    ...(process.env.E2E_BROWSER ? { channel: process.env.E2E_BROWSER } : {}) } }],
  webServer: [
    { command: `${python} -B -m uvicorn --app-dir backend app.main:app --host 127.0.0.1 --port 8000`,
      cwd: '..', url: 'http://127.0.0.1:8000/ready', reuseExistingServer: !process.env.CI, timeout: 45000 },
    { command: 'npm run dev -- --host 127.0.0.1 --port 5173 --strictPort',
      url: 'http://127.0.0.1:5173', reuseExistingServer: !process.env.CI, timeout: 45000 },
  ],
})
