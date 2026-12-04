import { expect, test } from '@playwright/test'

import { registerAndLogin } from './test-support'

test('uploads multiple Python files, reviews findings, and verifies persisted history', async ({ page }) => {
  await registerAndLogin(page)
  await page.getByRole('link', { name: 'Vulnerabilities' }).click()
  await expect(page.getByRole('heading', { name: 'Vulnerabilities', exact: true })).toBeVisible()
  await page.getByRole('link', { name: 'Security Analytics' }).click()
  await expect(page.getByRole('heading', { name: 'Security analytics', exact: true })).toBeVisible()
  await page.getByRole('link', { name: 'New Scan' }).click()
  await page.getByLabel('Source language').selectOption('Python')
  await page.locator('input[type="file"]').setInputFiles([
    {
      name: 'credentials.py',
      mimeType: 'text/x-python',
      buffer: Buffer.from("password = 'e2e-hardcoded-secret-value'\n"),
    },
    {
      name: 'command.py',
      mimeType: 'text/x-python',
      buffer: Buffer.from("import os\nos.system('echo ' + input())\n"),
    },
  ])
  await expect(page.getByText('credentials.py', { exact: true })).toBeVisible()
  await expect(page.getByText('command.py', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: /Run scan/ }).click()

  await expect(page.getByRole('heading', { name: 'Scan results' })).toBeVisible({ timeout: 240_000 })
  await expect(page.getByText('Hardcoded Credentials')).toBeVisible()
  await expect(page.getByText('credentials.py', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('command.py', { exact: true }).first()).toBeVisible()
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Scan results' })).toBeVisible()

  await page.getByRole('link', { name: 'Scan History' }).click()
  await expect(page.getByText('3 source files')).toBeVisible()
})
