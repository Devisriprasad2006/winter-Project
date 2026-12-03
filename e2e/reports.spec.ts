import { expect, test } from '@playwright/test'

import { registerAndLogin } from './test-support'

test('generates a report preview and downloads an owned PDF', async ({ page }) => {
  await registerAndLogin(page)
  await page.getByRole('link', { name: 'New Scan' }).click()
  await page.getByLabel('Source language').selectOption('Java')
  await page.locator('input[type="file"]').setInputFiles({
    name: 'Controller.java',
    mimeType: 'text/x-java-source',
    buffer: Buffer.from('class Controller { String password = "hardcoded"; }\n'),
  })
  await page.getByRole('button', { name: /Run scan/ }).click()
  await expect(page.getByRole('heading', { name: 'Scan results' })).toBeVisible({ timeout: 240_000 })

  await page.getByRole('link', { name: 'Reports' }).click()
  await expect(page.getByRole('heading', { name: 'Security reports' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Security scan report' })).toBeVisible()
  await expect(page.getByText('Controller.java')).toBeVisible()

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download PDF' }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/^security-report-.+\.pdf$/)
})
