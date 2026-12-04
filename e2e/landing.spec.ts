import { expect, test } from '@playwright/test'

test('landing page renders sections, interactive preview, routing, and responsive layouts', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.goto('/')

  await expect(
    page.getByRole('heading', {
      name: 'Write Secure Code. Detect Vulnerabilities Before They Become Threats.',
    }),
  ).toBeVisible()

  // Interactive preview tab switching
  await page.getByRole('tab', { name: /Command Injection/ }).click()
  await expect(page.getByRole('heading', { name: 'Command Injection' })).toBeVisible()

  // Navigation section scrolling
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('link', { name: 'Features' }).click()
  await expect(page.locator('#features')).toBeInViewport()

  // Start Scanning -> /register
  await page.getByRole('link', { name: 'Start Scanning' }).click()
  await expect(page).toHaveURL(/\/register$/)
  await expect(page.getByRole('heading', { name: 'Create account' })).toBeVisible()
  await page.getByRole('link', { name: 'Back to home' }).click()
  await expect(page).toHaveURL(/\/$/)

  // Login -> /login
  await page.getByRole('link', { name: 'Login' }).first().click()
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()

  // Check tablet and mobile layouts for zero horizontal overflow
  await page.goto('/')
  for (const viewport of [
    { width: 768, height: 1024 },
    { width: 375, height: 812 },
  ]) {
    await page.setViewportSize(viewport)
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    )
    expect(overflow).toBe(false)
  }

  // Mobile navigation toggle
  await page.getByRole('button', { name: 'Open navigation menu' }).click()
  await expect(page.getByRole('navigation', { name: 'Mobile navigation' })).toBeVisible()
})
