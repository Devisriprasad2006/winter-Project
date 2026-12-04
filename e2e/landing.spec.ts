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
  const commandInjectionTab = page.getByRole('tab', { name: /Command Injection/ })
  await commandInjectionTab.click()
  await expect(commandInjectionTab).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByRole('heading', { name: 'Command Injection' })).toBeVisible()
  await commandInjectionTab.focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('tab', { name: /Server-Side Request Forgery/ })).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByRole('heading', { name: 'Server-Side Request Forgery' })).toBeVisible()
  await page.keyboard.press('Home')
  await expect(page.getByRole('tab', { name: /SQL Injection/ })).toHaveAttribute('aria-selected', 'true')

  // Navigation section scrolling
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('link', { name: 'Features' }).click()
  await expect(page.locator('#features')).toBeInViewport()
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('link', { name: 'Technology' }).click()
  await expect(page.locator('#technology')).toBeInViewport()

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
    { width: 1440, height: 900 },
    { width: 1280, height: 800 },
    { width: 1024, height: 768 },
    { width: 768, height: 1024 },
    { width: 390, height: 844 },
    { width: 360, height: 800 },
  ]) {
    await page.setViewportSize(viewport)
    const layoutIssues = await page.evaluate(
      () => {
        const title = document.querySelector('.hero-copy h1')?.getBoundingClientRect()
        return {
          horizontalOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
          clippedHeroHeading: Boolean(title && title.right > document.documentElement.clientWidth + 1),
        }
      },
    )
    expect(layoutIssues.horizontalOverflow).toBe(false)
    expect(layoutIssues.clippedHeroHeading).toBe(false)
  }

  // Mobile navigation toggle
  await page.getByRole('button', { name: 'Open navigation menu' }).click()
  await expect(page.getByRole('navigation', { name: 'Mobile navigation' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('navigation', { name: 'Mobile navigation' })).toBeHidden()
  await expect(page.getByRole('button', { name: 'Open navigation menu' })).toBeFocused()
  await page.getByRole('button', { name: 'Open navigation menu' }).click()
  await page.getByRole('navigation', { name: 'Mobile navigation' }).getByRole('link', { name: 'Features' }).click()
  await expect(page.getByRole('navigation', { name: 'Mobile navigation' })).toBeHidden()

  // Reduced motion removes continuous visual motion while keeping the preview usable.
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('/')
  await expect(page.getByText('Demo scan complete · 62/100')).toBeVisible()
  await expect(page.locator('.hero-scan-beam')).toHaveCount(0)
  await expect(page.locator('.ambient-particle')).toHaveCount(0)
})
