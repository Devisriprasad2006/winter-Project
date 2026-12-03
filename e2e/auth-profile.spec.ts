import { expect, test } from '@playwright/test'

import { registerAndLogin } from './test-support'

test('registration, profile changes, refresh persistence, and invalid login', async ({ page }) => {
  const credentials = await registerAndLogin(page)

  await page.getByRole('link', { name: 'Settings' }).click()
  await page.getByLabel('Display name').fill('Updated E2E User')
  await page.getByRole('button', { name: 'Save preferences' }).click()
  await expect(page.getByText('Account name updated on the server.')).toBeVisible()
  await page.reload()
  await expect(page.getByRole('button', { name: /Updated/ })).toBeVisible()

  await page.getByRole('button', { name: /Updated/ }).click()
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await page.getByPlaceholder('Email').fill(credentials.email)
  await page.getByPlaceholder('Password (12+ characters)').fill('incorrect-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByText('Invalid email or password')).toBeVisible()
})
