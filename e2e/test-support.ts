import { randomUUID } from 'node:crypto'
import { expect, type Page } from '@playwright/test'

export async function registerAndLogin(page: Page) {
  const credentials = {
    name: 'E2E Workspace User',
    email: `e2e-${randomUUID()}@example.com`,
    password: 'E2E-Secure-Password-123!',
  }

  await page.goto('/')
  await page.getByRole('link', { name: 'Login' }).first().click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await page.getByRole('button', { name: 'Create a new account' }).click()
  await page.getByPlaceholder('Display name').fill(credentials.name)
  await page.getByPlaceholder('Email').fill(credentials.email)
  await page.getByPlaceholder('Password (12+ characters)').fill(credentials.password)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible()

  return credentials
}
