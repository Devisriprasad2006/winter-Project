import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const projectId = createHash('sha1').update(process.cwd()).digest('hex').slice(0, 12)
const databasePath = path.join(os.tmpdir(), `winter-project-e2e-${projectId}-${process.pid}.sqlite`)
const databaseUrl = `sqlite:///${databasePath.replace(/\\/g, '/')}`
const playwrightCli = path.resolve('node_modules/@playwright/test/cli.js')
const testRun = spawnSync(
  process.execPath,
  [playwrightCli, 'test'],
  {
    stdio: 'inherit',
    env: { ...process.env, SCA_E2E_DATABASE_URL: databaseUrl },
  },
)

for (const suffix of ['', '-wal', '-shm']) {
  const file = `${databasePath}${suffix}`
  if (existsSync(file)) rmSync(file)
}

if (testRun.error) {
  console.error(testRun.error)
  process.exitCode = 1
} else {
  process.exitCode = testRun.status ?? 1
}
