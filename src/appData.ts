export const severities = ['Critical', 'High', 'Medium', 'Low'] as const

export type Severity = (typeof severities)[number]
export type ScanStatus = 'Completed' | 'Running' | 'Failed'

export interface Finding {
  id: string
  scanId: string
  type: string
  severity: Severity
  file: string
  line: number
  cwe: string
  status: 'Open' | 'In Progress' | 'Fixed' | 'Accepted Risk'
  description: string
  vulnerable: string
  secure: string
}

export interface ScanRecord {
  id: string
  name: string
  lang: string
  date: string
  score: number
  status: ScanStatus
}

export interface Preferences {
  name: string
  email: string
  defaultLanguage: string
  theme: 'dark' | 'light'
  notifications: {
    criticalAlerts: boolean
    scanUpdates: boolean
    weeklySummary: boolean
  }
}

const findingExamples = [
  {
    type: 'SQL Injection',
    cwe: 'CWE-89',
    description: 'Untrusted input is concatenated into a SQL statement.',
    vulnerable: 'String query = "SELECT * FROM users WHERE name = \'" + name + "\'";\nStatement stmt = connection.createStatement();',
    secure: 'String query = "SELECT * FROM users WHERE name = ?";\nPreparedStatement stmt = connection.prepareStatement(query);\nstmt.setString(1, name);',
  },
  {
    type: 'Cross-Site Scripting',
    cwe: 'CWE-79',
    description: 'User-controlled content is rendered without output encoding.',
    vulnerable: 'return mark_safe(f"<h1>Hello {username}</h1>")',
    secure: 'return render_template("hello.html", username=username)',
  },
  {
    type: 'Hardcoded Credentials',
    cwe: 'CWE-798',
    description: 'A credential is stored directly in source code.',
    vulnerable: 'String password = "example-password";',
    secure: 'String password = System.getenv("DB_PASSWORD");',
  },
  {
    type: 'Command Injection',
    cwe: 'CWE-78',
    description: 'Untrusted input is passed to a shell command.',
    vulnerable: 'os.system("ping " + host)',
    secure: 'subprocess.run(["ping", host], shell=False, check=True)',
  },
  {
    type: 'Insecure Randomness',
    cwe: 'CWE-330',
    description: 'A predictable random value is used in a security-sensitive context.',
    vulnerable: 'const token = Math.random().toString(36)',
    secure: 'const token = crypto.randomUUID()',
  },
  {
    type: 'Path Traversal',
    cwe: 'CWE-22',
    description: 'A file path is built from user input without restricting its directory.',
    vulnerable: 'const content = readFileSync(basePath + req.query.file)',
    secure: 'const content = readFileSync(resolveSafePath(basePath, req.query.file))',
  },
  {
    type: 'Weak Cryptography',
    cwe: 'CWE-327',
    description: 'A deprecated cryptographic algorithm is used to protect data.',
    vulnerable: 'MessageDigest.getInstance("MD5")',
    secure: 'MessageDigest.getInstance("SHA-256")',
  },
  {
    type: 'Missing Authorization',
    cwe: 'CWE-862',
    description: 'The operation does not verify that the caller may access this resource.',
    vulnerable: 'return accountRepository.findById(accountId)',
    secure: 'authorize(accountId, currentUser);\nreturn accountRepository.findById(accountId)',
  },
]

const seedScans: ScanRecord[] = [
  { id: 'SC-2048', name: 'PaymentGateway.java', lang: 'Java', date: '2026-12-01T10:42:00.000Z', score: 72, status: 'Completed' },
  { id: 'SC-2047', name: 'auth-service.py', lang: 'Python', date: '2026-11-30T14:18:00.000Z', score: 84, status: 'Completed' },
  { id: 'SC-2046', name: 'api-handler.js', lang: 'JavaScript', date: '2026-11-29T09:05:00.000Z', score: 61, status: 'Completed' },
  { id: 'SC-2045', name: 'user-profile.php', lang: 'PHP', date: '2026-11-27T16:31:00.000Z', score: 78, status: 'Completed' },
]

const scanSeverityCounts: Record<string, Record<Severity, number>> = {
  'SC-2048': { Critical: 1, High: 3, Medium: 3, Low: 1 },
  'SC-2047': { Critical: 0, High: 1, Medium: 3, Low: 1 },
  'SC-2046': { Critical: 2, High: 4, Medium: 4, Low: 2 },
  'SC-2045': { Critical: 2, High: 4, Medium: 8, Low: 4 },
}

export const initialScans = seedScans

export const initialFindings: Finding[] = seedScans.flatMap((scan, scanIndex) => {
  let findingIndex = 0
  return severities.flatMap((severity) => {
    const count = scanSeverityCounts[scan.id][severity]
    return Array.from({ length: count }, () => {
      const example = findingExamples[(findingIndex + scanIndex) % findingExamples.length]
      const finding: Finding = {
        ...example,
        id: `${scan.id}-${String(findingIndex + 1).padStart(3, '0')}`,
        scanId: scan.id,
        severity,
        file: scan.name,
        line: 18 + findingIndex * 17,
        status: findingIndex % 5 === 0 ? 'In Progress' : 'Open',
      }
      findingIndex += 1
      return finding
    })
  })
})

export const defaultPreferences: Preferences = {
  name: 'Devi Sharma',
  email: 'devi@example.com',
  defaultLanguage: 'Java',
  theme: 'dark',
  notifications: {
    criticalAlerts: true,
    scanUpdates: true,
    weeklySummary: false,
  },
}

export function getCounts(findings: Finding[]) {
  return severities.reduce(
    (counts, severity) => {
      counts[severity] = findings.filter((finding) => finding.severity === severity).length
      return counts
    },
    { Critical: 0, High: 0, Medium: 0, Low: 0 } as Record<Severity, number>,
  )
}

export function getScore(findings: Finding[]) {
  const counts = getCounts(findings)
  return Math.max(0, Math.round(100 - counts.Critical * 8 - counts.High * 4 - counts.Medium * 2 - counts.Low))
}

export function formatDate(date: string) {
  return new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(date))
}

export function createDemoFindings(scanId: string, fileName: string, language: string): Finding[] {
  const count = 4 + (scanId.charCodeAt(scanId.length - 1) % 3)
  return Array.from({ length: count }, (_, index) => {
    const example = findingExamples[index % findingExamples.length]
    const severity = severities[(index + 1) % severities.length]
    return {
      ...example,
      id: `${scanId}-${String(index + 1).padStart(3, '0')}`,
      scanId,
      severity,
      file: fileName || `pasted-source.${language.toLowerCase()}`,
      line: 12 + index * 13,
      status: 'Open',
    }
  })
}
