export const severities = ['Critical', 'High', 'Medium', 'Low'] as const

export type Severity = (typeof severities)[number]
export type ScanStatus = 'Pending' | 'Processing' | 'Completed' | 'Partially completed' | 'Failed' | 'Unknown'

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
  correctedCode?: string
  scannerSource?: string
  aiGenerated?: boolean
  impact?: string
}

export interface ScanRecord {
  id: string
  name: string
  lang: string
  date: string
  score: number
  status: ScanStatus
  statusMessage?: string
  aiStatus?: 'processing' | 'completed' | 'unavailable' | 'failed'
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

export const defaultPreferences: Preferences = {
  name: 'Workspace User',
  email: '',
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

export function formatDate(date: string) {
  return new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(date))
}
