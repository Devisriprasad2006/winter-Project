import type { LucideIcon } from 'lucide-react'
import {
  Activity,
  BarChart3,
  Code2,
  FileText,
  Lock,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react'

export interface TechItem {
  name: string
  role: string
}

export interface FeatureItem {
  title: string
  description: string
  icon: LucideIcon
  accent: 'cyan' | 'emerald' | 'violet'
}

export interface StepItem {
  step: string
  title: string
  description: string
}

export interface DemoFinding {
  id: string
  type: string
  severity: 'Critical' | 'High' | 'Medium' | 'Low'
  cwe: string
  file: string
  line: number
  scanner: string
  snippet: string
  explanation: string
  remediation: string
  secureCode: string
}

export const technologies: TechItem[] = [
  { name: 'Python', role: 'Static & AST analysis' },
  { name: 'Java', role: 'Enterprise source scanning' },
  { name: 'FastAPI', role: 'Async REST API backend' },
  { name: 'React', role: 'TypeScript dashboard UI' },
  { name: 'Semgrep', role: 'Pattern-based SAST rules' },
  { name: 'Bandit', role: 'Python security linter' },
  { name: 'Google Gemini AI', role: 'Explanations & remediation' },
]

export const features: FeatureItem[] = [
  {
    title: 'Multi-language code scanning',
    description:
      'Upload multiple Java or Python files or paste source snippets directly in the browser for fast static analysis.',
    icon: Code2,
    accent: 'cyan',
  },
  {
    title: 'Vulnerability detection',
    description:
      'Combines Semgrep, Bandit, and custom language rules with AI-assisted review to surface injection, auth, and crypto flaws.',
    icon: ShieldAlert,
    accent: 'emerald',
  },
  {
    title: 'AI-powered vulnerability explanations',
    description:
      'Google Gemini translates raw scanner alerts into clear root-cause analysis and defensive impact explanations.',
    icon: Sparkles,
    accent: 'violet',
  },
  {
    title: 'Remediation suggestions',
    description:
      'Receive context-aware fix guidance and safer code examples without modifying your original source files automatically.',
    icon: Wrench,
    accent: 'emerald',
  },
  {
    title: 'Risk scoring and severity classification',
    description:
      'Findings are classified across Critical, High, Medium, and Low severities with an explainable 0–100 scan risk score.',
    icon: Activity,
    accent: 'cyan',
  },
  {
    title: 'Scan history and dashboard',
    description:
      'Track historical scans, filter vulnerabilities by severity or status, and monitor risk trends over time.',
    icon: BarChart3,
    accent: 'cyan',
  },
  {
    title: 'Detailed security reports',
    description:
      'Preview structured scan summaries in-app and export formatted PDF security reports for engineering reviews.',
    icon: FileText,
    accent: 'violet',
  },
  {
    title: 'Secure user authentication',
    description:
      'Argon2 password hashing, JWT session management, rate limiting, and strict per-user scan data isolation.',
    icon: Lock,
    accent: 'emerald',
  },
]

export const workflowSteps: StepItem[] = [
  {
    step: '01',
    title: 'Upload or submit your source code',
    description:
      'Drop Java or Python files or paste a snippet. Uploaded source is validated safely and never executed on the server.',
  },
  {
    step: '02',
    title: 'Analyze and detect vulnerabilities',
    description:
      'Deterministic scanners (Semgrep, Bandit, and custom rules) run alongside optional Google Gemini AI code review.',
  },
  {
    step: '03',
    title: 'Understand findings and apply remediation',
    description:
      'Inspect severity-ranked findings, review AI explanations and safer code examples, and download a PDF report.',
  },
]

export const aiCapabilities = [
  {
    title: 'Vulnerability explanations',
    detail:
      'Breaks down why a flagged line is risky, how untrusted input reaches a sink, and why the assigned severity applies.',
  },
  {
    title: 'Security analysis',
    detail:
      'Reviews redacted code context to surface candidate weaknesses—such as SSRF or access-control gaps—alongside static scanners.',
  },
  {
    title: 'Remediation guidance',
    detail:
      'Produces minimal, framework-appropriate code fixes and highlights potential side effects before you apply changes.',
  },
  {
    title: 'Scan summaries',
    detail:
      'Synthesizes scan findings into prioritized action items, highlighting critical risks and recurring insecure patterns.',
  },
]

export const demoDashboardStats = {
  totalScans: 14,
  riskScore: 68,
  vulnerabilities: 9,
  severityCounts: [
    { label: 'Critical', count: 1, tone: 'critical' },
    { label: 'High', count: 3, tone: 'high' },
    { label: 'Medium', count: 4, tone: 'medium' },
    { label: 'Low', count: 1, tone: 'low' },
  ],
  recentActivity: [
    { file: 'PaymentController.java', language: 'Java', score: 74, status: 'Completed' },
    { file: 'auth_service.py', language: 'Python', score: 62, status: 'Completed' },
    { file: 'webhook_client.py', language: 'Python', score: 41, status: 'Completed' },
  ],
}

export const demoFindings: DemoFinding[] = [
  {
    id: 'demo-sqli',
    type: 'SQL Injection',
    severity: 'Critical',
    cwe: 'CWE-89',
    file: 'PaymentController.java',
    line: 42,
    scanner: 'semgrep+custom',
    snippet: 'stmt.executeQuery("SELECT * FROM invoices WHERE id = " + invoiceId);',
    explanation:
      'User-supplied invoiceId is concatenated directly into a SQL query string, allowing an attacker to alter query structure and read or modify unauthorized records.',
    remediation:
      'Replace Statement concatenation with a PreparedStatement and bind invoiceId as a typed parameter.',
    secureCode:
      'PreparedStatement ps = conn.prepareStatement("SELECT * FROM invoices WHERE id = ?");\nps.setString(1, invoiceId);\nResultSet rs = ps.executeQuery();',
  },
  {
    id: 'demo-cmd',
    type: 'Command Injection',
    severity: 'High',
    cwe: 'CWE-78',
    file: 'auth_service.py',
    line: 19,
    scanner: 'bandit+custom',
    snippet: 'subprocess.run(f"openssl verify {cert_path}", shell=True)',
    explanation:
      'Passing an interpolated string with shell=True invokes a system shell, enabling command chaining if cert_path contains shell metacharacters.',
    remediation:
      'Pass an argument list to subprocess.run with shell=False and validate the file path against an allowed directory.',
    secureCode:
      'subprocess.run(["openssl", "verify", safe_cert_path], shell=False, check=True)',
  },
  {
    id: 'demo-ssrf',
    type: 'Server-Side Request Forgery',
    severity: 'Medium',
    cwe: 'CWE-918',
    file: 'webhook_client.py',
    line: 27,
    scanner: 'llm',
    snippet: 'return requests.get(callback_url, timeout=5).text',
    explanation:
      'Candidate issue identified by Gemini AI: callback_url is fetched without scheme or host allowlist validation, which could reach internal metadata or private network endpoints.',
    remediation:
      'Enforce HTTPS, resolve the hostname, block private/loopback IP ranges, and validate against an allowlist of permitted domains.',
    secureCode:
      'validate_https_allowlist(callback_url)\nreturn requests.get(callback_url, timeout=5, allow_redirects=False).text',
  },
]
