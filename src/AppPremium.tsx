import { lazy, Suspense, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ChangeEvent, CSSProperties, Dispatch, DragEvent, FormEvent, ReactNode, SetStateAction } from 'react'
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useNavigate, useParams } from 'react-router-dom'
import {
  Activity, AlertTriangle, ArrowUpDown, BarChart3, Bell, BookOpen, Check,
  CheckCircle2, ChevronDown, ChevronLeft, ChevronRight, CircleHelp, Clipboard, ClipboardCheck,
  Clock3, Code2, Download, FileCode2, FileText, Filter, LayoutDashboard, Menu, Moon, Plus,
  Search, Settings, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Sparkles, Sun,
  Trash2, Upload, X, Zap,
} from 'lucide-react'
import {
  defaultPreferences, formatDate, getCounts, severities,
} from './appData'
import type { Finding, Preferences, ScanRecord, Severity } from './appData'
import {
  login, register, startScan, startGitHubScan, getScan, getHistory, getDashboard,
  getAllVulnerabilities, me, deleteScan, updateVulnerabilityStatus, getReportPreview,
  downloadReport, setAccessToken, explainFindingAI, summarizeScanAI, updateProfile,
  requestPasswordReset, confirmPasswordReset, changePassword, deleteAccount,
} from './api'
import './premium.css'
import { PrivacyPolicyPage, TermsOfServicePage } from './legal/LegalPages'

const LandingPage = lazy(() =>
  import('./landing/LandingPage').then((module) => ({ default: module.LandingPage })),
)

const Editor = lazy(() => import('@monaco-editor/react'))
const DistributionChart = lazy(() => import('./AnalyticsCharts').then((module) => ({ default: module.DistributionChart })))
const ActivityChart = lazy(() => import('./AnalyticsCharts').then((module) => ({ default: module.ActivityChart })))
const ScoreTrendChart = lazy(() => import('./AnalyticsCharts').then((module) => ({ default: module.ScoreTrendChart })))
const FrequencyChart = lazy(() => import('./AnalyticsCharts').then((module) => ({ default: module.FrequencyChart })))
const VulnerableFilesChart = lazy(() => import('./AnalyticsCharts').then((module) => ({ default: module.VulnerableFilesChart })))

const navItems = [
  { label: 'Overview', path: '/', icon: LayoutDashboard },
  { label: 'New Scan', path: '/scan', icon: FileCode2 },
  { label: 'Scan History', path: '/history', icon: Clock3 },
  { label: 'Vulnerabilities', path: '/vulnerabilities', icon: ShieldAlert },
  { label: 'Security Analytics', path: '/analytics', icon: BarChart3 },
  { label: 'Reports', path: '/reports', icon: FileText },
]
const referenceTime = Date.now()

interface ToastMessage {
  id: number
  message: string
  kind: 'success' | 'error' | 'info'
}

interface AppContextValue {
  sidebarCollapsed: boolean
  setSidebarCollapsed: Dispatch<SetStateAction<boolean>>
  scans: ScanRecord[]
  setScans: Dispatch<SetStateAction<ScanRecord[]>>
  findings: Finding[]
  setFindings: Dispatch<SetStateAction<Finding[]>>
  preferences: Preferences
  setPreferences: Dispatch<SetStateAction<Preferences>>
  addToast: (message: string, kind?: ToastMessage['kind']) => void
  dashboard: DashboardData | null
  dataLoading: boolean
  dataError: string | null
  refreshData: () => Promise<void>
}

interface DashboardData {
  total_scans: number
  total_vulnerabilities: number
  completed_scans: number
  severity_counts: Record<'critical' | 'high' | 'medium' | 'low' | 'informational', number>
  language_distribution: Record<string, number>
  recent_scans: Array<{
    id: string
    filename: string
    programming_language: string
    status: string
    risk_score: number
    created_at: string
  }>
  scan_activity: Array<{ date: string; scans: number }>
  risk_score_trends: Array<{ date: string; risk_score: number }>
  average_risk_score: number
}

const AppContext = createContext<AppContextValue | null>(null)

function useApp() {
  const context = useContext(AppContext)
  if (!context) throw new Error('App context is not available')
  return context
}

function readStorage<T>(key: string, fallback: T): T {
  const stored = localStorage.getItem(key)
  if (!stored) return fallback
  try {
    return JSON.parse(stored) as T
  } catch (error) {
    console.warn(`Could not read saved ${key}; using defaults.`, error)
    return fallback
  }
}

function readPreferences(): Preferences {
  const saved = readStorage<Partial<Preferences>>('secure-code-preferences', {})
  return {
    ...defaultPreferences,
    ...saved,
    name: defaultPreferences.name,
    email: '',
    notifications: { ...defaultPreferences.notifications, ...saved.notifications },
  }
}

function mapBackendFinding(finding: {
  id: string
  scan_id: string
  vulnerability_type: string
  severity: string
  file_name: string
  line_number: number
  rule_id: string
  description: string
  code_snippet: string | null
  status: string
  scanner_source?: string
  recommendation?: { secure_recommendation?: string; explanation?: string; impact?: string; corrected_code?: string | null; ai_generated?: boolean }
}): Finding {
  const severity = severities.find((item) => item.toLowerCase() === String(finding.severity).toLowerCase()) ?? 'Low'
  return {
    id: finding.id,
    scanId: finding.scan_id,
    type: finding.vulnerability_type,
    severity,
    file: finding.file_name,
    line: finding.line_number,
    cwe: finding.rule_id,
    status: finding.status === 'fixed'
      ? 'Fixed'
      : finding.status === 'accepted_risk'
        ? 'Accepted Risk'
        : finding.status === 'in_progress'
          ? 'In Progress'
          : 'Open',
    description: finding.recommendation?.explanation || finding.description,
    vulnerable: finding.code_snippet || '',
    secure: finding.recommendation?.secure_recommendation || 'Review this finding and apply a framework-specific secure implementation.',
    correctedCode: finding.recommendation?.corrected_code ?? undefined,
    scannerSource: finding.scanner_source,
    aiGenerated: finding.recommendation?.ai_generated,
    impact: finding.recommendation?.impact,
  }
}

function averageScore(scans: ScanRecord[]) {
  return scans.length ? Math.round(scans.reduce((sum, scan) => sum + scan.score, 0) / scans.length) : 0
}

function mapScanStatus(status: string): ScanRecord['status'] {
  switch (status) {
    case 'pending': return 'Pending'
    case 'processing': return 'Processing'
    case 'completed': return 'Completed'
    case 'partially_completed': return 'Partially completed'
    case 'failed': return 'Failed'
    default: return 'Unknown'
  }
}

function scanStatusTone(status: ScanRecord['status']) {
  if (status === 'Completed') return 'completed'
  if (status === 'Failed') return 'failed'
  if (status === 'Partially completed') return 'partial'
  return 'in-progress'
}

function Badge({ children, tone = '' }: { children: ReactNode; tone?: string }) {
  return <span className={`badge ${tone}`}>{children}</span>
}

function ToastStack({ toasts, onDismiss }: { toasts: ToastMessage[]; onDismiss: (id: number) => void }) {
  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((toast) => (
        <div className={`toast ${toast.kind}`} key={toast.id} role="status">
          {toast.kind === 'success' ? <CheckCircle2 size={17} /> : <AlertTriangle size={17} />}
          <span>{toast.message}</span>
          <button type="button" aria-label="Dismiss notification" onClick={() => onDismiss(toast.id)}><X size={15} /></button>
        </div>
      ))}
    </div>
  )
}

function Sidebar({ mobileOpen, collapsed, onClose }: { mobileOpen: boolean; collapsed: boolean; onClose: () => void }) {
  const { preferences } = useApp()
  return (
    <>
      {mobileOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={onClose} />}
      <aside className={`sidebar ${mobileOpen ? 'mobile-open' : ''} ${collapsed ? 'collapsed' : ''}`}>
        <div className="brand">
          <div className="brandmark"><ShieldCheck size={22} /></div>
          <div className="brandcopy"><b>SECURE</b><span>CODE ANALYZER</span></div>
          <span className="brand-version">LOCAL</span>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <nav aria-label="Main navigation">
          {navItems.map(({ label, path, icon: Icon }) => (
            <NavLink key={path} to={path} end={path === '/'} onClick={onClose} aria-label={label} title={collapsed ? label : undefined} className={({ isActive }) => `navitem ${isActive ? 'active' : ''}`}>
              <Icon size={18} /><span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebottom">
          <div className="side-divider" />
          <NavLink to="/settings" onClick={onClose} aria-label="Settings" title={collapsed ? 'Settings' : undefined} className={({ isActive }) => `navitem ${isActive ? 'active' : ''}`}><Settings size={18} /><span>Settings</span></NavLink>
          <NavLink to="/help" onClick={onClose} aria-label="Help & Documentation" title={collapsed ? 'Help & Documentation' : undefined} className={({ isActive }) => `navitem ${isActive ? 'active' : ''}`}><CircleHelp size={18} /><span>Help &amp; Documentation</span></NavLink>
          <div className="profile">
            <div className="avatar">{preferences.name.split(' ').map((part) => part[0]).join('').slice(0, 2).toUpperCase()}</div>
            <div className="profiletext"><b>{preferences.name}</b><span>{preferences.email}</span></div>
          </div>
        </div>
      </aside>
    </>
  )
}

function Topbar({ title, onMenu, onCollapse }: { title: string; onMenu: () => void; onCollapse: () => void }) {
  const { scans, findings, preferences, setPreferences, addToast } = useApp()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const [menu, setMenu] = useState<'profile' | 'notifications' | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const matchingFinding = findings.find((finding) =>
    `${finding.type} ${finding.file} ${finding.id}`.toLowerCase().includes(query.trim().toLowerCase()),
  )
  const matchingScan = scans.find((scan) => `${scan.name} ${scan.id}`.toLowerCase().includes(query.trim().toLowerCase()))

  function goToSearchResult() {
    if (!query.trim()) return
    if (matchingFinding) navigate(`/vulnerability/${matchingFinding.id}`)
    else if (matchingScan) navigate(`/results/${matchingScan.id}`)
    else if (query.trim()) addToast('No matching scan or vulnerability was found.', 'info')
    setQuery('')
  }

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        inputRef.current?.focus()
      }
      if (event.key === 'Escape') setMenu(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  return (
    <header className="topbar">
      <div className="topbar-leading">
        <button className="desktop-collapse" type="button" aria-label="Toggle sidebar" onClick={onCollapse}><Menu size={18} /></button>
        <button className="mobile-menu" type="button" aria-label="Open navigation" onClick={onMenu}><Menu size={20} /></button>
        <div className="pagecrumb"><span>Workspace</span><ChevronRight size={14} /><b>{title}</b></div>
      </div>
      <div className="topactions">
        <form className="globalsearch" onSubmit={(event) => { event.preventDefault(); goToSearchResult() }}>
          <Search size={16} /><input ref={inputRef} value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search scans and findings" aria-label="Search scans and findings" />
          <kbd>Ctrl K</kbd>
        </form>
        <div className="top-action-wrap">
          <button className="iconbtn notification-button" type="button" aria-label="Notifications" aria-expanded={menu === 'notifications'} onClick={() => setMenu(menu === 'notifications' ? null : 'notifications')}><Bell size={17} /><i /></button>
          {menu === 'notifications' && <div className="popover notification-popover"><b>Notifications</b><p>Your workspace is up to date.</p><button type="button" onClick={() => { navigate('/history'); setMenu(null) }}>Review recent scans <ChevronRight size={14} /></button></div>}
        </div>
        <button className="iconbtn theme-button" type="button" aria-label={`Switch to ${preferences.theme === 'dark' ? 'light' : 'dark'} theme`} onClick={() => setPreferences((current) => ({ ...current, theme: current.theme === 'dark' ? 'light' : 'dark' }))}>
          {preferences.theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
        </button>
        <div className="top-action-wrap">
          <button className="topprofile" type="button" aria-expanded={menu === 'profile'} onClick={() => setMenu(menu === 'profile' ? null : 'profile')}>
            <div className="avatar small">{preferences.name.split(' ').map((part) => part[0]).join('').slice(0, 2).toUpperCase()}</div><span>{preferences.name.split(' ')[0]}</span><ChevronDown size={14} />
          </button>
          {menu === 'profile' && <div className="popover profile-popover"><b>{preferences.name}</b><span>{preferences.email}</span><button type="button" onClick={() => { navigate('/settings'); setMenu(null) }}><Settings size={14} /> Account settings</button><button type="button" onClick={() => { setAccessToken(null); window.dispatchEvent(new Event('auth:logout')); setMenu(null) }}>Log out</button></div>}
        </div>
      </div>
    </header>
  )
}

function Layout({ title, children }: { title: string; children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const { sidebarCollapsed, setSidebarCollapsed } = useApp()
  return (
    <div className="app-shell">
      <Sidebar mobileOpen={mobileOpen} collapsed={sidebarCollapsed} onClose={() => setMobileOpen(false)} />
      <div className={`main-content ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}><Topbar title={title} onMenu={() => setMobileOpen(true)} onCollapse={() => setSidebarCollapsed((current) => !current)} /><main>{children}</main></div>
    </div>
  )
}

function PageHeading({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return <div className="pagehead"><div><h1>{title}</h1>{description && <p>{description}</p>}</div>{actions && <div className="page-actions">{actions}</div>}</div>
}

function PanelTitle({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return <div className="panel-title"><div><h2>{title}</h2>{subtitle && <span>{subtitle}</span>}</div>{action}</div>
}

function EmptyState({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return <div className="empty-state"><div className="empty-icon"><FileCode2 size={23} /></div><b>{title}</b><p>{description}</p>{action}</div>
}

function SecurityScore({ score }: { score: number }) {
  const tone = score >= 80 ? 'good' : score >= 60 ? 'fair' : 'poor'
  return (
    <div className={`score-ring ${tone}`} style={{ '--score': `${score}%` } as CSSProperties}>
      <div><strong>{score}</strong><span>out of 100</span></div>
    </div>
  )
}

function Overview() {
  const { scans, findings, dashboard, dataLoading, dataError, refreshData } = useApp()
  const navigate = useNavigate()
  const counts = dashboard?.severity_counts
    ? {
        Critical: dashboard.severity_counts.critical,
        High: dashboard.severity_counts.high,
        Medium: dashboard.severity_counts.medium,
        Low: dashboard.severity_counts.low,
      }
    : getCounts(findings)
  const score = dashboard?.average_risk_score ?? averageScore(scans)
  const distribution = severities.map((severity) => ({ name: severity, value: counts[severity], color: severityColor[severity] }))
  const recent = scans.slice(0, 5)
  const activity = dashboard?.scan_activity.map((item) => ({
    month: new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric' }).format(new Date(`${item.date}T00:00:00`)),
    scans: item.scans,
    score,
  })) ?? []
  return (
    <Layout title="Overview">
      <PageHeading title="Security overview" description="A clear view of your code security posture and recent activity."
        actions={<button className="button primary" type="button" onClick={() => navigate('/scan')}><Plus size={16} /> Start a scan</button>} />
      {dataLoading && <div className="demo-notice compact"><Activity size={15} /><span>Loading workspace data…</span></div>}
      {dataError && <div className="demo-notice compact"><AlertTriangle size={15} /><span>{dataError}</span><button type="button" className="text-button" onClick={() => void refreshData()}>Retry</button></div>}
      <div className="metric-grid">
        <MetricCard label="Total scans" value={dashboard?.total_scans ?? scans.length} note="Across this workspace" icon={<FileCode2 size={18} />} tone="teal" />
        <MetricCard label="Completed scans" value={dashboard?.completed_scans ?? scans.filter((scan) => scan.status === 'Completed').length} note="Ready to review" icon={<CheckCircle2 size={18} />} tone="blue" />
        <MetricCard label="Total vulnerabilities" value={dashboard?.total_vulnerabilities ?? findings.length} note="Across your scans" icon={<ShieldAlert size={18} />} tone="orange" />
        <MetricCard label="Estimated risk" value={`${score}/100`} note="Average across completed scans" icon={<ShieldCheck size={18} />} tone="green" />
      </div>
      <div className="severity-summary">
        {severities.map((severity) => <div className={`severity-tile ${severity.toLowerCase()}`} key={severity}><span>{severity}</span><b>{counts[severity]}</b><small>findings</small></div>)}
      </div>
      <div className="overview-charts">
        <section className="panel score-panel">
          <PanelTitle title="Security score" subtitle="Average posture across all completed scans" />
          <div className="score-content"><SecurityScore score={score} /><div className="score-insights"><span className="score-status"><span className="status-dot" />{score >= 70 ? 'Good standing' : 'Needs attention'}</span><p>Resolve critical and high-severity issues first to improve your overall score.</p><button type="button" className="text-button" onClick={() => navigate('/vulnerabilities')}>Review vulnerabilities <ChevronRight size={15} /></button></div></div>
        </section>
        <section className="panel chart-panel">
          <PanelTitle title="Vulnerability distribution" subtitle={`${findings.length} findings by severity`} />
          {findings.length ? <div className="distribution-content"><Suspense fallback={<ChartLoading />}><DistributionChart data={distribution} /></Suspense><div className="chart-legend">{distribution.map((item) => <div className="legend-row" key={item.name}><i style={{ background: item.color }} /><span>{item.name}</span><b>{item.value}</b></div>)}</div></div> : <EmptyState title="No findings yet" description="Run a scan to populate this chart." /> }
        </section>
      </div>
      <section className="panel chart-panel activity-panel">
        <PanelTitle title="Scan activity" subtitle="Monthly scan volume and average score" />
        <Suspense fallback={<ChartLoading />}><ActivityChart data={activity} /></Suspense>
      </section>
      <ScanTable scans={recent} findings={findings} />
    </Layout>
  )
}

const severityColor: Record<Severity, string> = { Critical: '#ef4444', High: '#f97316', Medium: '#f59e0b', Low: '#22c55e' }

function ChartLoading() {
  return <div className="chart-loading" aria-label="Loading chart" />
}

function MetricCard({ label, value, note, icon, tone }: { label: string; value: string | number; note: string; icon: ReactNode; tone: string }) {
  return <div className="metric-card"><div className={`metric-icon ${tone}`}>{icon}</div><span className="metric-label">{label}</span><b className="metric-value">{value}</b><small>{note}</small></div>
}

function ScanTable({ scans, findings }: { scans: ScanRecord[]; findings: Finding[] }) {
  const navigate = useNavigate()
  return (
    <section className="panel table-panel">
      <PanelTitle title="Recent scans" subtitle="Latest security activity" action={<NavLink className="text-button" to="/history">View history <ChevronRight size={15} /></NavLink>} />
      {scans.length ? <div className="table-scroll"><table><thead><tr><th>Project / file</th><th>Language</th><th>Scan date</th><th>Findings</th><th>Score</th><th>Status</th><th /></tr></thead><tbody>
        {scans.map((scan) => {
          const count = findings.filter((finding) => finding.scanId === scan.id).length
          return <tr key={scan.id} onClick={() => navigate(`/results/${scan.id}`)}><td><div className="file-cell"><span className="file-icon"><Code2 size={16} /></span><b>{scan.name}</b></div></td><td><Badge>{scan.lang}</Badge></td><td>{formatDate(scan.date)}</td><td><b>{count}</b></td><td><b>{scan.score}</b></td><td><Badge tone={scanStatusTone(scan.status)}>{scan.status}</Badge></td><td><ChevronRight size={15} /></td></tr>
        })}
      </tbody></table></div> : <EmptyState title="No scans to show" description="Your scan activity will appear here after you run a scan." />}
    </section>
  )
}

function NewScan() {
  const { scans, addToast, preferences, refreshData } = useApp()
  const navigate = useNavigate()
  const [language, setLanguage] = useState(preferences.defaultLanguage)
  const [code, setCode] = useState('public class LoginController {\n  public void authenticate(String username, String password) {\n    // Paste your source code here\n  }\n}')
  const [files, setFiles] = useState<File[]>([])
  const [progress, setProgress] = useState<number | null>(null)
  const [dragging, setDragging] = useState(false)
  const [repoUrl, setRepoUrl] = useState('')
  const [repoBranch, setRepoBranch] = useState('main')
  const [repoAuthorized, setRepoAuthorized] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)

  function acceptFiles(incoming: FileList | File[]) {
    const accepted: File[] = []
    const manifests = new Set(['requirements.txt', 'pyproject.toml', 'pom.xml', 'build.gradle'])
    Array.from(incoming).forEach((file) => {
      const extension = file.name.split('.').pop()?.toLowerCase() ?? ''
      if (!['java', 'py'].includes(extension) && !manifests.has(file.name.toLowerCase())) {
        addToast(`${file.name}: unsupported file type.`, 'error')
      } else if (file.size > 10 * 1024 * 1024) {
        addToast(`${file.name}: files must be 10 MB or smaller.`, 'error')
      } else {
        accepted.push(file)
      }
    })
    if (accepted.length) setFiles((current) => [...current, ...accepted.filter((file) => !current.some((item) => item.name === file.name && item.size === file.size))])
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    if (event.target.files) acceptFiles(event.target.files)
    event.target.value = ''
  }

  function onDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault()
    setDragging(false)
    acceptFiles(event.dataTransfer.files)
  }

  async function runRealScan() {
    setProgress(8)
    try {
      setProgress(28)
      const pending = await startScan(language, code, files)
      setProgress(55)
      let completed = false
      let scan = pending
      const deadline = Date.now() + 180_000
      let transientFailures = 0
      while (Date.now() < deadline) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000))
        try {
          scan = await getScan(pending.id)
          transientFailures = 0
        } catch (error) {
          transientFailures += 1
          if (transientFailures >= 5) throw error
          continue
        }
        setProgress((current) => current === null ? 55 : Math.min(92, current + 2))
        if (!['pending', 'processing'].includes(scan.status)) {
          completed = true
          break
        }
      }
      if (!completed) throw new Error('The scan did not complete within the timeout.')
      if (scan.status === 'failed') throw new Error(scan.error_message || 'Static analysis failed.')

      await refreshData()
      setProgress(100)
      addToast(scan.status === 'partially_completed'
        ? 'Scan completed with scanner limitations. Review the status before relying on results.'
        : 'Scan completed. Review the generated findings.', 'success')
      navigate(`/results/${scan.id}`)
    } catch (error) {
      setProgress(null)
      const message = error instanceof Error ? error.message : 'The scan could not be started.'
      addToast(message, 'error')
    }
  }

  const stage = progress === null ? '' : progress < 35 ? 'Preparing source files' : progress < 70 ? 'Running static analysis' : progress < 100 ? 'Storing findings and risk score' : 'Scan complete'
  const languageOptions = ['Java', 'Python']

  return (
    <Layout title="New Scan">
      <PageHeading title="Start a security scan" description="Upload Java or Python source code or paste a snippet for static analysis." />
      <div className="demo-notice"><Sparkles size={16} /><div><b>Static Analysis</b><span>Findings are scanner-derived and may include false positives. The optional LLM explains findings only.</span></div></div>
      <div className="scan-layout">
        <section className="panel upload-panel">
          <div className="step-heading"><span className="step-number">1</span><div><b>Upload source files</b><small>Drag and drop one or more files</small></div></div>
          <label className={`dropzone ${dragging ? 'dragging' : ''}`} onDragOver={(event) => { event.preventDefault(); setDragging(true) }} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
            <span className="upload-icon"><Upload size={23} /></span><b>Drop source files here</b><span>or choose files from your device</span>
            <span className="button secondary browse-button">Browse files</span>
            <small>Java, Python &amp; manifests (requirements.txt, pom.xml, etc.) · 10 MB max</small>
            <input ref={inputRef} type="file" accept=".java,.py,.txt,.toml,.xml,.gradle" multiple onChange={onFileChange} />
          </label>
          {files.length > 0 && <div className="uploaded-files"><div className="uploaded-heading"><b>Selected files</b><span>{files.length}</span></div>{files.map((file, index) => <div className="uploaded-file" key={`${file.name}-${file.size}-${index}`}><FileCode2 size={16} /><div><b>{file.name}</b><span>{(file.size / 1024).toFixed(1)} KB · {file.type || 'Source file'}</span></div><button type="button" aria-label={`Remove ${file.name}`} onClick={() => setFiles((current) => current.filter((_, fileIndex) => fileIndex !== index))}><X size={15} /></button></div>)}</div>}
        </section>
        <section className="panel editor-panel">
          <div className="step-heading"><span className="step-number">2</span><div><b>Paste source code</b><small>Enter Java or Python source</small></div>
            <select className="select-control language-select" value={language} onChange={(event) => setLanguage(event.target.value)} aria-label="Source language">{languageOptions.map((option) => <option key={option}>{option}</option>)}</select>
          </div>
          <div className="editor-wrap"><Suspense fallback={<div className="editor-loading">Loading code editor…</div>}><Editor height="390px" language={language.toLowerCase() === 'typescript' ? 'typescript' : language.toLowerCase()} value={code} onChange={(value) => setCode(value ?? '')} theme="vs-dark" options={{ fontSize: 13, minimap: { enabled: false }, padding: { top: 16 }, scrollBeyondLastLine: false, wordWrap: 'on', automaticLayout: true }} /></Suspense></div>
          <div className="editor-footnote"><Shield size={14} /> Uploaded source is processed only for the requested scan and is not executed. By running a scan, you confirm authorization under our <Link to="/terms">Terms</Link> and <Link to="/privacy">Privacy Policy</Link>.</div>
        </section>
      </div>
      {progress !== null ? <section className="scan-progress" aria-live="polite"><div className="progress-icon"><Activity size={19} /></div><div className="progress-body"><div className="progress-heading"><b>{stage}</b><span>{progress}%</span></div><div className="progress-track"><span style={{ width: `${progress}%` }} /></div><small>Static analysis is in progress</small></div></section> :
        <div className="scan-submit"><span>Previous scans: {scans.length}</span><button className="button primary" type="button" onClick={runRealScan}><Zap size={16} /> Run scan <ChevronRight size={16} /></button></div>}
      <section className="panel" style={{ marginTop: 18, padding: 20 }}>
        <div className="step-heading"><span className="step-number">3</span><div><b>Scan a public GitHub repository</b><small>Fetch up to 20 matching source/manifest files without cloning or executing code</small></div></div>
        <div className="form-grid" style={{ marginTop: 12 }}>
          <label>Repository URL<input value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} placeholder="https://github.com/owner/repo" /></label>
          <label>Branch or commit<input value={repoBranch} onChange={(e) => setRepoBranch(e.target.value)} placeholder="main" /></label>
        </div>
        <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
            <input type="checkbox" checked={repoAuthorized} onChange={(e) => setRepoAuthorized(e.target.checked)} />
            I confirm I am authorized to scan this repository.
          </label>
          <button
            type="button"
            className="button secondary"
            disabled={progress !== null || !repoUrl.trim() || !repoAuthorized}
            onClick={async () => {
              setProgress(25)
              try {
                const pending = await startGitHubScan(repoUrl.trim(), repoBranch.trim() || 'main', language, repoAuthorized)
                setProgress(65)
                let scan = pending
                const deadline = Date.now() + 180_000
                while (Date.now() < deadline) {
                  await new Promise((resolve) => window.setTimeout(resolve, 1000))
                  scan = await getScan(pending.id)
                  if (!['pending', 'processing'].includes(scan.status)) break
                }
                await refreshData()
                setProgress(100)
                navigate(`/results/${scan.id}`)
              } catch (err) {
                setProgress(null)
                const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
                addToast(detail || 'GitHub repository scan failed.', 'error')
              }
            }}
          >
            Scan GitHub repository
          </button>
        </div>
      </section>
    </Layout>
  )
}

function Results() {
  const { scanId } = useParams()
  const { scans, findings } = useApp()
  const navigate = useNavigate()
  const scan = scanId ? scans.find((item) => item.id === scanId) : scans[0]
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('All')
  const [sort, setSort] = useState<'severity' | 'file' | 'line'>('severity')
  const [aiSummary, setAiSummary] = useState<{
    summary: string
    critical_summary: string
    high_risk_summary: string
  } | null>(null)
  const [aiSummaryLoading, setAiSummaryLoading] = useState(false)
  const [aiSummaryError, setAiSummaryError] = useState<string | null>(null)

  async function downloadPdf() {
    if (!scan) return
    try {
      const blob = await downloadReport(scan.id)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `security-report-${scan.id}.pdf`
      document.body.append(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch {
      // The global API interceptor handles authentication errors.
    }
  }

  async function requestAISummary() {
    if (!scan) return
    setAiSummaryLoading(true)
    setAiSummaryError(null)
    try {
      setAiSummary(await summarizeScanAI(scan.id))
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setAiSummaryError(detail || 'SecureCodeLM summary is unavailable.')
    } finally {
      setAiSummaryLoading(false)
    }
  }
  if (!scan) return <Layout title="Scan Results"><EmptyState title="No scan selected" description="Run a scan to see results here." action={<NavLink className="button primary" to="/scan">Start a scan</NavLink>} /></Layout>
  const scanFindings = findings.filter((finding) => finding.scanId === scan.id)
  const counts = getCounts(scanFindings)
  const visible = scanFindings.filter((finding) =>
    (severity === 'All' || finding.severity === severity) &&
    `${finding.type} ${finding.file} ${finding.cwe} ${finding.description}`.toLowerCase().includes(query.toLowerCase()),
  ).sort((first, second) => sort === 'file' ? first.file.localeCompare(second.file) : sort === 'line' ? first.line - second.line : severities.indexOf(first.severity) - severities.indexOf(second.severity))
  const distribution = severities.map((item) => ({ name: item, value: counts[item], color: severityColor[item] }))
  return (
    <Layout title="Scan Results">
      <PageHeading title="Scan results" description={<span className="description-inline">Detailed findings for <b>{scan.name}</b></span>}
        actions={<><button className="button secondary" type="button" onClick={() => void downloadPdf()}><Download size={15} /> Download PDF</button><button className="button secondary" type="button" onClick={() => navigate('/reports')}><FileText size={15} /> Report preview</button></>} />
      {scan.status !== 'Completed' && <div className="demo-notice compact" role="status"><AlertTriangle size={15} /><span>{scan.status === 'Partially completed'
        ? `Some scanners could not finish. Available results may be incomplete.${scan.statusMessage ? ` ${scan.statusMessage}` : ''}`
        : scan.status === 'Failed'
          ? `This scan failed.${scan.statusMessage ? ` ${scan.statusMessage}` : ''}`
          : scan.status === 'Unknown'
            ? 'The backend returned an unrecognized scan status.'
            : `This scan is ${scan.status.toLowerCase()}; results may not be ready yet.`}</span></div>}
      <div className="result-summary">
        <section className="panel result-score-panel"><div><span className="eyebrow">SECURITY SCORE</span><SecurityScore score={scan.score} /></div><div className="result-score-copy"><Badge tone={scan.score >= 80 ? 'completed' : 'medium'}>{scan.score >= 80 ? 'Good' : 'Needs review'}</Badge><b>{scanFindings.length} findings detected</b><span>Scanned {formatDate(scan.date)}</span><small>Resolve higher-risk items first to strengthen your score.</small></div></section>
        <div className="result-severity-grid">{severities.map((item) => <div className={`severity-tile ${item.toLowerCase()}`} key={item}><span>{item}</span><b>{counts[item]}</b><small>findings</small></div>)}</div>
      </div>
      <section className="panel detail-section">
        <span className="eyebrow">SECURECODELM SECURITY SUMMARY</span>
        <h2>AI-generated summary</h2>
        {aiSummaryLoading && <p>Generating a summary from this scan's database records…</p>}
        {aiSummaryError && <div className="demo-notice compact"><AlertTriangle size={15} /><span>{aiSummaryError}</span></div>}
        {aiSummary ? (
          <>
            <p>{aiSummary.summary}</p>
            <h3>Critical findings</h3><p>{aiSummary.critical_summary}</p>
            <h3>High-risk findings</h3><p>{aiSummary.high_risk_summary}</p>
          </>
        ) : (
          !aiSummaryLoading && <p>No AI summary has been requested.</p>
        )}
        <button type="button" className="button secondary" disabled={aiSummaryLoading} onClick={() => void requestAISummary()}>
          <Sparkles size={15} /> {aiSummaryLoading ? 'Summarizing…' : 'Generate AI summary'}
        </button>
      </section>
      <section className="panel result-distribution">
        <PanelTitle title="Severity breakdown" subtitle="Findings in this scan" />
        <div className="result-chart-layout">{scanFindings.length ? <Suspense fallback={<ChartLoading />}><DistributionChart data={distribution} width="42%" height={175} innerRadius={47} outerRadius={68} /></Suspense> : <EmptyState title="No findings" description="No sample issues were generated for this scan." />}<div className="chart-legend horizontal">{distribution.map((item) => <div className="legend-row" key={item.name}><i style={{ background: item.color }} /><span>{item.name}</span><b>{item.value}</b></div>)}</div></div>
      </section>
      <section className="panel table-panel">
        <PanelTitle title="Vulnerability findings" subtitle={`${visible.length} of ${scanFindings.length} findings`} action={<Badge>{scan.id}</Badge>} />
        <div className="table-toolbar"><label className="searchfield"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search findings…" aria-label="Search findings" /></label><label className="filter-control"><Filter size={14} /><select value={severity} onChange={(event) => setSeverity(event.target.value)} aria-label="Filter by severity"><option>All</option>{severities.map((item) => <option key={item}>{item}</option>)}</select></label><label className="filter-control"><ArrowUpDown size={14} /><select value={sort} onChange={(event) => setSort(event.target.value as typeof sort)} aria-label="Sort findings"><option value="severity">Sort: severity</option><option value="file">Sort: file</option><option value="line">Sort: line</option></select></label></div>
        <FindingTable findings={visible} />
      </section>
    </Layout>
  )
}

function FindingTable({ findings }: { findings: Finding[] }) {
  const navigate = useNavigate()
  if (!findings.length) return <EmptyState title="No matching findings" description="Try changing your search or severity filter." />
  return <div className="table-scroll"><table><thead><tr><th>Vulnerability</th><th>Severity</th><th>Affected file</th><th>Line</th><th>Remediation</th><th /></tr></thead><tbody>{findings.map((finding) =>
    <tr key={finding.id} onClick={() => navigate(`/vulnerability/${finding.id}`)}><td><b>{finding.type}</b><small className="muted-cell">{finding.cwe}</small></td><td><Badge tone={finding.severity.toLowerCase()}>{finding.severity}</Badge></td><td><code className="file-code">{finding.file}</code></td><td>{finding.line}</td><td><Badge tone={finding.status === 'Fixed' ? 'completed' : finding.status === 'In Progress' ? 'in-progress' : 'open'}>{finding.status}</Badge></td><td><button className="row-action" type="button" aria-label={`View ${finding.type} details`} onClick={(event) => { event.stopPropagation(); navigate(`/vulnerability/${finding.id}`) }}><ChevronRight size={16} /></button></td></tr>,
  )}</tbody></table></div>
}

function VulnerabilityDetail() {
  const { id } = useParams()
  const { findings, setFindings, addToast, refreshData } = useApp()
  const finding = findings.find((item) => item.id === id)
  const [copied, setCopied] = useState('')
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState<string | null>(null)
  const [aiExplanation, setAiExplanation] = useState<{
    summary: string
    root_cause: string
    impact: string
    recommendation: string
    secure_code: string | null
  } | null>(null)
  if (!finding) return <Layout title="Vulnerability Details"><EmptyState title="Finding not found" description="It may have been removed from scan history." action={<NavLink className="button secondary" to="/vulnerabilities">Back to vulnerabilities</NavLink>} /></Layout>
  const findingId = finding.id

  async function copyCode(content: string, label: string) {
    try {
      await navigator.clipboard.writeText(content)
      setCopied(label)
      addToast(`${label} copied to clipboard.`, 'success')
      window.setTimeout(() => setCopied(''), 1800)
    } catch (error) {
      console.error('Clipboard access failed.', error)
      addToast('Clipboard access is unavailable in this browser.', 'error')
    }
  }

  async function requestAIExplanation() {
    setAiLoading(true)
    setAiError(null)
    try {
      const response = await explainFindingAI(findingId)
      setAiExplanation(response)
      await refreshData()
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setAiError(detail || 'SecureCodeLM could not provide an explanation.')
    } finally {
      setAiLoading(false)
    }
  }

  async function updateStatus(status: Finding['status']) {
    const apiStatus = status === 'In Progress'
      ? 'in_progress'
      : status === 'Fixed'
        ? 'fixed'
        : status === 'Accepted Risk'
          ? 'accepted_risk'
          : 'open'
    try {
      await updateVulnerabilityStatus(findingId, apiStatus)
      setFindings((current) => current.map((item) => item.id === findingId ? { ...item, status } : item))
      await refreshData()
      addToast('Remediation status updated.', 'success')
    } catch {
      addToast('Could not update finding status. Verify your session and try again.', 'error')
    }
  }

  return (
    <Layout title="Vulnerability Details">
      <PageHeading title={finding.type} description={<span className="description-inline">Finding {finding.id}</span>}
        actions={<NavLink className="button secondary" to={`/results/${finding.scanId}`}><ChevronLeft size={15} /> Back to scan</NavLink>} />
      <div className="detail-meta"><Badge tone={finding.severity.toLowerCase()}>{finding.severity} severity</Badge><Badge>{finding.cwe}</Badge><Badge><FileCode2 size={12} /> {finding.file}:{finding.line}</Badge>{finding.scannerSource && <Badge>Scanner: {finding.scannerSource}</Badge>}<label className="status-select">Remediation status<select value={finding.status} onChange={(event) => void updateStatus(event.target.value as Finding['status'])}><option>Open</option><option>In Progress</option><option>Fixed</option><option>Accepted Risk</option></select></label></div>
      <div className="detail-grid">
        <div className="detail-copy">
          <section className="panel detail-section"><span className="eyebrow">SCANNER FINDING</span><h2>What was identified?</h2><p>{finding.description}</p>{finding.impact && <><h3>Potential impact</h3><p>{finding.impact}</p></>}<h3>Why it matters</h3><p>If exploitable in the surrounding application, this pattern could affect confidentiality, integrity, or availability.</p></section>
          <section className="panel detail-section"><span className="eyebrow">{finding.aiGenerated ? 'AI-GENERATED RECOMMENDATION' : 'SECURE REMEDIATION'}</span><h2>How to remediate</h2><p>{finding.secure}</p><small>Review any AI-generated guidance against framework documentation and tests before applying it.</small></section>
          <section className="panel detail-section">
            <span className="eyebrow">SECURECODELM</span>
            <h2>AI explanation</h2>
            {aiLoading && <p>Generating a validated AI explanation…</p>}
            {aiError && <div className="demo-notice compact"><AlertTriangle size={15} /><span>{aiError}</span></div>}
            {aiExplanation ? (
              <>
                <p>{aiExplanation.summary}</p>
                <h3>Root cause</h3><p>{aiExplanation.root_cause}</p>
                <h3>Impact</h3><p>{aiExplanation.impact}</p>
                <h3>AI recommendation</h3><p>{aiExplanation.recommendation}</p>
              </>
            ) : (
              !aiLoading && <p>No live AI explanation has been requested.</p>
            )}
            <button type="button" className="button secondary" disabled={aiLoading} onClick={() => void requestAIExplanation()}>
              <Sparkles size={15} /> {aiLoading ? 'Analyzing…' : 'Request AI explanation'}
            </button>
          </section>
          <section className="panel detail-section references"><span className="eyebrow">REFERENCES</span><h2>Learn more</h2><a href={`https://cwe.mitre.org/data/definitions/${finding.cwe.replace('CWE-', '')}.html`} target="_blank" rel="noreferrer">{finding.cwe}: {finding.type} <ChevronRight size={14} /></a><a href="https://owasp.org/www-project-top-ten/" target="_blank" rel="noreferrer">OWASP Top 10 <ChevronRight size={14} /></a></section>
        </div>
        <section className="panel code-comparison"><PanelTitle title="Code comparison" subtitle={`Example at ${finding.file}:${finding.line}`} />
          <CodeBlock label="Vulnerable pattern" tone="vulnerable" code={finding.vulnerable} copied={copied === 'Vulnerable example'} onCopy={() => copyCode(finding.vulnerable, 'Vulnerable example')} />
          <CodeBlock label="Safer example" tone="secure" code={aiExplanation?.secure_code || finding.correctedCode || finding.secure} copied={copied === 'Safer example'} onCopy={() => copyCode(aiExplanation?.secure_code || finding.correctedCode || finding.secure, 'Safer example')} />
          <p className="code-disclaimer">Code examples are illustrative only. Adapt them to your framework and review before use.</p>
        </section>
      </div>
    </Layout>
  )
}

function CodeBlock({ label, tone, code, copied, onCopy }: { label: string; tone: string; code: string; copied: boolean; onCopy: () => void }) {
  return <div className={`code-block ${tone}`}><div className="code-block-head"><b>{label}</b><button type="button" className="copy-button" onClick={onCopy}>{copied ? <ClipboardCheck size={14} /> : <Clipboard size={14} />}{copied ? 'Copied' : 'Copy code'}</button></div><pre><code>{code}</code></pre></div>
}

function ConfirmDialog({ title, description, onCancel, onConfirm }: { title: string; description: string; onCancel: () => void; onConfirm: () => void }) {
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') onCancel()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onCancel])
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onCancel() }}><section className="confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="confirm-title"><div className="modal-icon"><Trash2 size={19} /></div><h2 id="confirm-title">{title}</h2><p>{description}</p><div className="modal-actions"><button className="button secondary" type="button" onClick={onCancel}>Cancel</button><button className="button danger" type="button" onClick={onConfirm}>Delete scan</button></div></section></div>
}

function History() {
  const { scans, findings, setScans, setFindings, addToast, refreshData } = useApp()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const [language, setLanguage] = useState('All languages')
  const [severity, setSeverity] = useState('All severities')
  const [dateRange, setDateRange] = useState('Any time')
  const [sort, setSort] = useState<'newest' | 'oldest' | 'score' | 'findings'>('newest')
  const [page, setPage] = useState(1)
  const [deleteId, setDeleteId] = useState<string | null>(null)
  const pageSize = 6
  const filtered = scans.filter((scan) => {
    const scanFindings = findings.filter((finding) => finding.scanId === scan.id)
    const days = (referenceTime - new Date(scan.date).getTime()) / 86400000
    const dateMatches = dateRange === 'Any time' || (dateRange === 'Last 7 days' ? days <= 7 : dateRange === 'Last 30 days' ? days <= 30 : days <= 90)
    const severityMatches = severity === 'All severities' || scanFindings.some((finding) => finding.severity === severity)
    return `${scan.name} ${scan.id}`.toLowerCase().includes(query.toLowerCase()) &&
      (language === 'All languages' || scan.lang === language) && severityMatches && dateMatches
  }).sort((first, second) => {
    if (sort === 'score') return second.score - first.score
    if (sort === 'findings') return findings.filter((item) => item.scanId === second.id).length - findings.filter((item) => item.scanId === first.id).length
    return sort === 'newest' ? second.date.localeCompare(first.date) : first.date.localeCompare(second.date)
  })
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize))
  const pageItems = filtered.slice((page - 1) * pageSize, page * pageSize)
  const deletingScan = scans.find((scan) => scan.id === deleteId)

  async function confirmDelete() {
    if (!deleteId) return
    try {
      await deleteScan(deleteId)
      setScans((current) => current.filter((scan) => scan.id !== deleteId))
      setFindings((current) => current.filter((finding) => finding.scanId !== deleteId))
      await refreshData()
      addToast('Scan and its findings deleted.', 'success')
      setDeleteId(null)
    } catch {
      addToast('Could not delete this scan. Verify your session and ownership.', 'error')
    }
  }

  return (
    <Layout title="Scan History">
      <PageHeading title="Scan history" description="Search, filter, and review your saved scans." actions={<NavLink className="button primary" to="/scan"><Plus size={16} /> New scan</NavLink>} />
      <section className="panel table-panel history-panel">
        <div className="history-toolbar">
          <label className="searchfield"><Search size={15} /><input value={query} onChange={(event) => { setQuery(event.target.value); setPage(1) }} placeholder="Search scans…" aria-label="Search scan history" /></label>
          <label className="filter-control"><Filter size={14} /><select value={language} onChange={(event) => { setLanguage(event.target.value); setPage(1) }} aria-label="Filter by language"><option>All languages</option>{Array.from(new Set(scans.map((scan) => scan.lang))).map((item) => <option key={item}>{item}</option>)}</select></label>
          <label className="filter-control"><Shield size={14} /><select value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(1) }} aria-label="Filter by severity"><option>All severities</option>{severities.map((item) => <option key={item}>{item}</option>)}</select></label>
          <label className="filter-control"><Clock3 size={14} /><select value={dateRange} onChange={(event) => { setDateRange(event.target.value); setPage(1) }} aria-label="Filter by date"><option>Any time</option><option>Last 7 days</option><option>Last 30 days</option><option>Last 90 days</option></select></label>
          <label className="filter-control sort-history"><ArrowUpDown size={14} /><select value={sort} onChange={(event) => { setSort(event.target.value as typeof sort); setPage(1) }} aria-label="Sort scan history"><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="score">Highest score</option><option value="findings">Most findings</option></select></label>
        </div>
        {pageItems.length ? <div className="table-scroll"><table><thead><tr><th>Scan ID</th><th>Project / file</th><th>Language</th><th>Date</th><th>Findings</th><th>Risk score</th><th>Status</th><th>Actions</th></tr></thead><tbody>{pageItems.map((scan) => {
          const scanFindings = findings.filter((finding) => finding.scanId === scan.id)
          const counts = getCounts(scanFindings)
          return <tr key={scan.id}><td><code className="scan-id">{scan.id}</code></td><td><b>{scan.name}</b><small className="muted-cell">{counts.Critical} critical · {counts.High} high</small>{scan.status === 'Partially completed' && scan.statusMessage && <small className="muted-cell">{scan.statusMessage}</small>}</td><td><Badge>{scan.lang}</Badge></td><td>{formatDate(scan.date)}</td><td>{scanFindings.length}</td><td><b>{scan.score}</b></td><td><Badge tone={scanStatusTone(scan.status)}>{scan.status}</Badge></td><td><div className="table-actions"><button type="button" className="row-action" aria-label={`View results for ${scan.name}`} title="View results" onClick={() => navigate(`/results/${scan.id}`)}><ChevronRight size={16} /></button><button type="button" className="row-action delete-action" aria-label={`Delete ${scan.name}`} title="Delete scan" onClick={() => setDeleteId(scan.id)}><Trash2 size={15} /></button></div></td></tr>
        })}</tbody></table></div> : <EmptyState title="No scans match these filters" description={scans.length ? 'Try adjusting the search or filters.' : 'Run a scan to create a history entry.'} action={!scans.length && <NavLink className="button primary" to="/scan">Start a scan</NavLink>} />}
        <div className="pagination"><span>Showing {filtered.length ? (page - 1) * pageSize + 1 : 0}–{Math.min(page * pageSize, filtered.length)} of {filtered.length} scans</span><div><button type="button" className="page-button" disabled={page <= 1} aria-label="Previous page" onClick={() => setPage((current) => Math.max(1, current - 1))}><ChevronLeft size={15} /></button><span>Page {page} of {pageCount}</span><button type="button" className="page-button" disabled={page >= pageCount} aria-label="Next page" onClick={() => setPage((current) => Math.min(pageCount, current + 1))}><ChevronRight size={15} /></button></div></div>
      </section>
      {deletingScan && <ConfirmDialog title="Delete this scan?" description={`This will permanently remove ${deletingScan.name} and its database findings.`} onCancel={() => setDeleteId(null)} onConfirm={() => void confirmDelete()} />}
    </Layout>
  )
}

function Vulnerabilities() {
  const { findings } = useApp()
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('All')
  const [sort, setSort] = useState<'severity' | 'type' | 'file'>('severity')
  const visible = findings.filter((finding) => (severity === 'All' || finding.severity === severity) &&
    `${finding.type} ${finding.file} ${finding.cwe} ${finding.description}`.toLowerCase().includes(query.toLowerCase()))
    .sort((first, second) => sort === 'type' ? first.type.localeCompare(second.type) : sort === 'file' ? first.file.localeCompare(second.file) : severities.indexOf(first.severity) - severities.indexOf(second.severity))
  return <Layout title="Vulnerabilities"><PageHeading title="Vulnerabilities" description="Triage and review findings across all saved scans." /><section className="panel table-panel"><PanelTitle title="All findings" subtitle={`${visible.length} of ${findings.length} findings`} /><div className="table-toolbar"><label className="searchfield"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search findings…" aria-label="Search all vulnerabilities" /></label><label className="filter-control"><Filter size={14} /><select value={severity} onChange={(event) => setSeverity(event.target.value)} aria-label="Filter severity"><option>All</option>{severities.map((item) => <option key={item}>{item}</option>)}</select></label><label className="filter-control"><ArrowUpDown size={14} /><select value={sort} onChange={(event) => setSort(event.target.value as typeof sort)} aria-label="Sort vulnerabilities"><option value="severity">Sort: severity</option><option value="type">Sort: name</option><option value="file">Sort: file</option></select></label></div><FindingTable findings={visible} /></section></Layout>
}

function Analytics() {
  const { scans, findings } = useApp()
  const [range, setRange] = useState('Last 90 days')
  const days = range === 'Last 7 days' ? 7 : range === 'Last 30 days' ? 30 : range === 'Last 90 days' ? 90 : Number.POSITIVE_INFINITY
  const filteredScans = scans.filter((scan) => (referenceTime - new Date(scan.date).getTime()) / 86400000 <= days)
  const completedScans = filteredScans.filter((scan) => scan.status === 'Completed')
  const filteredIds = new Set(filteredScans.map((scan) => scan.id))
  const filteredFindings = findings.filter((finding) => filteredIds.has(finding.scanId))
  const counts = getCounts(filteredFindings)
  const trend = completedScans.slice().sort((first, second) => first.date.localeCompare(second.date)).map((scan) => ({
    date: new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric' }).format(new Date(scan.date)),
    score: scan.score,
    findings: findings.filter((finding) => finding.scanId === scan.id).length,
  }))
  const fileStats = Object.entries(filteredFindings.reduce<Record<string, number>>((accumulator, finding) => {
    accumulator[finding.file] = (accumulator[finding.file] ?? 0) + 1
    return accumulator
  }, {})).map(([file, value]) => ({ file, value })).sort((first, second) => second.value - first.value).slice(0, 5)
  const severityData = severities.map((severity) => ({ name: severity, value: counts[severity], color: severityColor[severity] }))
  const scoreChange = trend.length > 1 ? trend[trend.length - 1].score - trend[0].score : 0
  return (
    <Layout title="Security Analytics">
      <PageHeading title="Security analytics" description="Explore posture, severity, and scan activity across your workspace." actions={<label className="range-select"><SlidersHorizontal size={15} /><select value={range} onChange={(event) => setRange(event.target.value)} aria-label="Analytics date range"><option>Last 7 days</option><option>Last 30 days</option><option>Last 90 days</option><option>All time</option></select></label>} />
      <div className="analytics-stat-grid"><MetricCard label="Scans in range" value={filteredScans.length} note={range} icon={<Activity size={18} />} tone="teal" /><MetricCard label="Average score" value={`${averageScore(completedScans)}/100`} note={`${scoreChange >= 0 ? '+' : ''}${scoreChange} points in range`} icon={<ShieldCheck size={18} />} tone="blue" /><MetricCard label="Findings" value={filteredFindings.length} note="Across filtered scans" icon={<ShieldAlert size={18} />} tone="orange" /></div>
      <div className="analytics-grid">
        <section className="panel chart-panel analytics-wide"><PanelTitle title="Security score trend" subtitle="Score per completed scan" />{trend.length ? <Suspense fallback={<ChartLoading />}><ScoreTrendChart data={trend} /></Suspense> : <EmptyState title="No scans in this period" description="Choose a wider date range to see a trend." />}</section>
        <section className="panel chart-panel"><PanelTitle title="Severity distribution" subtitle={`${filteredFindings.length} findings`} />{filteredFindings.length ? <div className="distribution-content analytics-pie"><Suspense fallback={<ChartLoading />}><DistributionChart data={severityData} width="56%" height={230} innerRadius={55} outerRadius={78} /></Suspense><div className="chart-legend">{severityData.map((item) => <div className="legend-row" key={item.name}><i style={{ background: item.color }} /><span>{item.name}</span><b>{item.value}</b></div>)}</div></div> : <EmptyState title="No findings in this period" description="Try a wider date range." />}</section>
        <section className="panel chart-panel"><PanelTitle title="Scan frequency" subtitle="Findings per scan" />{trend.length ? <Suspense fallback={<ChartLoading />}><FrequencyChart data={trend} /></Suspense> : <EmptyState title="No activity yet" description="Run a scan to create analytics." />}</section>
        <section className="panel chart-panel"><PanelTitle title="Most vulnerable files" subtitle="Highest number of scanner findings" />{fileStats.length ? <Suspense fallback={<ChartLoading />}><VulnerableFilesChart data={fileStats} /></Suspense> : <EmptyState title="No file data" description="File comparisons appear after scans." />}</section>
      </div>
    </Layout>
  )
}

function Reports() {
  const { scans, findings, addToast } = useApp()
  const [selectedId, setSelectedId] = useState('')
  const [previewAttempt, setPreviewAttempt] = useState(0)
  const [previewState, setPreviewState] = useState<{
    scanId: string
    attempt: number
    data?: {
    filename: string
    language: string
    status: string
    risk_score: number
    findings: Array<{
      severity: string
      type: string
      file: string
      line: number
      description: string
      scanner_source: string
      rule_id: string
      status: string
      recommendation: string | null
      ai_generated: boolean
      code_snippet: string | null
      corrected_code: string | null
      analysis_details: {
        root_cause?: string
        why_vulnerable?: string
        attack_scenario?: string
        exploitation_conditions?: string
        security_best_practices?: string[]
        steps_to_fix?: string[]
      } | null
    }>
    }
    error?: string
  } | null>(null)
  const scan = scans.find((item) => item.id === selectedId) ?? scans[0]
  const validSelectedId = scan?.id ?? ''
  const scanFindings = findings.filter((finding) => finding.scanId === validSelectedId)
  const counts = getCounts(scanFindings)
  const navigate = useNavigate()
  const currentPreviewState = previewState?.scanId === validSelectedId && previewState.attempt === previewAttempt
    ? previewState
    : null
  const preview = currentPreviewState?.data ?? null
  const reportError = currentPreviewState?.error ?? null
  const previewLoading = Boolean(validSelectedId && !currentPreviewState)

  useEffect(() => {
    if (!validSelectedId) return
    let active = true
    getReportPreview(validSelectedId)
      .then((value) => {
        if (active) setPreviewState({ scanId: validSelectedId, attempt: previewAttempt, data: value })
      })
      .catch(() => {
        if (active) setPreviewState({
          scanId: validSelectedId,
          attempt: previewAttempt,
          error: 'Could not load this report preview.',
        })
      })
    return () => {
      active = false
    }
  }, [validSelectedId, previewAttempt])

  const retryPreview = () => setPreviewAttempt((attempt) => attempt + 1)

  async function downloadPdf() {
    if (!scan) return
    try {
      const blob = await downloadReport(scan.id)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `security-report-${scan.id}.pdf`
      document.body.append(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      addToast('Backend PDF report downloaded.', 'success')
    } catch {
      addToast('Could not download the PDF report.', 'error')
    }
  }
  return (
    <Layout title="Reports">
      <PageHeading title="Security reports" description="Preview and download reports generated from real scan records." actions={scan ? <button type="button" className="button primary" onClick={() => void downloadPdf()}><Download size={15} /> Download PDF</button> : undefined} />
      {scans.length ? <>
        <div className="report-select-row"><label htmlFor="report-scan">Report for</label><select id="report-scan" className="select-control" value={validSelectedId} onChange={(event) => setSelectedId(event.target.value)}>{scans.map((item) => <option key={item.id} value={item.id}>{item.name} · {item.id}</option>)}</select><Badge>Owned scan</Badge></div>
        {previewLoading && <div className="demo-notice compact" role="status"><Activity size={15} /><span>Loading report preview…</span></div>}
        {reportError && <div className="demo-notice compact" role="alert"><AlertTriangle size={15} /><span>{reportError}</span><button type="button" className="text-button" onClick={retryPreview}>Retry</button></div>}
        {scan && preview && !previewLoading && <article className="panel report-preview">
          <div className="report-cover"><div className="report-brand"><ShieldCheck size={21} /><span>SECURE CODE ANALYZER</span></div><Badge tone="medium">SCANNER REPORT</Badge><h2>Security scan report</h2><p>{preview?.filename ?? scan.name}</p><span>Scan {scan.id} · {formatDate(scan.date)}</span></div>
          <div className="report-body"><div className="report-summary"><div><span>Estimated risk</span><b>{preview?.risk_score ?? scan.score}<small>/100</small></b></div><div><span>Total findings</span><b>{scanFindings.length}</b></div><div><span>Language</span><b className="report-lang">{preview?.language ?? scan.lang}</b></div></div>
            <h3>Severity breakdown</h3><div className="report-severity">{severities.map((severity) => <div key={severity}><i style={{ background: severityColor[severity] }} /><span>{severity}</span><b>{counts[severity]}</b></div>)}</div>
            <h3>Findings and remediation</h3>{preview.findings.length ? <div className="report-findings">{preview.findings.map((finding, index) => <div className="report-finding" key={`${finding.file}-${finding.line}-${index}`}><div><Badge tone={finding.severity.toLowerCase()}>{finding.severity}</Badge><b>{finding.type}</b></div><span>{finding.file}:{finding.line} · {finding.scanner_source} · {finding.rule_id} · {finding.status}</span><p><b>Vulnerability description:</b> {finding.description}</p>{finding.analysis_details?.root_cause && <p><b>Root cause:</b> {finding.analysis_details.root_cause}</p>}{finding.analysis_details?.why_vulnerable && <p><b>Why vulnerable:</b> {finding.analysis_details.why_vulnerable}</p>}{finding.analysis_details?.attack_scenario && <p><b>Conditional attack scenario:</b> {finding.analysis_details.attack_scenario}</p>}{finding.analysis_details?.exploitation_conditions && <p><b>Exploitation conditions:</b> {finding.analysis_details.exploitation_conditions}</p>}{finding.recommendation && <p><b>{finding.ai_generated ? 'AI recommendation:' : 'Recommendation:'}</b> {finding.recommendation}</p>}{finding.analysis_details?.steps_to_fix && finding.analysis_details.steps_to_fix.length > 0 && <ol>{finding.analysis_details.steps_to_fix.map((step, stepIndex) => <li key={`${stepIndex}-${step}`}>{step}</li>)}</ol>}{finding.code_snippet && <pre className="report-finding-code"><b>Vulnerable code</b>{'\n'}{finding.code_snippet}</pre>}{finding.corrected_code && <pre className="report-finding-code secure"><b>Corrected secure code</b>{'\n'}{finding.corrected_code}</pre>}</div>)}</div> : <p>No scanner findings were reported for this scan.</p>}
            <div className="report-footnote"><AlertTriangle size={15} /> Scanner findings may be incomplete or false positives. This report is not a guarantee of security.</div>
            <button type="button" className="text-button" onClick={() => navigate(`/results/${scan.id}`)}>Open full scan results <ChevronRight size={15} /></button>
          </div>
        </article>}
      </> : <section className="panel"><EmptyState title="No reports available" description="Run a scan to generate a report." action={<NavLink className="button primary" to="/scan">Start a scan</NavLink>} /></section>}
    </Layout>
  )
}

function SettingsPage() {
  const { preferences, setPreferences, addToast } = useApp()
  const navigate = useNavigate()
  const [saved, setSaved] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [deletePassword, setDeletePassword] = useState('')
  const [accountBusy, setAccountBusy] = useState(false)
  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!preferences.name.trim()) {
      addToast('Enter a display name.', 'error')
      return
    }
    try {
      const profile = await updateProfile(preferences.name.trim())
      setPreferences((current) => ({ ...current, name: profile.name, email: profile.email }))
      setSaved(true)
      addToast('Account name updated on the server. Other preferences remain local.', 'success')
      window.setTimeout(() => setSaved(false), 1800)
    } catch {
      addToast('Could not update the account name.', 'error')
    }
  }
  function resetSettings() {
    setPreferences((current) => ({ ...defaultPreferences, name: current.name, email: current.email }))
    addToast('Preferences reset to defaults.', 'success')
  }
  function setNotification(key: keyof Preferences['notifications'], checked: boolean) {
    setPreferences((current) => ({ ...current, notifications: { ...current.notifications, [key]: checked } }))
  }
  return (
    <Layout title="Settings">
      <PageHeading title="Settings" description="Manage your local profile and application preferences." />
      <form className="settings-layout" onSubmit={saveSettings}>
        <section className="panel settings-section"><div className="settings-section-head"><div className="settings-icon"><Settings size={17} /></div><div><h2>Profile information</h2><p>Account details loaded from the authenticated backend user.</p></div></div>
          <div className="form-grid"><label>Display name<input value={preferences.name} onChange={(event) => setPreferences((current) => ({ ...current, name: event.target.value }))} autoComplete="name" required /></label><label>Email address<input type="email" value={preferences.email} autoComplete="email" readOnly aria-readonly="true" /><small>Email updates are not currently supported.</small></label></div>
        </section>
        <section className="panel settings-section"><div className="settings-section-head"><div className="settings-icon"><SlidersHorizontal size={17} /></div><div><h2>Application preferences</h2><p>Adjust how the workspace looks and behaves.</p></div></div>
          <div className="form-grid"><label>Default scan language<select value={preferences.defaultLanguage} onChange={(event) => setPreferences((current) => ({ ...current, defaultLanguage: event.target.value }))}>{['Java', 'Python'].map((item) => <option key={item}>{item}</option>)}</select></label><label>Theme<select value={preferences.theme} onChange={(event) => setPreferences((current) => ({ ...current, theme: event.target.value as Preferences['theme'] }))}><option value="dark">Dark</option><option value="light">Light</option></select></label></div>
        </section>
        <section className="panel settings-section"><div className="settings-section-head"><div className="settings-icon"><Bell size={17} /></div><div><h2>Notification preferences</h2><p>Choose local interface notification preferences.</p></div></div>
          <SwitchRow label="Critical vulnerability alerts" checked={preferences.notifications.criticalAlerts} onChange={(checked) => setNotification('criticalAlerts', checked)} /><SwitchRow label="Scan completion updates" checked={preferences.notifications.scanUpdates} onChange={(checked) => setNotification('scanUpdates', checked)} /><SwitchRow label="Weekly security summary" checked={preferences.notifications.weeklySummary} onChange={(checked) => setNotification('weeklySummary', checked)} />
        </section>
        <div className="settings-actions"><button type="button" className="button secondary" onClick={resetSettings}>Reset to defaults</button><button type="submit" className="button primary">{saved ? <Check size={16} /> : null}{saved ? 'Saved' : 'Save preferences'}</button></div>
      </form>
      <div className="settings-layout" style={{ marginTop: 20 }}>
        <section className="panel settings-section">
          <div className="settings-section-head"><div className="settings-icon"><Shield size={17} /></div><div><h2>Security & account management</h2><p>Update your password or permanently delete your account and scan history.</p></div></div>
          <div className="form-grid">
            <label>Current password<input type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" /></label>
            <label>New password (12+ chars)<input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" minLength={12} /></label>
          </div>
          <div style={{ marginTop: 12, display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="button secondary"
              disabled={accountBusy || !currentPassword || newPassword.length < 12}
              onClick={async () => {
                setAccountBusy(true)
                try {
                  await changePassword(currentPassword, newPassword)
                  setCurrentPassword('')
                  setNewPassword('')
                  addToast('Password updated successfully.', 'success')
                } catch {
                  addToast('Could not update password. Verify your current password.', 'error')
                } finally {
                  setAccountBusy(false)
                }
              }}
            >
              Update password
            </button>
          </div>
          <div className="side-divider" style={{ margin: '18px 0' }} />
          <div className="form-grid">
            <label>Confirm password to delete account<input type="password" value={deletePassword} onChange={(e) => setDeletePassword(e.target.value)} placeholder="Enter your password" /></label>
          </div>
          <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <small>Deleting your account permanently removes all scans, findings, and reports.</small>
            <button
              type="button"
              className="button danger"
              disabled={accountBusy || !deletePassword}
              onClick={async () => {
                setAccountBusy(true)
                try {
                  await deleteAccount(deletePassword)
                  setAccessToken(null)
                  window.dispatchEvent(new Event('auth:logout'))
                  navigate('/')
                } catch {
                  addToast('Could not delete account. Verify your password.', 'error')
                } finally {
                  setAccountBusy(false)
                }
              }}
            >
              Delete account
            </button>
          </div>
        </section>
      </div>
    </Layout>
  )
}

function SwitchRow({ label, checked, onChange }: { label: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return <label className="switch-row"><span><b>{label}</b><small>Stored only in this browser</small></span><input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} /><span className="switch-ui" aria-hidden="true" /></label>
}

const helpTopics = [
  { title: 'What is Secure Code Analyzer?', content: 'Secure Code Analyzer uses a FastAPI backend and static-analysis engines to inspect Java and Python source code, store findings, and generate reports.' },
  { title: 'How do I upload source files?', content: 'Open New Scan, drop supported source files into the upload area or choose Browse files. Java and Python files are checked for an allowed extension and 10 MB size limit before analysis.' },
  { title: 'How do I start a scan?', content: 'Choose Java or Python, upload a source file or paste code, and select Run scan. The backend processes the request and reports real scanner findings or scanner limitations.' },
  { title: 'How should I interpret risk scores?', content: 'The risk score is a weighted estimate capped at 100. Scanner limitations and false positives mean it is not a guarantee of security or a substitute for review.' },
  { title: 'What do severity levels mean?', content: 'Critical and High findings should normally be prioritized first. Medium and Low findings still require review based on the application context and threat model.' },
  { title: 'How do I generate a report?', content: 'Open Reports, select an owned scan, and download the PDF generated by the backend.' },
  { title: 'Where is my data stored?', content: 'Scans and findings are stored in the configured backend database. Theme and interface preferences remain local to this browser.' },
]

function Help() {
  const [open, setOpen] = useState<number | null>(0)
  return (
    <Layout title="Help & Documentation">
      <PageHeading title="Help & documentation" description="Quick guidance for using Secure Code Analyzer." />
      <div className="help-intro"><div className="help-intro-icon"><BookOpen size={23} /></div><div><span className="eyebrow">GETTING STARTED</span><h2>Review scanner findings safely</h2><p>Use these guides to submit source, review findings, and export owned reports.</p></div></div>
      <div className="help-grid">
        <section className="panel help-card"><span className="help-card-icon"><Upload size={18} /></span><h3>1. Add source</h3><p>Upload supported code files or paste a snippet in the scan workspace.</p><NavLink className="text-button" to="/scan">Open new scan <ChevronRight size={14} /></NavLink></section>
        <section className="panel help-card"><span className="help-card-icon"><ShieldAlert size={18} /></span><h3>2. Review findings</h3><p>Filter by severity, search findings, and inspect code examples and guidance.</p><NavLink className="text-button" to="/vulnerabilities">Browse findings <ChevronRight size={14} /></NavLink></section>
        <section className="panel help-card"><span className="help-card-icon"><FileText size={18} /></span><h3>3. Export a report</h3><p>Preview a scan summary and download the backend-generated PDF.</p><NavLink className="text-button" to="/reports">Open reports <ChevronRight size={14} /></NavLink></section>
      </div>
      <section className="panel faq-panel"><PanelTitle title="Frequently asked questions" subtitle="Learn the core workflows" />
        {helpTopics.map((topic, index) => <div className={`faq-item ${open === index ? 'open' : ''}`} key={topic.title}><button type="button" aria-expanded={open === index} onClick={() => setOpen(open === index ? null : index)}><span>{topic.title}</span><ChevronDown size={16} /></button>{open === index && <p>{topic.content}</p>}</div>)}
      </section>
      <div className="demo-notice help-disclaimer"><Sparkles size={16} /><div><b>Security limitations</b><span>Static analysis can miss issues and produce false positives. Review findings against the application context and use security testing before release decisions.</span></div></div>
    </Layout>
  )
}

function AuthGate({
  onAuthenticated,
  initialError,
  initialMode = 'login',
}: {
  onAuthenticated: () => void
  initialError: string
  initialMode?: 'login' | 'register' | 'reset'
}) {
  const navigate = useNavigate()
  const [mode, setMode] = useState<'login' | 'register' | 'reset'>(initialMode)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [notice, setNotice] = useState('')
  const [error, setError] = useState(initialError)
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setNotice('')
    setBusy(true)
    try {
      if (mode === 'reset') {
        if (resetToken.trim()) {
          await confirmPasswordReset(resetToken.trim(), password)
          setNotice('Password reset complete. You can now sign in.')
          setMode('login')
          setPassword('')
          setResetToken('')
        } else {
          const result = await requestPasswordReset(email)
          setNotice(result.message || 'If an account exists for this email, reset instructions were issued.')
        }
        return
      }
      if (mode === 'register') await register(name, email, password)
      await login(email, password)
      onAuthenticated()
      navigate('/', { replace: true })
    } catch (caught) {
      const detail = (caught as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setError(detail || 'Authentication failed. Check the backend and try again.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="app-shell" style={{ display: 'grid', placeItems: 'center', background: 'var(--bg)' }}>
      <section className="panel" style={{ width: 'min(420px, calc(100vw - 32px))', padding: 24 }}>
        <div className="brand" style={{ position: 'static', marginBottom: 24 }}>
          <div className="brandmark"><ShieldCheck size={22} /></div>
          <div className="brandcopy"><b>SECURE</b><span>CODE ANALYZER</span></div>
        </div>
        <h1 style={{ margin: '0 0 8px' }}>
          {mode === 'login' ? 'Sign in' : mode === 'register' ? 'Create account' : 'Reset password'}
        </h1>
        <p style={{ marginBottom: 20 }}>
          {mode === 'reset'
            ? 'Request a reset token via email or confirm a reset with your token.'
            : 'Use the backend API to access your private scans.'}
        </p>
        <form onSubmit={submit} style={{ display: 'grid', gap: 12 }}>
          {mode === 'register' && <input className="select-control" value={name} onChange={(event) => setName(event.target.value)} placeholder="Display name" required />}
          {(mode === 'login' || mode === 'register' || (mode === 'reset' && !resetToken.trim())) && (
            <input className="select-control" type="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="Email" required={mode !== 'reset' || !resetToken.trim()} />
          )}
          {mode === 'reset' && (
            <input className="select-control" value={resetToken} onChange={(event) => setResetToken(event.target.value)} placeholder="Reset token (if you already have one)" />
          )}
          {(mode !== 'reset' || resetToken.trim().length > 0) && (
            <input className="select-control" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder={mode === 'reset' ? 'New password (12+ characters)' : 'Password (12+ characters)'} minLength={12} required />
          )}
          {notice && <div className="demo-notice compact"><CheckCircle2 size={15} /><span>{notice}</span></div>}
          {error && <div className="demo-notice compact"><AlertTriangle size={15} /><span>{error}</span></div>}
          <button className="button primary" type="submit" disabled={busy}>
            {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : mode === 'register' ? 'Create account' : resetToken.trim() ? 'Confirm password reset' : 'Request reset'}
          </button>
          {mode === 'login' && (
            <button className="text-button" type="button" onClick={() => { setError(''); setNotice(''); setMode('reset') }}>
              Forgot password?
            </button>
          )}
          <button className="text-button" type="button" onClick={() => { setError(''); setNotice(''); setMode(mode === 'login' ? 'register' : 'login') }}>
            {mode === 'login' ? 'Create a new account' : 'Already have an account? Sign in'}
          </button>
          <div style={{ display: 'flex', justifyContent: 'center', gap: 14, fontSize: 12 }}>
            <Link className="text-button" to="/" style={{ textDecoration: 'none' }}>Back to home</Link>
            <Link className="text-button" to="/privacy" style={{ textDecoration: 'none' }}>Privacy</Link>
            <Link className="text-button" to="/terms" style={{ textDecoration: 'none' }}>Terms</Link>
          </div>
        </form>
      </section>
    </div>
  )
}

function App() {
  const [authenticated, setAuthenticated] = useState(false)
  const [authChecking, setAuthChecking] = useState(() => Boolean(localStorage.getItem('secure-code-access-token')))
  const [authError, setAuthError] = useState('')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [scans, setScans] = useState<ScanRecord[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [preferences, setPreferences] = useState<Preferences>(readPreferences)
  const [dashboard, setDashboard] = useState<DashboardData | null>(null)
  const [dataLoading, setDataLoading] = useState(false)
  const [dataError, setDataError] = useState<string | null>(null)
  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const toastSequence = useRef(0)

  const refreshData = useCallback(async () => {
    if (!authenticated) return
    setDataLoading(true)
    setDataError(null)
    try {
      const [history, dashboardData, backendFindings, profile] = await Promise.all([
        getHistory(),
        getDashboard(),
        getAllVulnerabilities(),
        me(),
      ])
      setScans(history.map((scan: {
        id: string
        filename: string
        programming_language: string
        created_at: string
        risk_score: number
        status: string
        error_message?: string | null
        ai_status?: 'processing' | 'completed' | 'unavailable' | 'failed'
      }) => ({
        id: scan.id,
        name: scan.filename,
        lang: scan.programming_language.charAt(0).toUpperCase() + scan.programming_language.slice(1),
        date: scan.created_at,
        score: scan.risk_score,
        status: mapScanStatus(scan.status),
        statusMessage: scan.error_message || undefined,
        aiStatus: scan.ai_status,
      })))
      setFindings(backendFindings.map(mapBackendFinding))
      setDashboard(dashboardData)
      setPreferences((current) => ({
        ...current,
        name: profile.name || current.name,
        email: profile.email || current.email,
      }))
    } catch (error) {
      const status = (error as { response?: { status?: number } }).response?.status
      if (status === 401) {
        setAccessToken(null)
        setAuthenticated(false)
        setScans([])
        setFindings([])
        setDashboard(null)
        setDataError('Your session has expired. Please sign in again.')
      } else {
        setDataError('Could not load backend data. Check that the API is running.')
      }
    } finally {
      setDataLoading(false)
    }
  }, [authenticated])

  const contextValue = useMemo<AppContextValue>(() => ({
    sidebarCollapsed, setSidebarCollapsed,
    scans, setScans, findings, setFindings, preferences, setPreferences,
    dashboard, dataLoading, dataError, refreshData,
    addToast: (message, kind = 'success') => {
      const id = ++toastSequence.current
      setToasts((current) => [...current, { id, message, kind }])
      window.setTimeout(() => setToasts((current) => current.filter((toast) => toast.id !== id)), 4500)
    },
  }), [sidebarCollapsed, scans, findings, preferences, dashboard, dataLoading, dataError, refreshData])

  useEffect(() => {
    const { defaultLanguage, theme, notifications } = preferences
    localStorage.setItem('secure-code-preferences', JSON.stringify({ defaultLanguage, theme, notifications }))
  }, [preferences])
  useEffect(() => {
    document.documentElement.dataset.theme = preferences.theme
  }, [preferences.theme])

  useEffect(() => {
    const token = localStorage.getItem('secure-code-access-token')
    if (!token) return
    let active = true
    void me()
      .then(() => {
        if (active) {
          setAuthError('')
          setAuthenticated(true)
        }
      })
      .catch(() => {
        setAccessToken(null)
        if (active) {
          setAuthError('Your saved session is invalid or expired. Please sign in again.')
          setAuthenticated(false)
        }
      })
      .finally(() => {
        if (active) setAuthChecking(false)
      })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    if (!authenticated) return
    const refreshTimer = window.setTimeout(() => void refreshData(), 0)

    function onExpired() {
      setAccessToken(null)
      setAuthenticated(false)
      setAuthError('Your session has expired. Please sign in again.')
      setScans([])
      setFindings([])
      setDashboard(null)
      setDataError('Your session has expired. Please sign in again.')
    }

    function onLogout() {
      setAuthenticated(false)
      setAuthError('')
      setScans([])
      setFindings([])
      setDashboard(null)
    }
    window.addEventListener('auth:expired', onExpired)
    window.addEventListener('auth:logout', onLogout)

    const token = localStorage.getItem('secure-code-access-token')
    let expiryTimer: number | undefined
    if (token) {
      try {
        const payload = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
        const expiresAt = Number(payload.exp) * 1000
        const delay = expiresAt - Date.now()
        if (delay <= 0) onExpired()
        else expiryTimer = window.setTimeout(onExpired, delay)
      } catch {
        onExpired()
      }
    }

    return () => {
      window.clearTimeout(refreshTimer)
      window.removeEventListener('auth:expired', onExpired)
      window.removeEventListener('auth:logout', onLogout)
      if (expiryTimer) window.clearTimeout(expiryTimer)
    }
  }, [authenticated, refreshData])

  const dismissToast = (id: number) => setToasts((current) => current.filter((toast) => toast.id !== id))
  if (authChecking) {
    return <div className="app-shell" role="status" style={{ display: 'grid', placeItems: 'center' }}>Validating your session…</div>
  }
  if (!authenticated) {
    return (
      <BrowserRouter>
        <Routes>
          <Route
            path="/"
            element={
              <Suspense fallback={<div className="app-shell" role="status" style={{ display: 'grid', placeItems: 'center' }}>Loading Secure Code Analyzer…</div>}>
                <LandingPage isAuthenticated={false} />
              </Suspense>
            }
          />
          <Route path="/privacy" element={<PrivacyPolicyPage />} />
          <Route path="/terms" element={<TermsOfServicePage />} />
          <Route
            path="/login"
            element={
              <AuthGate
                key="login"
                initialMode="login"
                initialError={authError}
                onAuthenticated={() => { setAuthError(''); setAuthenticated(true) }}
              />
            }
          />
          <Route
            path="/register"
            element={
              <AuthGate
                key="register"
                initialMode="register"
                initialError={authError}
                onAuthenticated={() => { setAuthError(''); setAuthenticated(true) }}
              />
            }
          />
          <Route
            path="*"
            element={
              <AuthGate
                key="fallback-login"
                initialMode="login"
                initialError={authError}
                onAuthenticated={() => { setAuthError(''); setAuthenticated(true) }}
              />
            }
          />
        </Routes>
      </BrowserRouter>
    )
  }
  return (
    <AppContext.Provider value={contextValue}>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route
            path="/landing"
            element={
              <Suspense fallback={<div className="app-shell" role="status" style={{ display: 'grid', placeItems: 'center' }}>Loading Secure Code Analyzer…</div>}>
                <LandingPage isAuthenticated />
              </Suspense>
            }
          />
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route path="/register" element={<Navigate to="/" replace />} />
          <Route path="/scan" element={<NewScan />} />
          <Route path="/results" element={<Results />} />
          <Route path="/results/:scanId" element={<Results />} />
          <Route path="/vulnerability/:id" element={<VulnerabilityDetail />} />
          <Route path="/history" element={<History />} />
          <Route path="/vulnerabilities" element={<Vulnerabilities />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/help" element={<Help />} />
          <Route path="/privacy" element={<PrivacyPolicyPage />} />
          <Route path="/terms" element={<TermsOfServicePage />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </BrowserRouter>
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </AppContext.Provider>
  )
}

function NotFound() {
  return <Layout title="Page not found"><div className="not-found"><Shield size={27} /><h1>Page not found</h1><p>The requested workspace page does not exist.</p><NavLink className="button primary" to="/">Return to overview</NavLink></div></Layout>
}

export default App
