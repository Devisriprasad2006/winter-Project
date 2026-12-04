import { Link } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'

function LegalShell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="app-shell" style={{ minHeight: '100vh', padding: '40px 16px', background: 'var(--bg)' }}>
      <main className="panel" style={{ maxWidth: 820, margin: '0 auto', padding: '32px 28px', display: 'grid', gap: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div className="brand" style={{ position: 'static', height: 'auto', border: 0, padding: 0 }}>
            <div className="brandmark"><ShieldCheck size={20} /></div>
            <div className="brandcopy"><b>SECURE</b><span>CODE ANALYZER</span></div>
          </div>
          <Link className="button secondary" to="/">Back to home</Link>
        </div>
        <h1 style={{ margin: '8px 0 0' }}>{title}</h1>
        {children}
      </main>
    </div>
  )
}

export function PrivacyPolicyPage() {
  return (
    <LegalShell title="Privacy Policy">
      <p>
        Secure Code Analyzer processes user account information (display name, email address, and Argon2
        password hashes) and scan metadata (filenames, finding descriptions, line numbers, code snippets,
        and AI-generated recommendations) solely to provide private static security analysis.
      </p>
      <h2>Data Isolation & Retention</h2>
      <p>
        All scans, findings, and PDF reports are scoped to your authenticated account. Full uploaded source
        files are processed in temporary directories during scanning and deleted immediately after analysis.
        You may delete individual scans or permanently delete your account and all associated records from Settings.
      </p>
      <h2>Third-Party AI Processing</h2>
      <p>
        When AI analysis is enabled, redacted code context and scanner metadata are sent server-side to the
        configured LLM provider (such as Google Gemini). Do not upload source code containing sensitive secrets
        or data you are not authorized to share.
      </p>
    </LegalShell>
  )
}

export function TermsOfServicePage() {
  return (
    <LegalShell title="Terms of Service">
      <p>
        By creating an account or submitting source code to Secure Code Analyzer, you confirm that you own
        or have explicit authorization to analyze the submitted code.
      </p>
      <h2>Advisory Security Analysis</h2>
      <p>
        Static scanners (Semgrep, Bandit, custom rules) and AI explanations/remediations are assistive tools
        that may miss vulnerabilities or report false positives. Results do not constitute a guarantee of
        security and do not replace professional security audits.
      </p>
      <h2>Acceptable Use</h2>
      <p>
        You agree not to abuse rate limits, attempt unauthorized access to other users&apos; data, or submit
        malicious payloads intended to compromise platform infrastructure.
      </p>
    </LegalShell>
  )
}
