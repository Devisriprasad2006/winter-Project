import { useEffect, useState } from 'react'
import { motion, useReducedMotion } from 'framer-motion'
import { CheckCircle2, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react'

interface CodeLine {
  num: number
  tokens: Array<{ text: string; kind?: 'kw' | 'fn' | 'str' | 'cm' | 'plain' }>
  finding?: {
    label: string
    severity: 'High' | 'Medium'
    cwe: string
  }
}

const previewLines: CodeLine[] = [
  { num: 1, tokens: [{ text: 'import', kind: 'kw' }, { text: ' os, requests', kind: 'plain' }] },
  { num: 2, tokens: [{ text: 'from', kind: 'kw' }, { text: ' flask ', kind: 'plain' }, { text: 'import', kind: 'kw' }, { text: ' request', kind: 'plain' }] },
  { num: 3, tokens: [{ text: '', kind: 'plain' }] },
  { num: 4, tokens: [{ text: 'def', kind: 'kw' }, { text: ' export_report', kind: 'fn' }, { text: '(target_url):', kind: 'plain' }] },
  {
    num: 5,
    tokens: [
      { text: '    cmd = ', kind: 'plain' },
      { text: 'f"tar -czf out.tgz {request.args[\'dir\']}"', kind: 'str' },
    ],
  },
  {
    num: 6,
    tokens: [{ text: '    os.', kind: 'plain' }, { text: 'system', kind: 'fn' }, { text: '(cmd)', kind: 'plain' }],
    finding: { label: 'Command Injection', severity: 'High', cwe: 'CWE-78' },
  },
  {
    num: 7,
    tokens: [{ text: '    return requests.', kind: 'plain' }, { text: 'get', kind: 'fn' }, { text: '(target_url).text', kind: 'plain' }],
    finding: { label: 'Candidate SSRF', severity: 'Medium', cwe: 'CWE-918' },
  },
  { num: 8, tokens: [{ text: '# Validated by Semgrep + Bandit + Gemini AI', kind: 'cm' }] },
]

export function HeroScanPreview() {
  const prefersReducedMotion = useReducedMotion()
  const [scanStage, setScanStage] = useState<'scanning' | 'complete'>('scanning')
  const visibleScanStage = prefersReducedMotion ? 'complete' : scanStage

  useEffect(() => {
    if (prefersReducedMotion) return
    const timer = window.setInterval(() => {
      setScanStage((current) => (current === 'scanning' ? 'complete' : 'scanning'))
    }, 4200)
    return () => window.clearInterval(timer)
  }, [prefersReducedMotion])

  return (
    <div className="hero-preview-wrap">
      <motion.div
        className="hero-floating-badge badge-top"
        animate={prefersReducedMotion ? undefined : { y: [0, -6, 0] }}
        transition={{ duration: 4.5, repeat: Infinity, ease: 'easeInOut' }}
      >
        <ShieldAlert size={14} className="icon-amber" />
        <span>2 Sample Findings</span>
      </motion.div>

      <motion.div
        className="hero-floating-badge badge-bottom"
        animate={prefersReducedMotion ? undefined : { y: [0, 6, 0] }}
        transition={{ duration: 5.2, repeat: Infinity, ease: 'easeInOut' }}
      >
        {visibleScanStage === 'complete'
          ? <CheckCircle2 size={14} className="icon-emerald" />
          : <Sparkles size={14} className="icon-cyan" />}
        <span>{visibleScanStage === 'complete' ? 'Demo scan complete · 62/100' : 'Demo analysis in progress…'}</span>
      </motion.div>

      <div className="hero-code-card">
        <div className="hero-code-head">
          <div className="window-dots" aria-hidden="true">
            <span />
            <span />
            <span />
          </div>
          <span className="hero-filename">report_exporter.py</span>
          <span className="hero-scanner-pill">
            <Sparkles size={12} />
            Demo · SAST + Gemini AI
          </span>
        </div>

        <div className="hero-code-body">
          {!prefersReducedMotion && (
            <motion.div
              className="hero-scan-beam"
              aria-hidden="true"
              animate={{ top: ['6%', '88%', '6%'] }}
              transition={{ duration: 4.2, repeat: Infinity, ease: 'easeInOut' }}
            />
          )}

          {previewLines.map((line, index) => (
            <motion.div
              key={line.num}
              className={`hero-code-line ${line.finding ? `flagged ${line.finding.severity.toLowerCase()}` : ''}`}
              initial={prefersReducedMotion ? false : { opacity: 0, x: -8 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ duration: 0.35, delay: prefersReducedMotion ? 0 : index * 0.06 }}
            >
              <span className="line-num">{line.num}</span>
              <code className="line-code">
                {line.tokens.map((token, idx) => (
                  <span key={idx} className={`tok-${token.kind || 'plain'}`}>
                    {token.text}
                  </span>
                ))}
              </code>
              {line.finding && (
                <span className={`line-tag ${line.finding.severity.toLowerCase()}`}>
                  {line.finding.severity} · {line.finding.cwe}
                </span>
              )}
            </motion.div>
          ))}
        </div>

        <div className="hero-code-footer">
          <div className="footer-metric">
            <ShieldCheck size={14} className="icon-cyan" />
            <span>Remediation: Use `subprocess.run([...], shell=False)` & URL allowlist</span>
          </div>
        </div>
      </div>
    </div>
  )
}
