import { useState } from 'react'
import { motion, useReducedMotion } from 'framer-motion'
import { Activity, ShieldAlert, Sparkles } from 'lucide-react'
import { demoDashboardStats, demoFindings } from './landingData'

export function InteractivePreview() {
  const prefersReducedMotion = useReducedMotion()
  const [selectedId, setSelectedId] = useState(demoFindings[0].id)
  const activeFinding = demoFindings.find((item) => item.id === selectedId) ?? demoFindings[0]

  return (
    <motion.section
      className="landing-section"
      aria-labelledby="preview-heading"
      initial={prefersReducedMotion ? false : { opacity: 0, y: 20 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.15 }}
      transition={{ duration: 0.45 }}
    >
      <div className="section-container">
        <div className="section-head">
          <span className="section-eyebrow">INTERACTIVE PRODUCT PREVIEW</span>
          <h2 id="preview-heading">Unified static findings and AI-guided remediation</h2>
          <p>
            Explore how scan metrics, severity distribution, and Google Gemini remediation appear
            inside the workspace. Figures below are illustrative demonstration data.
          </p>
        </div>

        <div className="preview-shell">
          <div className="preview-topbar">
            <div className="preview-brand">
              <Activity size={16} className="icon-cyan" />
              <span>Workspace Preview</span>
            </div>
            <span className="demo-pill">Demonstration Data</span>
          </div>

          <div className="preview-kpis">
            <div className="preview-kpi">
              <span>Total scans (demo)</span>
              <strong>{demoDashboardStats.totalScans}</strong>
            </div>
            <div className="preview-kpi">
              <span>Vulnerabilities (demo)</span>
              <strong>{demoDashboardStats.vulnerabilities}</strong>
            </div>
            <div className="preview-kpi">
              <span>Sample risk score</span>
              <strong>{demoDashboardStats.riskScore}/100</strong>
            </div>
            <div className="preview-kpi severity-pills">
              {demoDashboardStats.severityCounts.map((item) => (
                <div key={item.label} className={`sev-chip ${item.tone}`}>
                  <span>{item.label}</span>
                  <b>{item.count}</b>
                </div>
              ))}
            </div>
          </div>

          <div className="preview-grid">
            <div className="preview-left">
              <div className="preview-panel-title">Example vulnerability findings</div>
              <div className="preview-findings-list" role="tablist" aria-label="Sample vulnerability findings">
                {demoFindings.map((finding) => {
                  const selected = finding.id === activeFinding.id
                  return (
                    <button
                      key={finding.id}
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      className={`preview-finding-row ${selected ? 'active' : ''}`}
                      onClick={() => setSelectedId(finding.id)}
                    >
                      <div className="finding-row-top">
                        <span className={`sev-dot ${finding.severity.toLowerCase()}`} />
                        <strong>{finding.type}</strong>
                        <span className={`sev-badge ${finding.severity.toLowerCase()}`}>
                          {finding.severity}
                        </span>
                      </div>
                      <div className="finding-row-meta">
                        <code>{finding.file}:{finding.line}</code>
                        <span>{finding.cwe} · {finding.scanner}</span>
                      </div>
                    </button>
                  )
                })}
              </div>

              <div className="preview-activity">
                <div className="preview-panel-title">Recent scan activity (sample)</div>
                {demoDashboardStats.recentActivity.map((item) => (
                  <div className="activity-row" key={item.file}>
                    <span>{item.file}</span>
                    <small>{item.language}</small>
                    <b>Risk {item.score}</b>
                  </div>
                ))}
              </div>
            </div>

            <div className="preview-right" role="tabpanel">
              <div className="preview-detail-head">
                <div className="detail-title-group">
                  <ShieldAlert size={17} className="icon-cyan" />
                  <h3>{activeFinding.type}</h3>
                </div>
                <span className="ai-chip">
                  <Sparkles size={12} />
                  Gemini AI Preview
                </span>
              </div>

              <div className="preview-code-box">
                <span>Detected pattern ({activeFinding.file}:{activeFinding.line})</span>
                <pre><code>{activeFinding.snippet}</code></pre>
              </div>

              <div className="preview-ai-block">
                <h4>AI explanation</h4>
                <p>{activeFinding.explanation}</p>
              </div>

              <div className="preview-ai-block">
                <h4>Recommended remediation</h4>
                <p>{activeFinding.remediation}</p>
              </div>

              <div className="preview-code-box safe">
                <span>Safer implementation example</span>
                <pre><code>{activeFinding.secureCode}</code></pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </motion.section>
  )
}
