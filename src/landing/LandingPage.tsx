import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { MotionConfig, motion, useReducedMotion } from 'framer-motion'
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  Menu,
  Shield,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react'
import { HeroScanPreview } from './HeroScanPreview'
import { InteractivePreview } from './InteractivePreview'
import {
  aiCapabilities,
  features,
  technologies,
  workflowSteps,
} from './landingData'
import './landing.css'

interface LandingPageProps {
  isAuthenticated?: boolean
}

const currentYear = new Date().getFullYear()

const particles = [
  { id: 1, left: '8%', top: '18%', size: 4, duration: 9 },
  { id: 2, left: '22%', top: '72%', size: 3, duration: 11 },
  { id: 3, left: '44%', top: '14%', size: 5, duration: 10 },
  { id: 4, left: '68%', top: '80%', size: 4, duration: 12 },
  { id: 5, left: '84%', top: '24%', size: 3, duration: 8.5 },
  { id: 6, left: '92%', top: '60%', size: 4, duration: 10.5 },
]

export function LandingPage({ isAuthenticated = false }: LandingPageProps) {
  const prefersReducedMotion = useReducedMotion()
  const [scrolled, setScrolled] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const menuButtonRef = useRef<HTMLButtonElement>(null)

  const startPath = isAuthenticated ? '/scan' : '/register'
  const loginPath = isAuthenticated ? '/' : '/login'

  useEffect(() => {
    function onScroll() {
      setScrolled(window.scrollY > 18)
    }
    onScroll()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  useEffect(() => {
    if (!mobileOpen) return
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setMobileOpen(false)
        menuButtonRef.current?.focus()
      }
    }
    document.addEventListener('keydown', closeOnEscape)
    return () => document.removeEventListener('keydown', closeOnEscape)
  }, [mobileOpen])

  function scrollToSection(sectionId: string) {
    setMobileOpen(false)
    const target = document.getElementById(sectionId)
    if (target) {
      target.scrollIntoView({ behavior: prefersReducedMotion ? 'auto' : 'smooth' })
    }
  }

  return (
    <MotionConfig reducedMotion="user">
      <div className="landing-page">
        <header className={`landing-nav ${scrolled ? 'scrolled' : ''}`}>
          <div className="landing-nav-inner">
            <a
              href="#top"
              className="landing-brand"
              onClick={(event) => {
                event.preventDefault()
                window.scrollTo({ top: 0, behavior: prefersReducedMotion ? 'auto' : 'smooth' })
              }}
            >
              <span className="landing-brandmark">
                <ShieldCheck size={20} />
              </span>
              <span className="landing-brandcopy">
                <strong>SECURE CODE ANALYZER</strong>
                <small>AI-Powered SAST</small>
              </span>
            </a>

            <nav className="landing-links" aria-label="Primary navigation">
              <a href="#features" onClick={(e) => { e.preventDefault(); scrollToSection('features') }}>
                Features
              </a>
              <a href="#how-it-works" onClick={(e) => { e.preventDefault(); scrollToSection('how-it-works') }}>
                How It Works
              </a>
              <a href="#technology" onClick={(e) => { e.preventDefault(); scrollToSection('technology') }}>
                Technology
              </a>
              <a href="#about" onClick={(e) => { e.preventDefault(); scrollToSection('about') }}>
                About
              </a>
            </nav>

            <div className="landing-actions">
              <Link className="landing-btn ghost" to={loginPath}>
                {isAuthenticated ? 'Dashboard' : 'Login'}
              </Link>
              <Link className="landing-btn primary" to={startPath}>
                {isAuthenticated ? 'Open Scanner' : 'Get Started'}
                <ArrowRight size={15} />
              </Link>
              <button
                type="button"
                className="landing-menu-btn"
                ref={menuButtonRef}
                aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
                aria-expanded={mobileOpen}
                aria-controls="landing-mobile-navigation"
                onClick={() => setMobileOpen((current) => !current)}
              >
                {mobileOpen ? <X size={20} /> : <Menu size={20} />}
              </button>
            </div>
          </div>

          <nav
            id="landing-mobile-navigation"
            className="landing-mobile-menu"
            aria-label="Mobile navigation"
            hidden={!mobileOpen}
          >
              <a href="#features" onClick={(e) => { e.preventDefault(); scrollToSection('features') }}>
                Features
              </a>
              <a href="#how-it-works" onClick={(e) => { e.preventDefault(); scrollToSection('how-it-works') }}>
                How It Works
              </a>
              <a href="#technology" onClick={(e) => { e.preventDefault(); scrollToSection('technology') }}>
                Technology
              </a>
              <a href="#about" onClick={(e) => { e.preventDefault(); scrollToSection('about') }}>
                About
              </a>
              <div className="mobile-menu-actions">
                <Link className="landing-btn ghost" to={loginPath} onClick={() => setMobileOpen(false)}>
                  {isAuthenticated ? 'Dashboard' : 'Login'}
                </Link>
                <Link className="landing-btn primary" to={startPath} onClick={() => setMobileOpen(false)}>
                  {isAuthenticated ? 'Open Scanner' : 'Get Started'}
                </Link>
              </div>
          </nav>
        </header>

        <main id="top">
          {/* Hero Section */}
          <section className="hero-section">
            <div className="hero-ambient" aria-hidden="true">
              <div className="ambient-orb orb-cyan" />
              <div className="ambient-orb orb-emerald" />
              <div className="ambient-orb orb-violet" />
              {!prefersReducedMotion && particles.map((p) => (
                <motion.span
                  key={p.id}
                  className="ambient-particle"
                  style={{ left: p.left, top: p.top, width: p.size, height: p.size }}
                  animate={{ y: [0, -18, 0], opacity: [0.25, 0.7, 0.25] }}
                  transition={{ duration: p.duration, repeat: Infinity, ease: 'easeInOut' }}
                />
              ))}
            </div>

            <div className="section-container hero-grid">
              <motion.div
                className="hero-copy"
                initial={prefersReducedMotion ? false : { opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.45 }}
              >
                <div className="hero-pill">
                  <Shield size={14} className="icon-cyan" />
                  <span>Java & Python Static Analysis + Google Gemini AI</span>
                </div>

                <h1>Write Secure Code. Detect Vulnerabilities Before They Become Threats.</h1>

                <p className="hero-description">
                  Analyze your Java and Python code, identify security vulnerabilities, understand
                  their impact, and get AI-powered guidance to fix them.
                </p>

                <div className="hero-cta-row">
                  <Link className="landing-btn primary large" to={startPath}>
                    Start Scanning
                    <ArrowRight size={16} />
                  </Link>
                  <button
                    type="button"
                    className="landing-btn secondary large"
                    onClick={() => scrollToSection('features')}
                  >
                    Explore Features
                  </button>
                </div>

                <div className="hero-highlights">
                  <span>
                    <CheckCircle2 size={14} className="icon-emerald" />
                    Non-executing static analysis
                  </span>
                  <span>
                    <CheckCircle2 size={14} className="icon-emerald" />
                    CWE & OWASP context
                  </span>
                  <span>
                    <CheckCircle2 size={14} className="icon-emerald" />
                    Exportable PDF reports
                  </span>
                </div>
              </motion.div>

              <motion.div
                className="hero-visual"
                initial={prefersReducedMotion ? false : { opacity: 0, y: 18 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.1 }}
              >
                <HeroScanPreview />
              </motion.div>
            </div>
          </section>

          {/* Trusted Technology Strip */}
          <section id="technology" className="tech-strip" aria-label="Core platform technologies">
            <div className="section-container">
              <p className="tech-strip-label">POWERED BY VERIFIED OPEN-SOURCE & AI TECHNOLOGIES</p>
              <div className="tech-strip-grid">
                {technologies.map((tech) => (
                  <div className="tech-chip" key={tech.name}>
                    <strong>{tech.name}</strong>
                    <span>{tech.role}</span>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Features Section */}
          <section id="features" className="landing-section" aria-labelledby="features-heading">
            <div className="section-container">
              <div className="section-head">
                <span className="section-eyebrow">CAPABILITIES</span>
                <h2 id="features-heading">Everything developers need to catch vulnerabilities early</h2>
                <p>
                  Deterministic static scanners work alongside Google Gemini AI to surface issues,
                  quantify risk, and guide secure remediation.
                </p>
              </div>

              <div className="features-grid">
                {features.map((feature, index) => {
                  const Icon = feature.icon
                  return (
                    <motion.article
                      key={feature.title}
                      className={`feature-card accent-${feature.accent}`}
                      initial={prefersReducedMotion ? false : { opacity: 0, y: 16 }}
                      whileInView={{ opacity: 1, y: 0 }}
                      viewport={{ once: true, amount: 0.15 }}
                      transition={{ duration: 0.35, delay: prefersReducedMotion ? 0 : index * 0.04 }}
                    >
                      <div className="feature-icon">
                        <Icon size={20} />
                      </div>
                      <h3>{feature.title}</h3>
                      <p>{feature.description}</p>
                    </motion.article>
                  )
                })}
              </div>
            </div>
          </section>

          {/* Interactive Product Preview */}
          <InteractivePreview />

          {/* How It Works */}
          <section id="how-it-works" className="landing-section alt-bg" aria-labelledby="how-heading">
            <div className="section-container">
              <div className="section-head">
                <span className="section-eyebrow">WORKFLOW</span>
                <h2 id="how-heading">From source upload to actionable remediation in three steps</h2>
                <p>
                  A deterministic-first security pipeline designed to keep source code isolated and
                  scanner results transparent.
                </p>
              </div>

              <div className="steps-timeline">
                {workflowSteps.map((item, index) => (
                  <motion.div
                    key={item.step}
                    className="step-card"
                    initial={prefersReducedMotion ? false : { opacity: 0, y: 16 }}
                    whileInView={{ opacity: 1, y: 0 }}
                    viewport={{ once: true, amount: 0.2 }}
                    transition={{ duration: 0.4, delay: prefersReducedMotion ? 0 : index * 0.08 }}
                  >
                    <div className="step-number-badge">{item.step}</div>
                    <h3>{item.title}</h3>
                    <p>{item.description}</p>
                  </motion.div>
                ))}
              </div>
            </div>
          </section>

          {/* AI Capabilities */}
          <section id="ai" className="landing-section" aria-labelledby="ai-heading">
            <div className="section-container ai-layout">
              <motion.div
                className="ai-copy"
                initial={prefersReducedMotion ? false : { opacity: 0, y: 16 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.2 }}
                transition={{ duration: 0.4 }}
              >
                <span className="section-eyebrow">GOOGLE GEMINI AI LAYER</span>
                <h2 id="ai-heading">Context-aware AI intelligence built on deterministic SAST</h2>
                <p>
                  SecureCodeLM pairs Semgrep, Bandit, and custom language rules with Google Gemini
                  so developers understand why a vulnerability matters and how to fix it safely.
                </p>
                <div className="ai-disclaimer-box">
                  <Cpu size={16} className="icon-cyan" />
                  <span>
                    AI-generated explanations and fixes are advisory suggestions. They do not
                    guarantee vulnerability-free code or replace manual security reviews and testing.
                  </span>
                </div>
              </motion.div>

              <div className="ai-cards-grid">
                {aiCapabilities.map((item, index) => (
                  <motion.div
                    key={item.title}
                    className="ai-capability-card"
                    initial={prefersReducedMotion ? false : { opacity: 0, y: 14 }}
                    whileInView={{ opacity: 1, y: 0 }}
                    viewport={{ once: true, amount: 0.2 }}
                    transition={{ duration: 0.35, delay: prefersReducedMotion ? 0 : index * 0.05 }}
                  >
                    <div className="ai-card-head">
                      <Sparkles size={15} className="icon-violet" />
                      <h3>{item.title}</h3>
                    </div>
                    <p>{item.detail}</p>
                  </motion.div>
                ))}
              </div>
            </div>
          </section>

          {/* Final Call to Action */}
          <section className="cta-section" aria-labelledby="cta-heading">
            <div className="section-container">
              <div className="cta-banner">
                <div className="cta-copy">
                  <h2 id="cta-heading">Make Security Part of Every Line of Code.</h2>
                  <p>Start analyzing your code and discover potential security weaknesses.</p>
                </div>
                <Link className="landing-btn primary large" to={startPath}>
                  Get Started
                  <ArrowRight size={16} />
                </Link>
              </div>
            </div>
          </section>
        </main>

        {/* Footer */}
        <footer id="about" className="landing-footer">
          <div className="section-container footer-grid">
            <div className="footer-brand">
              <div className="landing-brand">
                <span className="landing-brandmark">
                  <ShieldCheck size={18} />
                </span>
                <span className="landing-brandcopy">
                  <strong>SECURE CODE ANALYZER</strong>
                  <small>Java & Python SAST Platform</small>
                </span>
              </div>
              <p>
                Full-stack static application security testing platform combining Semgrep, Bandit,
                custom security rules, and Google Gemini AI explanations.
              </p>
            </div>

            <div className="footer-col">
              <h4>Navigation</h4>
              <a href="#features" onClick={(e) => { e.preventDefault(); scrollToSection('features') }}>
                Features
              </a>
              <a href="#how-it-works" onClick={(e) => { e.preventDefault(); scrollToSection('how-it-works') }}>
                How It Works
              </a>
              <a href="#technology" onClick={(e) => { e.preventDefault(); scrollToSection('technology') }}>
                Technology
              </a>
            </div>

            <div className="footer-col">
              <h4>Stack</h4>
              <span>React & TypeScript</span>
              <span>FastAPI & SQLAlchemy</span>
              <span>Semgrep, Bandit & Gemini AI</span>
            </div>

            <div className="footer-col">
              <h4>Account & Legal</h4>
              <Link to={loginPath}>{isAuthenticated ? 'Workspace Dashboard' : 'Login'}</Link>
              <Link to={startPath}>{isAuthenticated ? 'New Security Scan' : 'Create Account'}</Link>
              <Link to="/privacy">Privacy Policy</Link>
              <Link to="/terms">Terms of Service</Link>
            </div>
          </div>

          <div className="section-container footer-bottom">
            <span>© {currentYear} Secure Code Analyzer. All rights reserved.</span>
            <span>Static analysis and AI guidance are assistive tools and not a guarantee of security.</span>
          </div>
        </footer>
      </div>
    </MotionConfig>
  )
}
