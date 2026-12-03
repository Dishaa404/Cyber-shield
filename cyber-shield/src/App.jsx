import { useState, useEffect, useMemo } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Search,
  BookOpen,
  PhoneCall,
  CheckCircle2,
  AlertTriangle,
  Link2,
  RotateCcw,
  ExternalLink,
  Copy,
  Check,
  HelpCircle,
  Globe,
} from 'lucide-react';
import {
  analyzeInput,
  SAMPLE_INPUTS,
  THREAT_GUIDES,
  QUIZ_SCENARIOS,
} from './engine/analyzer.js';

const RISK_COLORS = {
  Low: 'var(--low)',
  Medium: 'var(--medium)',
  High: 'var(--high)',
  Critical: 'var(--critical)',
};

const SEVERITY_COLORS = {
  low: '#10b981',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#ef4444',
};

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function HighlightedText({ text, matchedTerms }) {
  if (!matchedTerms || matchedTerms.length === 0) {
    return <div className="highlighted-box">{text}</div>;
  }

  const sorted = [...matchedTerms].sort((a, b) => b.length - a.length);
  const pattern = new RegExp(`(${sorted.map(escapeRegExp).join('|')})`, 'gi');
  const parts = text.split(pattern);

  return (
    <div className="highlighted-box">
      {parts.map((part, idx) => {
        const isMatch = sorted.some((t) => t.toLowerCase() === part.toLowerCase());
        return isMatch ? (
          <mark key={idx} className="hl-mark">
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        );
      })}
    </div>
  );
}

function RiskGauge({ score, riskLevel }) {
  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const strokeColor = RISK_COLORS[riskLevel] || RISK_COLORS.Low;

  return (
    <div className="gauge-svg-box">
      <svg width="96" height="96" viewBox="0 0 96 96">
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke="var(--surface-subtle)"
          strokeWidth="8"
        />
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform="rotate(-90 48 48)"
          style={{ transition: 'stroke-dashoffset 0.45s ease, stroke 0.25s ease' }}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-score" style={{ color: strokeColor }}>
          {score}
        </span>
        <span className="gauge-max">/ 100</span>
      </div>
    </div>
  );
}

function PracticeQuiz() {
  const [index, setIndex] = useState(0);
  const [selected, setSelected] = useState(null);
  const [score, setScore] = useState(0);
  const [finished, setFinished] = useState(false);

  const current = QUIZ_SCENARIOS[index];

  function handleSelect(option) {
    if (selected) return;
    setSelected(option);
    if (option === current.correct) {
      setScore((s) => s + 1);
    }
  }

  function handleNext() {
    if (index + 1 < QUIZ_SCENARIOS.length) {
      setIndex((i) => i + 1);
      setSelected(null);
    } else {
      setFinished(true);
    }
  }

  function handleRestart() {
    setIndex(0);
    setSelected(null);
    setScore(0);
    setFinished(false);
  }

  if (finished) {
    return (
      <div className="quiz-wrap">
        <div className="card quiz-card">
          <div className="quiz-progress">
            <span>Quiz Complete</span>
            <span>
              {score} / {QUIZ_SCENARIOS.length} Correct
            </span>
          </div>
          <h2 style={{ fontSize: '20px' }}>
            You scored {score} out of {QUIZ_SCENARIOS.length}
          </h2>
          <p style={{ fontSize: '14px', color: 'var(--text-muted)' }}>
            {score === QUIZ_SCENARIOS.length
              ? 'Great instincts! You spotted every phishing, digital arrest, and malicious app pattern.'
              : 'Review the Threat Guide or test more examples in the Risk Analyzer to sharpen your instincts.'}
          </p>
          <div>
            <button type="button" className="btn btn-primary" onClick={handleRestart}>
              <RotateCcw size={14} />
              Try Quiz Again
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="quiz-wrap">
      <div className="card quiz-card">
        <div className="quiz-progress">
          <span>
            Scenario {index + 1} of {QUIZ_SCENARIOS.length}
          </span>
          <span>Score: {score}</span>
        </div>

        <div className="quiz-prompt-box">{current.prompt}</div>

        <div className="quiz-options">
          {current.options.map((opt) => {
            let cls = 'quiz-opt';
            if (selected) {
              if (opt === current.correct) cls += ' correct';
              else if (opt === selected) cls += ' wrong';
            }
            return (
              <button
                key={opt}
                type="button"
                className={cls}
                disabled={Boolean(selected)}
                onClick={() => handleSelect(opt)}
              >
                {opt}
              </button>
            );
          })}
        </div>

        {selected && (
          <div className="quiz-feedback">
            <strong>
              {selected === current.correct ? 'Correct!' : `Not quite — this is: ${current.correct}.`}
            </strong>{' '}
            {current.explanation}
          </div>
        )}

        {selected && (
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary" onClick={handleNext}>
              {index + 1 < QUIZ_SCENARIOS.length ? 'Next Scenario' : 'View Results'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState('analyzer');
  const [input, setInput] = useState('');
  const [result, setResult] = useState(null);
  const [copied, setCopied] = useState(false);
  const [history, setHistory] = useState(() => {
    try {
      const saved = localStorage.getItem('cybershield_history');
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('cybershield_history', JSON.stringify(history));
    } catch {
      // ignore storage errors
    }
  }, [history]);

  const urlCount = useMemo(() => {
    const matches = input.match(
      /https?:\/\/[^\s]+|www\.[^\s]+|\b[a-z0-9-]+\.(com|in|xyz|top|tk|ly|org|net|gov\.in)\b/gi
    );
    return matches ? matches.length : 0;
  }, [input]);

  function runAnalysis(textToAnalyze) {
    const trimmed = textToAnalyze.trim();
    if (!trimmed) return;
    const analysis = analyzeInput(trimmed);
    setResult({ ...analysis, analyzedText: trimmed });
    setCopied(false);

    setHistory((prev) => {
      const next = [
        {
          id: Date.now(),
          text: trimmed,
          score: analysis.score,
          riskLevel: analysis.riskLevel,
          primaryThreat: analysis.primaryThreat,
        },
        ...prev.filter((item) => item.text !== trimmed),
      ].slice(0, 5);
      return next;
    });
  }

  function handleSample(sampleText) {
    setInput(sampleText);
    runAnalysis(sampleText);
  }

  function handleClear() {
    setInput('');
    setResult(null);
    setCopied(false);
  }

  async function handleCopyReport() {
    if (!result) return;
    const lines = [
      `CyberShield Risk Report`,
      `Score: ${result.score}/100 (${result.riskLevel} Risk)`,
      `Primary Threat: ${result.primaryThreat}`,
      `Verdict: ${result.verdict}`,
      '',
      `Detected Indicators (${result.findings.length}):`,
      ...result.findings.map((f) => `- ${f.label} [${f.match}]: ${f.explanation}`),
      '',
      `Recommended Actions:`,
      ...result.recommendations.map((r) => `- ${r}`),
    ];
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }

  const breakdownItems = result
    ? [
        { label: 'Phishing Patterns', value: result.breakdown.phishing, color: '#ef4444' },
        { label: 'Deceptive URLs', value: result.breakdown.deceptiveUrls, color: '#f97316' },
        { label: 'Digital Arrest Tactics', value: result.breakdown.digitalArrest, color: '#dc2626' },
        { label: 'Malicious App Signals', value: result.breakdown.maliciousApps, color: '#d97706' },
      ]
    : [];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-icon">
              <ShieldCheck size={20} />
            </div>
            <div>
              <div className="brand-title">CyberShield</div>
              <div className="brand-sub">Phishing · Digital Arrest · Malicious Apps</div>
            </div>
          </div>

          <div className="topbar-actions">
            <nav className="segmented" aria-label="Primary sections">
              <button
                type="button"
                className={`seg-btn ${tab === 'analyzer' ? 'active' : ''}`}
                onClick={() => setTab('analyzer')}
              >
                <Search size={14} />
                Risk Analyzer
              </button>
              <button
                type="button"
                className={`seg-btn ${tab === 'guide' ? 'active' : ''}`}
                onClick={() => setTab('guide')}
              >
                <BookOpen size={14} />
                Threat Guide
              </button>
              <button
                type="button"
                className={`seg-btn ${tab === 'quiz' ? 'active' : ''}`}
                onClick={() => setTab('quiz')}
              >
                <HelpCircle size={14} />
                Practice Quiz
              </button>
            </nav>

            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noreferrer"
              className="helpline-pill"
              title="National Cyber Crime Reporting Portal"
            >
              <PhoneCall size={13} />
              Helpline <strong>1930</strong>
            </a>
          </div>
        </div>
      </header>

      <main className="main-content">
        {tab === 'analyzer' && (
          <>
            <div className="hero-intro">
              <h1>Check a suspicious message, link, or app prompt</h1>
              <p>
                Paste any SMS, WhatsApp text, email, URL, or app install request to inspect its risk score and red flags.
              </p>
            </div>

            <section className="card input-card">
              <div className="input-header">
                <label htmlFor="threat-input" className="input-label">
                  <Link2 size={15} />
                  Suspected Text or URL
                </label>
                <span className="input-meta">
                  {input.length} chars · {urlCount} {urlCount === 1 ? 'link' : 'links'} detected
                </span>
              </div>

              <textarea
                id="threat-input"
                className="analyzer-textarea"
                placeholder="Paste suspected SMS, WhatsApp message, URL (e.g. http://sbi-kyc-update.xyz/login), or app download prompt here..."
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    runAnalysis(input);
                  }
                }}
              />

              <div className="input-footer">
                <div className="samples-row">
                  <span className="samples-label">Try sample:</span>
                  {SAMPLE_INPUTS.map((sample) => (
                    <button
                      key={sample.id}
                      type="button"
                      className="sample-chip"
                      onClick={() => handleSample(sample.text)}
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>

                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={handleClear}
                    disabled={!input && !result}
                  >
                    <RotateCcw size={14} />
                    Clear
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => runAnalysis(input)}
                    disabled={!input.trim()}
                  >
                    <ShieldAlert size={15} />
                    Analyze Risk
                  </button>
                </div>
              </div>
            </section>

            {result && (
              <section className="results-section" aria-live="polite">
                {/* Left Column: Score & Breakdown */}
                <div className="card score-card">
                  <div className="gauge-wrap">
                    <RiskGauge score={result.score} riskLevel={result.riskLevel} />
                    <div className="verdict-meta">
                      <span className={`risk-badge risk-${result.riskLevel.toLowerCase()}`}>
                        {result.riskLevel} Risk
                      </span>
                      <div className="threat-type">{result.primaryThreat}</div>
                    </div>
                  </div>

                  <p className="verdict-text">{result.verdict}</p>

                  <div className="breakdown-list">
                    <div className="breakdown-title">Signal Breakdown</div>
                    {breakdownItems.map((item) => (
                      <div key={item.label} className="bar-item">
                        <div className="bar-label-row">
                          <span>{item.label}</span>
                          <strong>{item.value}%</strong>
                        </div>
                        <div className="bar-track">
                          <div
                            className="bar-fill"
                            style={{
                              width: `${item.value}%`,
                              backgroundColor: item.value > 0 ? item.color : 'transparent',
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>

                  <button
                    type="button"
                    className="btn btn-ghost copy-btn"
                    onClick={handleCopyReport}
                  >
                    {copied ? <Check size={14} /> : <Copy size={14} />}
                    {copied ? 'Copied Report' : 'Copy Security Report'}
                  </button>
                </div>

                {/* Right Column: Highlights, URL Inspector, Findings, Recommendations */}
                <div className="details-col">
                  <div className="card detail-card">
                    <div className="detail-heading">
                      <span>Analyzed Text &amp; Highlighted Triggers</span>
                      <span className="count-pill">
                        {result.matchedTerms.length} {result.matchedTerms.length === 1 ? 'trigger' : 'triggers'}
                      </span>
                    </div>
                    <HighlightedText text={result.analyzedText} matchedTerms={result.matchedTerms} />
                  </div>

                  {result.urls.length > 0 && (
                    <div className="card detail-card">
                      <div className="detail-heading">
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                          <Globe size={14} />
                          URL Deep Inspector
                        </span>
                        <span className="count-pill">{result.urls.length}</span>
                      </div>
                      <div className="url-list">
                        {result.urls.map((u, idx) => (
                          <div key={idx} className="url-card">
                            <div className="url-top">
                              <span className="url-domain mono">{u.domain}</span>
                              <div className="url-badges">
                                <span className={`mini-pill ${u.isHttps ? 'https' : 'http'}`}>
                                  {u.isHttps ? 'HTTPS' : 'HTTP'}
                                </span>
                                {u.isAllowlisted && <span className="mini-pill https">Verified Domain</span>}
                                {u.issues.length > 0 && (
                                  <span className="mini-pill danger">{u.issues.length} red flag{u.issues.length > 1 ? 's' : ''}</span>
                                )}
                              </div>
                            </div>
                            {u.issues.length > 0 ? (
                              <ul className="url-issues">
                                {u.issues.map((issue, i) => (
                                  <li key={i}>{issue}</li>
                                ))}
                              </ul>
                            ) : (
                              <p style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
                                No deceptive URL patterns detected for this link.
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="card detail-card">
                    <div className="detail-heading">
                      <span>Detected Indicators</span>
                      <span className="count-pill">{result.findings.length}</span>
                    </div>
                    {result.findings.length === 0 ? (
                      <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
                        No known phishing patterns, deceptive URLs, digital arrest scripts, or malicious app indicators matched.
                      </p>
                    ) : (
                      <div className="findings-list">
                        {result.findings.map((f) => (
                          <div key={f.id} className="finding-item">
                            <div className="finding-top">
                              <span className="finding-title">
                                <span
                                  className="sev-dot"
                                  style={{ backgroundColor: SEVERITY_COLORS[f.severity] }}
                                />
                                {f.label}
                              </span>
                              <span className="finding-pts">+{f.points} pts</span>
                            </div>
                            <code className="finding-match mono">{f.match}</code>
                            <p className="finding-desc">{f.explanation}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="card detail-card">
                    <div className="detail-heading">
                      <span>Recommended Next Steps</span>
                    </div>
                    <ul className="rec-list">
                      {result.recommendations.map((rec, i) => (
                        <li key={i}>
                          {result.score >= 22 ? (
                            <AlertTriangle size={15} className="rec-icon" style={{ color: 'var(--high)' }} />
                          ) : (
                            <CheckCircle2 size={15} className="rec-icon" style={{ color: 'var(--low)' }} />
                          )}
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </section>
            )}

            {history.length > 0 && (
              <section className="card history-strip">
                <div className="history-header">
                  <h3>Recent Checks</h3>
                  <button
                    type="button"
                    className="text-link-btn"
                    onClick={() => setHistory([])}
                  >
                    Clear history
                  </button>
                </div>
                <div className="history-items">
                  {history.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      className="history-chip"
                      onClick={() => handleSample(item.text)}
                    >
                      <div className="history-chip-top">
                        <span className={`risk-badge risk-${item.riskLevel.toLowerCase()}`}>
                          {item.score}/100 · {item.riskLevel}
                        </span>
                      </div>
                      <div className="history-chip-snippet">{item.text}</div>
                    </button>
                  ))}
                </div>
              </section>
            )}
          </>
        )}

        {tab === 'guide' && (
          <>
            <div className="hero-intro">
              <h1>Cyber Threat Awareness Guide</h1>
              <p>
                Recognize common tactics used in phishing, digital arrest scams, and malicious mobile applications.
              </p>
            </div>

            <div className="guide-grid">
              {THREAT_GUIDES.map((guide) => (
                <article key={guide.id} className="card guide-card">
                  <span className="guide-badge">{guide.badge}</span>
                  <h2>{guide.title}</h2>
                  <p className="guide-summary">{guide.summary}</p>
                  <div className="guide-subhead">Common Red Flags</div>
                  <ul className="guide-flags">
                    {guide.redFlags.map((flag, i) => (
                      <li key={i}>{flag}</li>
                    ))}
                  </ul>
                  <div className="guide-action">
                    <strong>What to do:</strong> {guide.action}
                  </div>
                </article>
              ))}
            </div>

            <div className="card report-banner">
              <p>
                <strong>Targeted or scammed?</strong> Report immediately at{' '}
                <strong>cybercrime.gov.in</strong> or dial <strong>1930</strong> (National Cyber Crime Helpline) to freeze fraudulent transactions.
              </p>
              <a
                href="https://cybercrime.gov.in"
                target="_blank"
                rel="noreferrer"
                className="btn btn-primary"
                style={{ textDecoration: 'none' }}
              >
                Open Reporting Portal
                <ExternalLink size={14} />
              </a>
            </div>
          </>
        )}

        {tab === 'quiz' && (
          <>
            <div className="hero-intro">
              <h1>Spot the Scam — Practice Quiz</h1>
              <p>
                Test your ability to identify phishing, digital arrest coercion, malicious apps, and legitimate messages.
              </p>
            </div>
            <PracticeQuiz />
          </>
        )}
      </main>
    </div>
  );
}
