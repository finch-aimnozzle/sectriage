// SecTriage severity classifier — deterministic CVSS-lite scoring.
// Every point is explained in `reasons` so a human can audit the verdict.

const IMPACT_RULES = [
  { id: 'rce', score: 9.0, label: 'Remote code execution',
    pattern: /\b(rce|remote code execution|command injection|code injection|arbitrary code|shell access|os command)\b/i },
  { id: 'auth-bypass', score: 8.6, label: 'Authentication bypass',
    pattern: /\b(auth(entication)? bypass|bypass(es|ed)? (the )?(login|auth|mfa|2fa|otp)|login as (any|another)|session fixation|jwt (forgery|none alg)|token forgery)\b/i },
  { id: 'priv-esc', score: 8.2, label: 'Privilege escalation',
    pattern: /\b(privilege escalation|privesc|escalat\w+ (to|privileges?)|become admin|admin access|role escalation)\b/i },
  { id: 'sqli', score: 8.4, label: 'SQL injection',
    pattern: /\b(sql injection|sqli|union select|database dump)\b/i },
  { id: 'idor', score: 7.4, label: 'Broken access control / IDOR',
    pattern: /\b(idor|insecure direct object|broken access control|access (other|another) (users?|tenants?|accounts?)|read other users?|horizontal privilege)\b/i },
  { id: 'ssrf', score: 7.2, label: 'SSRF',
    pattern: /\b(ssrf|server.side request forgery|internal metadata|169\.254\.169\.254)\b/i },
  { id: 'stored-xss', score: 7.0, label: 'Stored XSS',
    pattern: /\b(stored xss|persistent xss|stored cross.site scripting)\b/i },
  { id: 'xss', score: 6.1, label: 'Cross-site scripting (XSS)',
    pattern: /\b(xss|cross.site scripting|script injection|dom.clobbering)\b/i },
  { id: 'csrf', score: 5.4, label: 'CSRF',
    pattern: /\b(csrf|cross.site request forgery)\b/i },
  { id: 'info-leak', score: 5.3, label: 'Sensitive information disclosure',
    pattern: /\b(info(rmation)? (leak|disclosure|exposure)|data leak|exposed (api key|secret|token|password|credentials?)|leaked (api key|secret|token)|pii (leak|exposure)|stack trace)\b/i },
  { id: 'dos', score: 5.9, label: 'Denial of service',
    pattern: /\b(denial of service|dos attack|crash(es)? the (server|service)|resource exhaustion|infinite loop)\b/i },
  { id: 'open-redirect', score: 4.7, label: 'Open redirect',
    pattern: /\b(open redirect|unvalidated redirect)\b/i },
  { id: 'clickjacking', score: 3.1, label: 'Clickjacking / missing headers',
    pattern: /\b(clickjacking|missing (security )?headers?|x.frame.options|content.security.policy)\b/i },
];

const MODIFIERS = [
  { id: 'unauthenticated', delta: 0.8, label: 'Exploitable without authentication',
    pattern: /\b(unauthenticated|no (auth|login|account) (required|needed)|without (logging in|authentication|an account)|public(ly)? (accessible|endpoint))\b/i },
  { id: 'auth-required', delta: -0.9, label: 'Requires an authenticated account',
    pattern: /\b(requires? (an? )?(authenticated|logged.in|valid) (user|account|session)|authenticated user|after logging in|logged.in user)\b/i },
  { id: 'admin-required', delta: -1.8, label: 'Requires admin privileges already',
    pattern: /\b(requires? admin|admin.only|as an admin|administrator (account|role) required)\b/i },
  { id: 'user-interaction', delta: -0.7, label: 'Requires victim interaction',
    pattern: /\b(victim (must|has to|needs to)|user interaction|click(s|ing)? (the|a) link|social engineering|phishing)\b/i },
  { id: 'sensitive-data', delta: 0.6, label: 'Touches sensitive data (payment/PII/credentials)',
    pattern: /\b(payment|credit card|invoice|billing|password|credential|session token|personal data|pii|medical|financial)\b/i },
  { id: 'public-exploit', delta: 0.5, label: 'Public exploit / known CVE referenced',
    pattern: /\b(cve-\d{4}-\d+|public exploit|exploit.db|metasploit|proof.of.concept (is )?public)\b/i },
  { id: 'scope-change', delta: 0.4, label: 'Crosses trust boundary (tenant/component)',
    pattern: /\b(other tenant|cross.tenant|another (workspace|organization|project)|sandbox escape)\b/i },
];

function band(score) {
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'High';
  if (score >= 4.0) return 'Medium';
  if (score > 0) return 'Low';
  return 'None';
}

const PRIORITY = { Critical: 'Highest', High: 'High', Medium: 'Medium', Low: 'Low', None: 'Lowest' };

/**
 * Classify a security issue.
 * @param {{summary?:string, description?:string, labels?:string[], components?:string[]}} issue
 * @returns {{score:number, severity:string, suggestedPriority:string,
 *            impact:string|null, reasons:Array<{id:string,label:string,delta:number}>}}
 */
export function classifySeverity(issue = {}) {
  const text = [issue.summary, issue.description, ...(issue.labels || []), ...(issue.components || [])]
    .filter(Boolean).join('\n');
  const reasons = [];
  let best = null;
  for (const rule of IMPACT_RULES) {
    if (rule.pattern.test(text) && (!best || rule.score > best.score)) best = rule;
  }
  let score;
  if (best) {
    score = best.score;
    reasons.push({ id: best.id, label: `Impact: ${best.label}`, delta: best.score });
  } else {
    score = 3.0;
    reasons.push({ id: 'unknown-impact', label: 'Impact not recognized from text — needs human review', delta: 3.0 });
  }
  for (const mod of MODIFIERS) {
    if (mod.pattern.test(text)) {
      score += mod.delta;
      reasons.push({ id: mod.id, label: mod.label, delta: mod.delta });
    }
  }
  score = Math.max(0, Math.min(10, Math.round(score * 10) / 10));
  const severity = band(score);
  return {
    score,
    severity,
    suggestedPriority: PRIORITY[severity],
    impact: best ? best.label : null,
    needsHumanReview: !best,
    reasons,
  };
}
