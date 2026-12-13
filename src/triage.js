// SecTriage orchestrator: classify + duplicates + assignee + risk summary.
// Human-in-the-loop by design: this module only *suggests*; applying a
// suggestion (priority, link, assignee) always needs a human click.

import { classifySeverity } from './classify.js';
import { findDuplicates } from './duplicates.js';
import { suggestAssignee } from './assignee.js';

const REMEDIATION = {
  'Remote code execution': 'Contain first: disable the affected endpoint/feature flag, rotate exposed secrets, then patch and audit logs for exploitation.',
  'Authentication bypass': 'Invalidate active sessions for affected accounts, patch the auth check, add a regression test for the bypass path.',
  'Privilege escalation': 'Audit role assignments made since the report, patch the authorization check, review similar endpoints.',
  'SQL injection': 'Parameterize the query, rotate DB credentials, check query logs for data exfiltration.',
  'Broken access control / IDOR': 'Add server-side ownership checks on every object access, audit access logs for cross-account reads.',
  'SSRF': 'Allowlist outbound destinations, block cloud metadata ranges, review fetched internal responses.',
  'Stored XSS': 'Encode output contextually, add CSP, purge stored payloads from existing records.',
  'Cross-site scripting (XSS)': 'Encode output contextually and add/strengthen CSP; verify no stored variant exists.',
  'CSRF': 'Require anti-CSRF tokens (or SameSite=Strict) on state-changing requests.',
  'Sensitive information disclosure': 'Remove/rotate the exposed secret, scrub logs, check whether the data was accessed.',
  'Denial of service': 'Add rate limiting / input size caps and timeouts on the affected path.',
  'Open redirect': 'Allowlist redirect targets to relative paths or trusted hosts.',
  'Clickjacking / missing headers': 'Set X-Frame-Options / CSP frame-ancestors and the missing security headers.',
};

export function triageIssue(issue, { openSecurityIssues = [], componentOwners = {}, history = [] } = {}) {
  const classification = classifySeverity(issue);
  const duplicates = findDuplicates(issue, openSecurityIssues);
  const assignee = suggestAssignee(issue, { componentOwners, history });
  const remediation = (classification.impact && REMEDIATION[classification.impact]) ||
    'Reproduce first, confirm impact with the reporter, then scope the fix.';
  return { issueKey: issue.key || null, classification, duplicates, assignee, remediation };
}

export function renderTriageComment(result) {
  const { classification: c, duplicates, assignee, remediation } = result;
  const lines = [
    `## 🛡️ SecTriage — ${c.severity} (${c.score.toFixed(1)}/10)`,
    '',
    `**Suggested priority:** ${c.suggestedPriority}` +
      (c.impact ? ` · **Impact class:** ${c.impact}` : ' · **Impact class:** unrecognized — human review needed'),
    '',
    '**Why this score**',
    ...c.reasons.map((r) => `- ${r.delta >= 0 ? '+' : ''}${r.delta.toFixed(1)} — ${r.label}`),
    '',
  ];
  if (duplicates.length) {
    lines.push('**Possible duplicates**',
      ...duplicates.map((d) => `- ${d.key} (${Math.round(d.similarity * 100)}% similar, ${d.verdict}) — ${d.summary}`), '');
  } else {
    lines.push('**Possible duplicates:** none found among open security issues.', '');
  }
  lines.push(assignee
    ? `**Suggested assignee:** ${assignee.displayName} — ${assignee.basis}.`
    : '**Suggested assignee:** none (no component owner or history yet).', '');
  lines.push(`**First remediation step:** ${remediation}`, '');
  lines.push('_SecTriage only suggests. A human applies priority, links, and assignment from the issue panel._');
  return lines.join('\n');
}
