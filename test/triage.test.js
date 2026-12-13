import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifySeverity } from '../src/classify.js';
import { findDuplicates, similarity } from '../src/duplicates.js';
import { suggestAssignee } from '../src/assignee.js';
import { triageIssue, renderTriageComment } from '../src/triage.js';

test('unauthenticated RCE is Critical', () => {
  const r = classifySeverity({ summary: 'RCE in upload endpoint, unauthenticated',
    description: 'Remote code execution without logging in; public exploit available.' });
  assert.equal(r.severity, 'Critical');
  assert.equal(r.suggestedPriority, 'Highest');
  assert.ok(r.score >= 9);
  assert.ok(r.reasons.length >= 3);
});

test('auth bypass with sensitive data is High or Critical', () => {
  const r = classifySeverity({ summary: 'Authentication bypass via JWT none alg',
    description: 'Login as any user, access payment invoices.' });
  assert.ok(['High', 'Critical'].includes(r.severity), r.severity);
});

test('IDOR on invoices is High', () => {
  const r = classifySeverity({ summary: 'IDOR: user can read other users invoices via /api/invoices/{id}',
    description: 'Authenticated user changes the id and reads another account billing invoice.' });
  assert.equal(r.impact, 'Broken access control / IDOR');
  assert.ok(r.score >= 6.5, String(r.score));
});

test('reflected XSS needing a click is Medium', () => {
  const r = classifySeverity({ summary: 'Reflected XSS in search',
    description: 'Cross-site scripting; victim must click the link.' });
  assert.equal(r.severity, 'Medium');
});

test('admin-only clickjacking is Low', () => {
  const r = classifySeverity({ summary: 'Clickjacking on settings page',
    description: 'Missing headers; requires admin account.' });
  assert.equal(r.severity, 'Low');
});

test('vague report asks for human review', () => {
  const r = classifySeverity({ summary: 'Something looks insecure', description: 'Not sure, please check.' });
  assert.equal(r.needsHumanReview, true);
  assert.equal(r.impact, null);
});

test('duplicate detection ranks the near-identical issue first', () => {
  const issue = { key: 'SEC-10', summary: 'IDOR read other users invoices via api invoices id',
    description: 'Change invoice id to read another account invoice', components: ['billing'] };
  const candidates = [
    { key: 'SEC-3', summary: 'IDOR invoices endpoint exposes other users invoices',
      description: 'Invoice id enumeration reads another account invoice', components: ['billing'] },
    { key: 'SEC-4', summary: 'Stored XSS in profile bio', description: 'Script injection in bio field', components: ['profile'] },
    { key: 'SEC-10', summary: 'self', description: 'self' },
  ];
  const dupes = findDuplicates(issue, candidates);
  assert.equal(dupes[0].key, 'SEC-3');
  assert.ok(dupes.every((d) => d.key !== 'SEC-10'));
  assert.ok(similarity(issue, candidates[1]) < 0.35);
});

test('component owner wins over history', () => {
  const r = suggestAssignee({ components: ['billing'] }, {
    componentOwners: { billing: { accountId: 'u1', displayName: 'Bella Billing' } },
    history: [{ components: ['billing'], assignee: { accountId: 'u2', displayName: 'Other' } }],
  });
  assert.equal(r.accountId, 'u1');
});

test('history fallback picks most frequent resolver', () => {
  const r = suggestAssignee({ components: ['api'] }, {
    history: [
      { components: ['api'], assignee: { accountId: 'u2', displayName: 'Ana' } },
      { components: ['web'], assignee: { accountId: 'u3', displayName: 'Ben' } },
      { components: ['api'], assignee: { accountId: 'u2', displayName: 'Ana' } },
    ],
  });
  assert.equal(r.accountId, 'u2');
  assert.match(r.basis, /2 similar/);
});

test('full triage renders a structured comment', () => {
  const result = triageIssue(
    { key: 'SEC-10', summary: 'IDOR read other users invoices', description: 'invoice id swap', components: ['billing'] },
    { openSecurityIssues: [], componentOwners: { billing: { accountId: 'u1', displayName: 'Bella' } } });
  const comment = renderTriageComment(result);
  assert.match(comment, /SecTriage/);
  assert.match(comment, /Suggested priority/);
  assert.match(comment, /Bella/);
  assert.match(comment, /only suggests/);
});
