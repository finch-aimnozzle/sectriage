// Forge entry points. Pure logic lives in classify/duplicates/assignee/triage
// and is unit-tested locally; this file only adapts Forge/Jira APIs to it.
// NOTE: @forge/api is provided by the Forge runtime after `forge create`;
// it is imported lazily so local tests never need it.

import { triageIssue, renderTriageComment } from './triage.js';
import { classifySeverity } from './classify.js';
import { findDuplicates } from './duplicates.js';

async function jira(path, options = {}) {
  const api = (await import('@forge/api')).default;
  const res = await api.asApp().requestJira(path, {
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) throw new Error(`Jira API ${res.status} for ${path}`);
  return res.json();
}

function normalize(issue) {
  const f = issue.fields || {};
  return {
    key: issue.key,
    summary: f.summary || '',
    description: typeof f.description === 'string' ? f.description : JSON.stringify(f.description || ''),
    labels: f.labels || [],
    components: (f.components || []).map((c) => c.name),
  };
}

async function loadContext(issue) {
  const search = await jira('/rest/api/3/search/jql', {
    method: 'POST',
    body: JSON.stringify({
      jql: 'labels = security AND statusCategory != Done ORDER BY created DESC',
      maxResults: 50,
      fields: ['summary', 'description', 'labels', 'components', 'assignee', 'status'],
    }),
  });
  const open = (search.issues || []).map(normalize);
  let componentOwners = {};
  try {
    const { storage } = await import('@forge/api');
    componentOwners = (await storage.get('componentOwners')) || {};
  } catch { /* storage unavailable in local runs */ }
  return { openSecurityIssues: open, componentOwners, history: [] };
}

export async function runTriage(issueKey) {
  const raw = await jira(`/rest/api/3/issue/${encodeURIComponent(issueKey)}`);
  const issue = normalize(raw);
  const result = triageIssue(issue, await loadContext(issue));
  return { result, comment: renderTriageComment(result) };
}

// Trigger: issue created/updated — auto-triage only when labelled `security`.
export async function onIssueEvent(event) {
  const issue = event?.issue;
  if (!issue?.key) return;
  const labels = issue.fields?.labels || [];
  if (!labels.includes('security')) return;
  const { comment } = await runTriage(issue.key);
  await jira(`/rest/api/3/issue/${encodeURIComponent(issue.key)}/comment`, {
    method: 'POST',
    body: JSON.stringify({ body: comment }),
  });
}

// Rovo action handlers: top-level exports (Forge handler format is
// <file>.<export>, nested exports are rejected by the manifest validator).
export async function classifySeverityAction({ summary, description }) {
  return classifySeverity({ summary, description });
}

export async function findDuplicatesAction({ issueKey }) {
  const raw = await jira(`/rest/api/3/issue/${encodeURIComponent(issueKey)}`);
  const issue = normalize(raw);
  const { openSecurityIssues } = await loadContext(issue);
  return findDuplicates(issue, openSecurityIssues);
}

export async function triageIssueAction({ issueKey }) {
  const { result, comment } = await runTriage(issueKey);
  return { ...result, comment };
}
