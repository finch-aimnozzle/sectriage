// Assignee suggestion: explicit component→owner map wins; otherwise the
// person who resolved the most similar past security issues.

export function suggestAssignee(issue, { componentOwners = {}, history = [] } = {}) {
  for (const component of issue.components || []) {
    const owner = componentOwners[component];
    if (owner) {
      return { accountId: owner.accountId, displayName: owner.displayName || owner.accountId,
               basis: `Component "${component}" is owned by this team member` };
    }
  }
  const counts = new Map();
  for (const past of history) {
    if (!past.assignee) continue;
    const shared = (past.components || []).some((c) => (issue.components || []).includes(c));
    const weight = shared ? 2 : 1;
    const entry = counts.get(past.assignee.accountId) ||
      { accountId: past.assignee.accountId, displayName: past.assignee.displayName || past.assignee.accountId, weight: 0, resolved: 0 };
    entry.weight += weight;
    entry.resolved += 1;
    counts.set(past.assignee.accountId, entry);
  }
  const ranked = [...counts.values()].sort((a, b) => b.weight - a.weight);
  if (!ranked.length) return null;
  const top = ranked[0];
  return { accountId: top.accountId, displayName: top.displayName,
           basis: `Resolved ${top.resolved} similar security issue(s) before` };
}
