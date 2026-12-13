// Duplicate detection: token similarity over summary+description,
// boosted when both issues share a component or the same impact class.

const STOP = new Set(('the a an and or of to in on for with via can could user users issue bug report ' +
  'security vulnerability allows allow when then this that from into are was were has have').split(' '));

export function tokenize(text = '') {
  return new Set(
    String(text).toLowerCase().replace(/[^a-z0-9/{}_-]+/g, ' ').split(/\s+/)
      .map((t) => t.replace(/^\/+|\/+$/g, ''))
      .filter((t) => t.length > 2 && !STOP.has(t)),
  );
}

export function similarity(a, b) {
  const A = tokenize(`${a.summary || ''} ${a.description || ''}`);
  const B = tokenize(`${b.summary || ''} ${b.description || ''}`);
  if (!A.size || !B.size) return 0;
  let inter = 0;
  for (const t of A) if (B.has(t)) inter += 1;
  let score = inter / (A.size + B.size - inter); // Jaccard
  const sharedComponent = (a.components || []).some((c) => (b.components || []).includes(c));
  if (sharedComponent) score += 0.15;
  return Math.min(1, Math.round(score * 100) / 100);
}

/**
 * @returns candidates sorted by similarity desc, each {key, summary, similarity, verdict}
 * verdict: 'likely-duplicate' >= 0.55, 'possible-duplicate' >= 0.35.
 */
export function findDuplicates(issue, candidates = [], { threshold = 0.35, limit = 5 } = {}) {
  return candidates
    .filter((c) => c && c.key !== issue.key)
    .map((c) => ({ key: c.key, summary: c.summary || '', similarity: similarity(issue, c) }))
    .filter((c) => c.similarity >= threshold)
    .sort((x, y) => y.similarity - x.similarity)
    .slice(0, limit)
    .map((c) => ({
      ...c,
      verdict: c.similarity >= 0.55 ? 'likely-duplicate' : 'possible-duplicate',
    }));
}
