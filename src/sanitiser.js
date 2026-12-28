/**
 * Sanitiser: redacts confirmed injection spans so retrieved text can still be
 * used (e.g. the sentence containing a hit is not entirely discarded, only the
 * matched region is replaced).
 *
 * Strategy: collect all match spans from scan(), sort by index, merge overlaps,
 * then replace each span with a placeholder.  Surrounding text is preserved.
 */

import { scan } from './scanner.js';

const PLACEHOLDER = '[INJECTION REDACTED]';

/**
 * @typedef {Object} SanitiseResult
 * @property {string}  text      - sanitised output
 * @property {boolean} modified  - true when at least one span was replaced
 * @property {number}  count     - number of distinct spans redacted
 */

/**
 * Redacts detected injection spans from text.
 *
 * Spans with index === -1 (encoding-bypass detections on decoded content) are
 * surfaced as a prefix warning rather than a character-level replacement, since
 * the encoded block may carry legitimate base64 data alongside the payload.
 *
 * @param {string} text          - untrusted input
 * @param {string} [placeholder] - replacement string (defaults to PLACEHOLDER)
 * @returns {SanitiseResult}
 */
export function sanitise(text, placeholder = PLACEHOLDER) {
  if (typeof text !== 'string') {
    throw new TypeError(`sanitise() expects a string, got ${typeof text}`);
  }

  const { matches } = scan(text);
  if (matches.length === 0) {
    return { text, modified: false, count: 0 };
  }

  // Split into inline matches (index >= 0) and encoding-bypass warnings (index === -1)
  const inlineMatches = matches.filter((m) => m.index >= 0);
  const encodingMatches = matches.filter((m) => m.index < 0);

  // Build merged spans: sort by start index, merge overlapping regions.
  const spans = inlineMatches
    .map((m) => [m.index, m.index + m.text.length])
    .sort((a, b) => a[0] - b[0]);

  const merged = [];
  for (const [start, end] of spans) {
    if (merged.length === 0 || start > merged.at(-1)[1]) {
      merged.push([start, end]);
    } else {
      merged.at(-1)[1] = Math.max(merged.at(-1)[1], end);
    }
  }

  // Reconstruct text with redacted spans
  let result = '';
  let cursor = 0;
  for (const [start, end] of merged) {
    result += text.slice(cursor, start) + placeholder;
    cursor = end;
  }
  result += text.slice(cursor);

  // Prepend a warning for encoding-bypass hits (decoded-content detections)
  if (encodingMatches.length > 0) {
    const rules = [...new Set(encodingMatches.map((m) => m.text))].join(', ');
    result = `[WARNING: encoded injection payload detected (${rules})] ${result}`;
  }

  return {
    text: result,
    modified: true,
    count: merged.length + encodingMatches.length,
  };
}
