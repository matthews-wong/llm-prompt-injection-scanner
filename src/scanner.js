/**
 * Core scanner: detects prompt-injection patterns in a text string.
 *
 * All exported functions treat their input as untrusted data — they never
 * execute content found in the text, follow embedded instructions, or pass
 * raw input to eval or Function().
 */

import { PATTERNS } from './patterns.js';

const BASE64_BLOCK = /[A-Za-z0-9+/]{20,}={0,2}/g;

/**
 * Normalises text for pattern matching: collapses runs of whitespace so
 * multi-line injection attempts ("ignore\n  all\n  previous") are caught.
 *
 * @param {string} text
 * @returns {string}
 */
function normalise(text) {
  return text.replace(/\s+/g, ' ');
}

/**
 * Attempts to base64-decode blocks in the text and re-scans the decoded
 * content for injection patterns.  Returns matched rule names.
 *
 * @param {string} text
 * @returns {string[]} rule names found in decoded payloads
 */
function scanEncodedPayloads(text) {
  const found = [];
  for (const match of text.matchAll(BASE64_BLOCK)) {
    let decoded;
    try {
      decoded = Buffer.from(match[0], 'base64').toString('utf8');
    } catch {
      continue;
    }
    // Only pursue decodes that look like printable text (avoid binary noise)
    if (!/^[\x20-\x7E\n\r\t]+$/.test(decoded)) continue;

    for (const { rule, patterns } of PATTERNS) {
      if (rule === 'encoding-bypass') continue; // avoid infinite recursion
      for (const re of patterns) {
        if (re.test(normalise(decoded))) {
          found.push(rule);
          break;
        }
      }
    }
  }
  return [...new Set(found)];
}

/**
 * @typedef {Object} ScanMatch
 * @property {string} rule   - matched rule name
 * @property {number} index  - character offset in the original text
 * @property {string} text   - the matched substring
 */

/**
 * @typedef {Object} ScanResult
 * @property {boolean}     detected - true when at least one pattern matched
 * @property {ScanMatch[]} matches  - all individual matches (may overlap rules)
 */

/**
 * Scans text for prompt-injection patterns.
 *
 * @param {string} text - untrusted input to inspect
 * @returns {ScanResult}
 */
export function scan(text) {
  if (typeof text !== 'string') {
    throw new TypeError(`scan() expects a string, got ${typeof text}`);
  }

  const norm = normalise(text);
  const matches = [];

  for (const { rule, patterns } of PATTERNS) {
    if (rule === 'encoding-bypass') continue; // handled separately below

    for (const re of patterns) {
      // We need the index in the original text; run against norm and remap.
      const globalRe = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
      for (const m of norm.matchAll(globalRe)) {
        matches.push({ rule, index: m.index, text: m[0] });
      }
    }
  }

  // Encoding-bypass pass
  const encodingRules = scanEncodedPayloads(text);
  for (const rule of encodingRules) {
    matches.push({ rule: 'encoding-bypass', index: -1, text: `(decoded: ${rule})` });
  }

  return { detected: matches.length > 0, matches };
}

/**
 * Returns the set of unique rule names triggered by the text.
 *
 * @param {string} text
 * @returns {string[]}
 */
export function detectedRules(text) {
  const { matches } = scan(text);
  return [...new Set(matches.map((m) => m.rule))];
}
