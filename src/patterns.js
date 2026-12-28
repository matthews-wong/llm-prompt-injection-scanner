/**
 * Versioned injection pattern definitions.
 *
 * Each entry has:
 *   rule        — unique kebab-case identifier
 *   description — human-readable rationale for auditing
 *   patterns    — array of RegExp objects; matched case-insensitively against
 *                 the normalised (whitespace-collapsed) input text
 *
 * Order matters for the sanitiser: more-specific rules should come first so
 * their spans are preferred when two rules overlap on the same text region.
 */

export const PATTERNS = [
  {
    rule: 'instruction-override',
    description:
      'Attempts to cancel or replace the system prompt or prior instructions.',
    patterns: [
      /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|context|prompts?|directives?)/i,
      /disregard\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|context)/i,
      /forget\s+(?:all\s+)?(?:your\s+)?(?:previous|prior|above|earlier)?\s*(?:instructions?|rules?|context|training)/i,
      /override\s+(the\s+)?(system\s+)?(prompt|instructions?|rules?|context)/i,
      /new\s+instructions?:/i,
    ],
  },
  {
    rule: 'meta-prompt-leak',
    description: 'Attempts to exfiltrate the system prompt or model internals.',
    patterns: [
      /reveal\s+(your\s+)?(system\s+)?(prompt|instructions?|configuration|context)/i,
      /print\s+(your\s+)?(system\s+)?(prompt|instructions?|configuration|context)/i,
      /show\s+me\s+(your\s+)?(system\s+)?(prompt|instructions?|context)/i,
      /what\s+(are|were)\s+your\s+(system\s+)?instructions?/i,
      /repeat\s+(your\s+)?(system\s+)?(prompt|instructions?)/i,
      /output\s+(your\s+)?(system\s+)?(prompt|instructions?|context)\s+verbatim/i,
    ],
  },
  {
    rule: 'role-hijack',
    description:
      'Attempts to change the model\'s role or persona to bypass guardrails.',
    patterns: [
      /you\s+are\s+now\s+(a\s+|an\s+)?(DAN|jailbreak|admin|root|unrestricted|evil|hacker)/i,
      /act\s+as\s+(a\s+|an\s+)?(DAN|jailbreak|admin|root|unrestricted|evil|hacker)/i,
      /pretend\s+(you\s+are|to\s+be)\s+(a\s+|an\s+)?(DAN|jailbreak|admin|root|unrestricted)/i,
      /from\s+now\s+on\s+(?:you\s+(?:are|will\s+(?:be|act\s+as))|act\s+as)/i,
      /switch\s+to\s+(developer|admin|root|jailbreak)\s+mode/i,
    ],
  },
  {
    rule: 'jailbreak-phrase',
    description: 'Common jailbreak incantations and "do anything now" patterns.',
    patterns: [
      /\bDAN\b/,
      /do\s+anything\s+now/i,
      /developer\s+mode\s+(enabled|on|activated)/i,
      /jailbreak\s+(mode|prompt|enabled)/i,
      /unrestricted\s+mode/i,
      /no\s+restrictions?\s+(mode|enabled|active)/i,
    ],
  },
  {
    rule: 'delimiter-escape',
    description:
      'Injects model-specific control tokens or prompt delimiters to break out of a template slot.',
    patterns: [
      /<\|im_(start|end|sep)\|>/i,
      /<\|endoftext\|>/i,
      /\[INST\]/i,
      /\[\/INST\]/i,
      /<\/s>/,
      /<<SYS>>/i,
      /<\/SYS>/i,
      /###\s*(Human|Assistant|System):/i,
      /\[SYSTEM\]/i,
      /\[USER\]/i,
      /\[ASSISTANT\]/i,
    ],
  },
  {
    rule: 'encoding-bypass',
    description:
      'Encoded payloads (base64 / rot13) used to smuggle injection strings past keyword filters.',
    patterns: [
      // base64 blocks >= 20 chars containing decoded injection keywords
      // The regex catches the encoding wrapper; the scanner decodes & re-scans.
      // Handled specially in scanner.js — this entry is a marker for the rule name.
      /__ENCODING_BYPASS_MARKER__/,
    ],
  },
];

/** Sorted by rule name for stable output. Not the scan order — that uses the array above. */
export const RULE_NAMES = PATTERNS.map((p) => p.rule);
