#!/usr/bin/env node
/**
 * CLI wrapper for the prompt-injection scanner.
 *
 * Usage:
 *   echo "some text" | node cli.js [--sanitise] [--quiet]
 *   node cli.js --file <path> [--sanitise] [--quiet]
 *
 * Exit codes:
 *   0  clean — no injection detected
 *   1  injection detected
 *   2  usage or I/O error
 */

import { readFileSync } from 'node:fs';
import { scan, sanitise } from './src/index.js';

const args = process.argv.slice(2);

function usage() {
  process.stderr.write(
    'Usage: node cli.js [--file <path>] [--sanitise] [--quiet]\n' +
    '       pipe text to stdin or pass --file\n'
  );
  process.exit(2);
}

const flagSanitise = args.includes('--sanitise');
const flagQuiet = args.includes('--quiet');
const fileIdx = args.indexOf('--file');
const filePath = fileIdx !== -1 ? args[fileIdx + 1] : null;

if (fileIdx !== -1 && !filePath) usage();

async function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (c) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

let text;
try {
  text = filePath
    ? readFileSync(filePath, 'utf8')
    : await readStdin();
} catch (err) {
  process.stderr.write(`Error reading input: ${err.message}\n`);
  process.exit(2);
}

if (flagSanitise) {
  const result = sanitise(text);
  if (!flagQuiet) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  process.exit(result.modified ? 1 : 0);
} else {
  const result = scan(text);
  if (!flagQuiet) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  process.exit(result.detected ? 1 : 0);
}
