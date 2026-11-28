#!/usr/bin/env node
// scrub-forge CLI: mask PII in text files / logs before sharing them.
//
//   scrub-forge <file>              print the scrubbed text (stats to stderr)
//   scrub-forge --check <file>      list findings only; exit 1 if any PII
//   scrub-forge --in-place <file>   rewrite the file (backup: <file>.sao-luu)
//   scrub-forge --json <file>       machine-readable output
//
// Use "-" as the file name to read from stdin (not with --in-place).
// Reports only ever contain types, counts and line numbers — never the
// original values.
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import { scrubText, scan, TYPES } from './scrub.js';

const USAGE = `scrub-forge — mask PII in text files before you share them

Usage:
  scrub-forge [options] <file|->

Options:
  --check      List findings (type + line) without scrubbing.
               Exit code 1 when any PII is found — use as a CI gate.
  --in-place   Rewrite the file with the scrubbed text.
               The original is kept at <file>.sao-luu.
  --json       Machine-readable output.
  -h, --help   Show this help.

Detected types: ${TYPES.join(', ')}
Checksum-validated: MYNUMBER (official check digit), CARD (Luhn).
Numbers that fail validation are NOT treated as PII.
`;

function parseArgs(argv) {
  const opts = { check: false, inPlace: false, json: false, file: null };
  for (const a of argv) {
    if (a === '--check') opts.check = true;
    else if (a === '--in-place') opts.inPlace = true;
    else if (a === '--json') opts.json = true;
    else if (a === '-h' || a === '--help') {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (a.startsWith('--')) {
      process.stderr.write(`unknown option: ${a}\n`);
      process.exit(2);
    } else if (opts.file === null) opts.file = a;
    else {
      process.stderr.write(`unexpected extra argument: ${a}\n`);
      process.exit(2);
    }
  }
  if (opts.file === null) {
    process.stderr.write(USAGE);
    process.exit(2);
  }
  if (opts.check && opts.inPlace) {
    process.stderr.write('--check and --in-place cannot be combined\n');
    process.exit(2);
  }
  if (opts.inPlace && opts.file === '-') {
    process.stderr.write('--in-place needs a real file, not stdin\n');
    process.exit(2);
  }
  return opts;
}

function readInput(file) {
  if (file === '-') return readFileSync(0, 'utf8');
  return readFileSync(file, 'utf8');
}

function formatCounts(counts) {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([t, n]) => `  ${t}: ${n}`)
    .join('\n');
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  let text;
  try {
    text = readInput(opts.file);
  } catch (err) {
    process.stderr.write(`cannot read ${opts.file}: ${err.message}\n`);
    process.exit(2);
  }

  if (opts.check) {
    const findings = scan(text);
    const counts = {};
    for (const f of findings) counts[f.type] = (counts[f.type] ?? 0) + 1;
    if (opts.json) {
      process.stdout.write(
        JSON.stringify(
          {
            file: opts.file,
            total: findings.length,
            counts,
            findings: findings.map((f) => ({ type: f.type, line: f.line })),
          },
          null,
          2,
        ) + '\n',
      );
    } else if (findings.length === 0) {
      process.stdout.write('no PII found\n');
    } else {
      for (const f of findings) process.stdout.write(`line ${f.line}: ${f.type}\n`);
      process.stdout.write(
        `\n${findings.length} finding(s)\n${formatCounts(counts)}\n`,
      );
    }
    process.exit(findings.length > 0 ? 1 : 0);
  }

  const result = scrubText(text);

  if (opts.inPlace) {
    const backup = `${opts.file}.sao-luu`;
    copyFileSync(opts.file, backup);
    writeFileSync(opts.file, result.text);
    if (opts.json) {
      process.stdout.write(
        JSON.stringify(
          { file: opts.file, backup, total: result.total, counts: result.counts },
          null,
          2,
        ) + '\n',
      );
    } else {
      process.stdout.write(
        `scrubbed ${result.total} item(s); original kept at ${backup}\n`,
      );
      if (result.total > 0) process.stdout.write(formatCounts(result.counts) + '\n');
    }
    return;
  }

  if (opts.json) {
    process.stdout.write(
      JSON.stringify(
        { file: opts.file, total: result.total, counts: result.counts, text: result.text },
        null,
        2,
      ) + '\n',
    );
  } else {
    process.stdout.write(result.text);
    process.stderr.write(
      result.total === 0
        ? 'no PII found\n'
        : `\nscrubbed ${result.total} item(s)\n${formatCounts(result.counts)}\n`,
    );
  }
}

main();
