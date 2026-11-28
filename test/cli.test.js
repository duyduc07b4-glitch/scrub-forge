import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  existsSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');

function run(args, input) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    input,
  });
}

function tmpFile(name, content) {
  const dir = mkdtempSync(join(tmpdir(), 'scrub-forge-'));
  const path = join(dir, name);
  writeFileSync(path, content);
  return path;
}

const SAMPLE = 'mail a@b.co.jp tel 090-1111-2222 ip 8.8.8.8\n';

test('default mode prints scrubbed text to stdout, stats to stderr', () => {
  const f = tmpFile('log.txt', SAMPLE);
  const r = run([f]);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, 'mail [EMAIL] tel [PHONE-JP] ip [IP]\n');
  assert.match(r.stderr, /scrubbed 3 item\(s\)/);
  assert.match(r.stderr, /EMAIL: 1/);
  // Stats never leak original values.
  assert.ok(!r.stderr.includes('a@b.co.jp'));
  assert.ok(!r.stderr.includes('090-1111-2222'));
});

test('stdin via "-" works', () => {
  const r = run(['-'], SAMPLE);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, 'mail [EMAIL] tel [PHONE-JP] ip [IP]\n');
});

test('--check lists findings and exits 1 when PII exists', () => {
  const f = tmpFile('log.txt', 'clean line\nmail a@b.co.jp\n');
  const r = run(['--check', f]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /line 2: EMAIL/);
  assert.ok(!r.stdout.includes('a@b.co.jp'));
});

test('--check exits 0 on a clean file', () => {
  const f = tmpFile('clean.txt', 'nothing sensitive here\n');
  const r = run(['--check', f]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /no PII found/);
});

test('--check does not flag numbers that fail validation', () => {
  const f = tmpFile('nums.txt', 'ref 123456789012 card 4242424242424241\n');
  const r = run(['--check', f]);
  assert.equal(r.status, 0);
});

test('--in-place rewrites the file and keeps a .sao-luu backup', () => {
  const f = tmpFile('log.txt', SAMPLE);
  const r = run(['--in-place', f]);
  assert.equal(r.status, 0);
  assert.equal(readFileSync(f, 'utf8'), 'mail [EMAIL] tel [PHONE-JP] ip [IP]\n');
  assert.ok(existsSync(`${f}.sao-luu`));
  assert.equal(readFileSync(`${f}.sao-luu`, 'utf8'), SAMPLE);
});

test('--json emits machine-readable output with the scrubbed text', () => {
  const f = tmpFile('log.txt', SAMPLE);
  const r = run(['--json', f]);
  assert.equal(r.status, 0);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.total, 3);
  assert.equal(parsed.counts.EMAIL, 1);
  assert.equal(parsed.text, 'mail [EMAIL] tel [PHONE-JP] ip [IP]\n');
});

test('--json with --check lists findings without values', () => {
  const f = tmpFile('log.txt', SAMPLE);
  const r = run(['--check', '--json', f]);
  assert.equal(r.status, 1);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.total, 3);
  assert.equal(parsed.findings.length, 3);
  assert.ok(!r.stdout.includes('a@b.co.jp'));
});

test('missing file exits 2 with an error message', () => {
  const r = run(['/nonexistent/definitely-missing.txt']);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cannot read/);
});

test('--help prints usage and exits 0', () => {
  const r = run(['--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /scrub-forge/);
});
