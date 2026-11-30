---
name: scrub-forge
description: Mask personally identifiable information in text files and logs before sharing them, covering emails, Japanese phone and postal codes, My Number values validated by the official check digit, payment cards validated by Luhn, IP addresses and secret URL parameters. Use before pasting logs into a support ticket, a public issue or an AI chat, or as a CI gate that fails when PII is present. Never rely on it as the only review before sharing truly sensitive data, and never use it when names or free-form street addresses must also be removed, since it does not detect those.
---

# scrub-forge

`scrub-forge` masks personally identifiable information (PII)
in text files and logs **before you share them** — with a
support ticket, an LLM, a public issue, or anyone who does
not need to see the raw values. Findings are replaced by type
labels such as `[EMAIL]`, `[PHONE-JP]` and `[CARD]`, and every
report it prints (counts, `--check` listings, JSON metadata)
contains only types, counts and line numbers — **never the
original values**.

Two detector families are checksum-validated: a digit string
that merely *looks* like a My Number but fails the official
check digit, or a card number that fails Luhn, is **not**
treated as PII and is left untouched, which keeps order
numbers and references from being shredded by false
positives.

Requires Node.js ≥ 18. Zero dependencies, fully offline. Not
on npm — run it in place from a clone of the repository (the
`npm install -g scrub-forge` form in the README only works
once the package is published; from a clone use the
`node src/cli.js` form below).

## When to use

- Cleaning a log or text file before attaching it to a
  support ticket, a public issue or an AI chat.
- Gating uploads in CI — `--check` lists findings (type and
  line only) and exits 1 when any PII is present.
- Rewriting a file in place with `--in-place`, keeping the
  original at `<file>.sao-luu`.
- Machine-readable results with `--json`, including the
  scrubbed text and per-type counts.

## When NOT to use

- As the only safeguard for truly sensitive data — it is a
  pattern-based first pass, not a guarantee. Review the
  output before sharing.
- When Japanese personal names or free-form street addresses
  must be removed — there is no name or address detection
  (no dictionary, no NLP behind the patterns).
- On binary files — it is a text tool.

## Commands

Run from the repository clone:

```bash
node src/cli.js app.log                  # scrubbed text to stdout, stats to stderr
node src/cli.js - < app.log              # read from stdin
node src/cli.js --check app.log          # list findings only; exit 1 if any PII (CI gate)
node src/cli.js --in-place app.log       # rewrite in place; original kept at app.log.sao-luu
node src/cli.js --json app.log           # machine-readable output
node src/cli.js --help                   # help
```

Detected types:

| Type | Label | Validation |
| --- | --- | --- |
| Email | `[EMAIL]` | pattern |
| My Number | `[MYNUMBER]` | **official check digit** |
| Payment card | `[CARD]` | **Luhn** |
| Phone (JP) | `[PHONE-JP]` | pattern |
| Postal (JP) | `[POSTAL-JP]` | pattern + context (a bare code needs an address cue on the line, or a 〒 mark) |
| IP address | `[IP]` | IPv4 octets ≤ 255; IPv6 full and `::`-compressed forms |
| URL secret | `[SECRET]` | only the **value** of secret-looking parameters (`token`, `api_key`, `secret`, `password`, `session`, …) is masked; other parameters stay |

Exit codes, verified below: `0` ok, or no PII found in
`--check` mode; `1` PII found in `--check` mode; `2` usage
or file error.

## Verified behavior (smoke-tested 30/11/2026, fictional data)

All values below are fabricated test data (the well-known
test card `4242424242424242` and a sequential dummy My
Number whose check digit was computed only so the validator
accepts it) — no real person's data was used.

- Scrubbing a fictional log masked 8 items and printed the
  counts to stderr: an email became `[EMAIL]`, an IPv4
  address `[IP]`, mobile and landline numbers `[PHONE-JP]`,
  the valid dummy My Number `[MYNUMBER]`, a hyphenated test
  card `[CARD]`, a `〒900-0000` postal code `[POSTAL-JP]`,
  and in a URL only the `access_token` value was masked
  while `&lang=ja` stayed visible.
- The number `123456789012`, which has a bad My Number check
  digit, was left exactly as-is — checksum failures are not
  treated as PII.
- `--check` on the same log listed `line N: TYPE` findings
  (no values) and exited 1; on a clean file it printed
  `no PII found` and exited 0. A nonexistent file exited 2.
- `--in-place` rewrote the file scrubbed and kept the
  original at `<file>.sao-luu`.
- `--json` printed the counts per type plus the scrubbed
  text, with no original values anywhere in the report.
- Library calls verified: `scrubText('mail … card …')`
  returned the masked text with `counts` and `total`, and
  `scan('call 090-1234-5678')` returned one finding
  `{type, label, start, end, line}` — positions only, no
  value.

## Library use

```js
import { scrubText, scan } from './src/scrub.js';

const { text, counts, total } = scrubText(rawLog);
const findings = scan(rawLog); // [{ type, label, start, end, line }] — no values
```

## Limitations

Honest list:

- **No name or free-form address detection.** Japanese
  personal names and street addresses written without a 〒
  mark or postal code are not recognised.
- Bare postal codes need an address cue on the same line; a
  lone `900-0000` in a non-address line is left alone on
  purpose.
- Plain 10-digit numbers starting with `0` are treated as
  Japanese landline numbers; a 10-digit order/reference
  number starting with `0` will be masked too.
- IPv6 detection covers full and `::`-compressed forms;
  IPv4-mapped forms like `::ffff:192.168.0.1` are only
  partially masked (the IPv4 part is caught).
- Pattern-based tools miss things. Review the output before
  sharing anything truly sensitive; scrub-forge is a first
  pass, not a guarantee.
