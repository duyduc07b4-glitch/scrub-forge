# scrub-forge

Mask personally identifiable information (PII) in text files and logs
**before you share them** — with a support ticket, an LLM, a public issue,
or anyone who does not need to see the raw values.

Zero dependencies. Node.js ≥ 18.

```console
$ scrub-forge app.log
[2026-11-28 10:15:32] INFO login ok user=[EMAIL] from [IP]
customer: 田中太郎 tel [PHONE-JP] / office [PHONE-JP]
mynumber: [MYNUMBER] (suspicious: 123456789012 — bad check digit, left as-is)
card: [CARD]
```

Reports (counts, `--check` listings, JSON metadata) contain only types,
counts and line numbers — **never the original values**.

## Install

```console
$ npm install -g scrub-forge
# or run the CLI straight from a clone:
$ node src/cli.js <file>
```

## Usage

```console
$ scrub-forge <file>              # scrubbed text to stdout, stats to stderr
$ scrub-forge - < app.log         # read from stdin
$ scrub-forge --check <file>      # list findings only; exit 1 if any PII (CI gate)
$ scrub-forge --in-place <file>   # rewrite in place; original kept at <file>.sao-luu
$ scrub-forge --json <file>       # machine-readable output
```

Exit codes: `0` ok / no PII in `--check` mode · `1` PII found in
`--check` mode · `2` usage or file error.

### As a CI gate

```console
$ scrub-forge --check logs-to-share.txt || echo "PII found — do not upload"
```

### As a library

```js
import { scrubText, scan } from 'scrub-forge';

const { text, counts, total } = scrubText(rawLog);
const findings = scan(rawLog); // [{ type, label, start, end, line }] — no values
```

## What it detects

> **Test data:** every My Number, card number, phone number and address
> shown in this README and in the test suite is a fabricated test value
> (e.g. the sequential dummy `123456789018`, whose check digit was
> computed only so the validator accepts it, and the well-known test
> card `4242424242424242`). None of them is a real person's data.

| Type         | Label        | Examples                                             | Validation |
|--------------|--------------|------------------------------------------------------|------------|
| Email        | `[EMAIL]`    | `taro@example.co.jp`                                | pattern    |
| My Number    | `[MYNUMBER]` | `123456789018`, `1234-5678-9018`                     | **official check digit** |
| Payment card | `[CARD]`     | `4242424242424242`, `4242-4242-4242-4242`            | **Luhn**   |
| Phone (JP)   | `[PHONE-JP]` | `090-1234-5678`, `08012345678`, `03-1234-5678`, `0312345678` | pattern |
| Postal (JP)  | `[POSTAL-JP]`| `〒900-0000`; bare `900-0000` only on a line with an address cue （住所・都道府県・市区町村…) | pattern + context |
| IP address   | `[IP]`       | `192.168.0.1`, `2001:db8::1`, `::1`                  | IPv4 octets ≤ 255 |
| URL secret   | `[SECRET]`   | `https://…?access_token=…` — only the **value** of secret-looking parameters (`token`, `api_key`, `secret`, `password`, `session`, …) is masked; other parameters stay | pattern |

**Checksum rule:** a digit string that *looks* like a My Number or a
card but fails its check digit / Luhn test is **not** treated as PII and
is left untouched. This keeps order numbers, references and timestamps
from being shredded by false positives.

## Limitations (honest list)

- **No name or free-form address detection.** Japanese personal names
  （田中太郎） and street addresses written without a 〒 mark or postal code
  are not recognised — there is no dictionary or NLP behind the patterns.
- Bare postal codes need an address cue on the same line; a lone
  `900-0000` in a non-address line is left alone on purpose.
- Plain 10-digit numbers starting with `0` are treated as Japanese
  landline numbers; a 10-digit order/reference number starting with `0`
  will be masked too.
- IPv6 detection covers full and `::`-compressed forms; IPv4-mapped
  forms like `::ffff:192.168.0.1` are only partially masked (the IPv4
  part is caught).
- Pattern-based tools miss things. Review the output before sharing
  anything truly sensitive; scrub-forge is a first pass, not a guarantee.

## Development

```console
$ npm test   # node --test, 30 tests
```

## License

MIT © Nguyen Duy Duc
