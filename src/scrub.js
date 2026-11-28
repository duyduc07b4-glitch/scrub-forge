// scrub-forge core: detect personally identifiable information (PII) in
// text and replace it with type labels such as [EMAIL] or [MYNUMBER].
//
// Design rules:
// - Numbers that carry a checksum (My Number, payment cards) are only
//   treated as PII when the checksum validates. A random digit string
//   that fails the check digit / Luhn test is left untouched.
// - Detectors run in a fixed priority order; overlapping matches are
//   resolved in favour of the earlier detector, then the earlier span.
// - Findings never carry the original value into reports: a finding is
//   { type, label, start, end, line } only.

/** My Number check digit (official algorithm, Individual Number Act). */
export function myNumberCheckDigit(base11) {
  // Weights for the 11 base digits, left to right.
  const weights = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 11; i++) sum += Number(base11[i]) * weights[i];
  const rest = sum % 11;
  return rest <= 1 ? 0 : 11 - rest;
}

export function isValidMyNumber(digits12) {
  if (!/^\d{12}$/.test(digits12)) return false;
  return myNumberCheckDigit(digits12.slice(0, 11)) === Number(digits12[11]);
}

/** Luhn checksum for payment card numbers. */
export function luhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

const SECRET_PARAM =
  /^(token|access_token|refresh_token|api[-_]?key|apikey|key|secret|client_secret|password|passwd|pwd|auth|authorization|session|sessionid|sid|signature|sig)$/i;

/**
 * Find secret query parameters inside a URL string.
 * Returns spans (relative to the URL start) of the VALUES to mask.
 */
function urlSecretSpans(url) {
  const spans = [];
  const q = url.indexOf('?');
  if (q === -1) return spans;
  const hash = url.indexOf('#', q);
  const query = url.slice(q + 1, hash === -1 ? url.length : hash);
  let offset = q + 1;
  for (const pair of query.split('&')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const value = pair.slice(eq + 1);
      if (value.length > 0) {
        let name = pair.slice(0, eq);
        try {
          name = decodeURIComponent(name);
        } catch {
          /* keep the raw name */
        }
        if (SECRET_PARAM.test(name)) {
          spans.push({ start: offset + eq + 1, end: offset + pair.length });
        }
      }
    }
    offset += pair.length + 1;
  }
  return spans;
}

function isValidIpv4(s) {
  const parts = s.split('.');
  return (
    parts.length === 4 &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  );
}

const ADDRESS_CONTEXT =
  /(住所|郵便番号|〒|都|道|府|県|市|区|町|村)/;

// Each detector: { type, label, find(text) -> [{start, end, replacement?}] }
const DETECTORS = [
  {
    type: 'URL_SECRET',
    label: '[SECRET]',
    find(text) {
      const out = [];
      const re = /https?:\/\/[^\s<>"'`)\]]+/g;
      let m;
      while ((m = re.exec(text)) !== null) {
        for (const s of urlSecretSpans(m[0])) {
          out.push({
            start: m.index + s.start,
            end: m.index + s.end,
            replacement: '[SECRET]',
          });
        }
      }
      return out;
    },
  },
  {
    type: 'EMAIL',
    label: '[EMAIL]',
    find(text) {
      const out = [];
      const re = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
      let m;
      while ((m = re.exec(text)) !== null) out.push({ start: m.index, end: m.index + m[0].length });
      return out;
    },
  },
  {
    type: 'MYNUMBER',
    label: '[MYNUMBER]',
    find(text) {
      const out = [];
      // 12 digits, plain or grouped 4-4-4 with spaces / hyphens.
      const re = /(?<!\d)(?:\d{12}|\d{4}[ -]\d{4}[ -]\d{4})(?!\d)/g;
      let m;
      while ((m = re.exec(text)) !== null) {
        const digits = m[0].replace(/[ -]/g, '');
        if (isValidMyNumber(digits)) out.push({ start: m.index, end: m.index + m[0].length });
      }
      return out;
    },
  },
  {
    type: 'CARD',
    label: '[CARD]',
    find(text) {
      const out = [];
      // 13-19 digits, plain or grouped with spaces / hyphens.
      const re = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
      let m;
      while ((m = re.exec(text)) !== null) {
        const digits = m[0].replace(/[ -]/g, '');
        if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
          out.push({ start: m.index, end: m.index + m[0].length });
        }
      }
      return out;
    },
  },
  {
    type: 'PHONE_JP',
    label: '[PHONE-JP]',
    find(text) {
      const out = [];
      const patterns = [
        // Mobile: 070 / 080 / 090, hyphenated or plain.
        /(?<!\d)0[789]0-\d{4}-\d{4}(?!\d)/g,
        /(?<!\d)0[789]0\d{8}(?!\d)/g,
        // Landline / toll-free: 0 + area code, hyphenated (10 digits total).
        /(?<!\d)0\d{1,4}-\d{1,4}-\d{4}(?!\d)/g,
        // Landline plain: 10 digits starting with 0 (not mobile, handled above).
        /(?<!\d)0\d{9}(?!\d)/g,
      ];
      for (const re of patterns) {
        let m;
        while ((m = re.exec(text)) !== null) {
          const digits = m[0].replace(/-/g, '');
          if (digits.length === 10 || digits.length === 11) {
            out.push({ start: m.index, end: m.index + m[0].length });
          }
        }
      }
      return out;
    },
  },
  {
    type: 'POSTAL_JP',
    label: '[POSTAL-JP]',
    find(text) {
      const out = [];
      // With the 〒 mark: always a postal code.
      const marked = /〒\s*\d{3}-\d{4}/g;
      let m;
      while ((m = marked.exec(text)) !== null) {
        out.push({ start: m.index, end: m.index + m[0].length });
      }
      // Bare NNN-NNNN: only when the same line carries an address cue
      // (住所, a prefecture suffix 都道府県, a 市区町村 character, ...).
      const bare = /(?<!\d)\d{3}-\d{4}(?!\d)/g;
      while ((m = bare.exec(text)) !== null) {
        const lineStart = text.lastIndexOf('\n', m.index) + 1;
        const nl = text.indexOf('\n', m.index);
        const line = text.slice(lineStart, nl === -1 ? text.length : nl);
        if (ADDRESS_CONTEXT.test(line)) {
          out.push({ start: m.index, end: m.index + m[0].length });
        }
      }
      return out;
    },
  },
  {
    type: 'IP',
    label: '[IP]',
    find(text) {
      const out = [];
      const v4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g;
      let m;
      while ((m = v4.exec(text)) !== null) {
        if (isValidIpv4(m[0])) out.push({ start: m.index, end: m.index + m[0].length });
      }
      // IPv6: full form needs at least 4 groups (3+ colons) so a clock
      // time like 12:30:45 is not mistaken for an address; compressed
      // forms must contain "::".
      const v6 =
        /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])|(?<![0-9A-Fa-f:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?(?![0-9A-Fa-f:])|(?<![0-9A-Fa-f:])::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?(?![0-9A-Fa-f:])/g;
      while ((m = v6.exec(text)) !== null) {
        if (m[0].includes(':')) out.push({ start: m.index, end: m.index + m[0].length });
      }
      return out;
    },
  },
];

export const TYPES = DETECTORS.map((d) => d.type);

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === '\n') line++;
  return line;
}

/**
 * Scan text and return findings sorted by position:
 * [{ type, label, start, end, line }] — never the original value.
 */
export function scan(text) {
  const claimed = [];
  const findings = [];
  for (const det of DETECTORS) {
    for (const hit of det.find(text)) {
      const overlaps = claimed.some((c) => hit.start < c.end && hit.end > c.start);
      if (overlaps) continue;
      claimed.push({ start: hit.start, end: hit.end });
      findings.push({
        type: det.type,
        label: det.label,
        start: hit.start,
        end: hit.end,
        line: lineOf(text, hit.start),
        replacement: hit.replacement,
      });
    }
  }
  findings.sort((a, b) => a.start - b.start);
  return findings;
}

/** Replace every finding with its label; return { text, counts, total }. */
export function scrubText(text) {
  const findings = scan(text);
  let out = '';
  let last = 0;
  const counts = {};
  for (const f of findings) {
    out += text.slice(last, f.start) + (f.replacement ?? f.label);
    last = f.end;
    counts[f.type] = (counts[f.type] ?? 0) + 1;
  }
  out += text.slice(last);
  return { text: out, counts, total: findings.length, findings };
}
