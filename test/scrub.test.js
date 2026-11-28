import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  scrubText,
  scan,
  isValidMyNumber,
  myNumberCheckDigit,
  luhnValid,
} from '../src/scrub.js';

// --- checksum helpers -------------------------------------------------

test('myNumberCheckDigit follows the official algorithm', () => {
  // Base 12345678901 -> check digit 8 (computed from the published formula).
  assert.equal(myNumberCheckDigit('12345678901'), 8);
  assert.equal(isValidMyNumber('123456789018'), true);
});

test('My Number with a wrong check digit is rejected', () => {
  assert.equal(isValidMyNumber('123456789012'), false);
  assert.equal(isValidMyNumber('12345678901'), false); // too short
});

test('luhnValid accepts a valid card and rejects a mutated one', () => {
  assert.equal(luhnValid('4242424242424242'), true);
  assert.equal(luhnValid('4242424242424241'), false);
  assert.equal(luhnValid('123456789012'), false); // too short for a card
});

// --- email ------------------------------------------------------------

test('email addresses are masked', () => {
  const { text, counts } = scrubText('contact: tanaka.taro+dev@example.co.jp please');
  assert.equal(text, 'contact: [EMAIL] please');
  assert.deepEqual(counts, { EMAIL: 1 });
});

// --- My Number --------------------------------------------------------

test('valid My Number is masked, plain and grouped', () => {
  assert.equal(scrubText('num 123456789018 end').text, 'num [MYNUMBER] end');
  assert.equal(scrubText('num 1234-5678-9018 end').text, 'num [MYNUMBER] end');
  assert.equal(scrubText('num 1234 5678 9018 end').text, 'num [MYNUMBER] end');
});

test('12-digit string with a bad check digit is left untouched', () => {
  const s = 'order ref 123456789012 shipped';
  const { text, total } = scrubText(s);
  assert.equal(text, s);
  assert.equal(total, 0);
});

// --- cards ------------------------------------------------------------

test('Luhn-valid cards are masked, plain and grouped', () => {
  assert.equal(scrubText('card 4242424242424242 ok').text, 'card [CARD] ok');
  assert.equal(scrubText('card 4242-4242-4242-4242 ok').text, 'card [CARD] ok');
  assert.equal(scrubText('card 4242 4242 4242 4242 ok').text, 'card [CARD] ok');
});

test('card-shaped string failing Luhn is left untouched', () => {
  const s = 'card 4242-4242-4242-4241 ok';
  assert.equal(scrubText(s).text, s);
});

// --- Japanese phones ----------------------------------------------------

test('mobile numbers: hyphenated and plain', () => {
  assert.equal(scrubText('tel 090-1234-5678').text, 'tel [PHONE-JP]');
  assert.equal(scrubText('tel 080-1234-5678').text, 'tel [PHONE-JP]');
  assert.equal(scrubText('tel 07012345678').text, 'tel [PHONE-JP]');
});

test('landline numbers: hyphenated and plain', () => {
  assert.equal(scrubText('tel 03-1234-5678').text, 'tel [PHONE-JP]');
  assert.equal(scrubText('tel 098-123-4567').text, 'tel [PHONE-JP]');
  assert.equal(scrubText('tel 0312345678').text, 'tel [PHONE-JP]');
});

// --- postal codes -------------------------------------------------------

test('postal code with 〒 mark is masked', () => {
  assert.equal(scrubText('〒900-0000 那覇市').text, '[POSTAL-JP] 那覇市');
});

test('bare postal code is masked only with an address cue on the line', () => {
  assert.equal(
    scrubText('住所: 900-0000 沖縄県那覇市安里').text,
    '住所: [POSTAL-JP] 沖縄県那覇市安里',
  );
  const noCue = 'version 900-0000 released';
  assert.equal(scrubText(noCue).text, noCue);
});

// --- IPs ----------------------------------------------------------------

test('IPv4 is masked; invalid IPv4 is not', () => {
  assert.equal(scrubText('from 192.168.0.1 port').text, 'from [IP] port');
  assert.equal(scrubText('from 10.0.0.255 port').text, 'from [IP] port');
  const bad = 'from 999.1.1.1 port';
  assert.equal(scrubText(bad).text, bad);
});

test('IPv6 full and compressed forms are masked; clock times are not', () => {
  assert.equal(
    scrubText('addr 2001:db8:85a3:0:0:8a2e:370:7334 end').text,
    'addr [IP] end',
  );
  assert.equal(scrubText('addr 2001:db8::1 end').text, 'addr [IP] end');
  assert.equal(scrubText('addr ::1 end').text, 'addr [IP] end');
  const time = 'at 12:30:45 sharp';
  assert.equal(scrubText(time).text, time);
});

// --- URL secrets ----------------------------------------------------------

test('secret URL query values are masked, other params kept', () => {
  const { text, counts } = scrubText(
    'open https://example.com/cb?token=abc123xyz&next=/home&page=2 now',
  );
  assert.equal(
    text,
    'open https://example.com/cb?token=[SECRET]&next=/home&page=2 now',
  );
  assert.deepEqual(counts, { URL_SECRET: 1 });
});

test('api_key / secret / access_token params are masked too', () => {
  const { text, total } = scrubText(
    'https://a.jp/x?api_key=K1&secret=S2&access_token=T3&lang=ja',
  );
  assert.equal(
    text,
    'https://a.jp/x?api_key=[SECRET]&secret=[SECRET]&access_token=[SECRET]&lang=ja',
  );
  assert.equal(total, 3);
});

test('URL without secret params is untouched', () => {
  const s = 'see https://example.com/docs?page=2&lang=ja';
  assert.equal(scrubText(s).text, s);
});

// --- whole-text behaviour -------------------------------------------------

test('text without PII is returned byte-identical', () => {
  const s = 'ただの文章です。PII はありません。\nLine two, nothing here.\n';
  const { text, total } = scrubText(s);
  assert.equal(text, s);
  assert.equal(total, 0);
});

test('mixed text: every type masked once, counts add up', () => {
  const s = [
    'mail a@b.co.jp',
    'tel 090-1111-2222',
    'mn 123456789018',
    'card 4242424242424242',
    'ip 8.8.8.8',
  ].join('\n');
  const { text, counts, total } = scrubText(s);
  assert.equal(total, 5);
  assert.deepEqual(counts, { EMAIL: 1, PHONE_JP: 1, MYNUMBER: 1, CARD: 1, IP: 1 });
  assert.ok(!text.includes('a@b.co.jp'));
  assert.ok(!text.includes('090-1111-2222'));
  assert.ok(!text.includes('123456789018'));
  assert.ok(!text.includes('4242424242424242'));
  assert.ok(!text.includes('8.8.8.8'));
});

test('scan reports line numbers and never the original value', () => {
  const findings = scan('first line\nmail a@b.co.jp here\nthird 090-1111-2222');
  assert.equal(findings.length, 2);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].type, 'EMAIL');
  assert.equal(findings[1].line, 3);
  for (const f of findings) {
    assert.ok(!('value' in f));
    assert.ok(!JSON.stringify(f).includes('a@b.co.jp'));
    assert.ok(!JSON.stringify(f).includes('090-1111-2222'));
  }
});
