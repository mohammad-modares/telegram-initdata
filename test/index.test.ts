/**
 * Tests use a synthetic bot token and self-signed initData fixtures —
 * never real tokens.
 */
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { parseInitData, validateInitData } from '../src/index.js';

const TEST_TOKEN = '123456:TEST-TOKEN-NOT-REAL';
const NOW = 1_800_000_000;

function signInitData(fields: Record<string, string>, token = TEST_TOKEN): string {
  const pairs = Object.entries(fields)
    .map(([k, v]) => `${k}=${v}`)
    .sort();
  const secret = createHmac('sha256', 'WebAppData').update(token).digest();
  const hash = createHmac('sha256', secret).update(pairs.join('\n')).digest('hex');
  const params = new URLSearchParams(fields);
  params.set('hash', hash);
  return params.toString();
}

function validInitData(authDate = NOW): string {
  return signInitData({
    auth_date: String(authDate),
    query_id: 'AAEtest',
    user: JSON.stringify({
      id: 424242,
      first_name: 'Test',
      last_name: 'User',
      username: 'tester',
      language_code: 'fa',
      is_premium: true,
      allows_write_to_pm: true,
      photo_url: 'https://t.me/i/userpic/320/test.jpg',
    }),
  });
}

test('accepts correctly signed initData and extracts typed fields', () => {
  const result = validateInitData(validInitData(), TEST_TOKEN, { nowSeconds: NOW });
  assert.equal(result.valid, true);
  if (!result.valid) return;
  assert.equal(result.data.authDate, NOW);
  assert.equal(result.data.queryId, 'AAEtest');
  assert.equal(result.data.user?.id, 424242);
  assert.equal(result.data.user?.firstName, 'Test');
  assert.equal(result.data.user?.lastName, 'User');
  assert.equal(result.data.user?.username, 'tester');
  assert.equal(result.data.user?.languageCode, 'fa');
  assert.equal(result.data.user?.isPremium, true);
  assert.equal(result.data.user?.allowsWriteToPm, true);
  assert.equal(result.data.raw.query_id, 'AAEtest');
});

test('rejects a tampered user id (hash mismatch)', () => {
  const tampered = validInitData().replace('424242', '999999');
  const result = validateInitData(tampered, TEST_TOKEN, { nowSeconds: NOW });
  assert.deepEqual(result, { valid: false, reason: 'hash_mismatch' });
});

test('rejects initData signed with a different token', () => {
  const foreign = signInitData(
    { auth_date: String(NOW), user: JSON.stringify({ id: 1 }) },
    '999999:OTHER-TOKEN',
  );
  const result = validateInitData(foreign, TEST_TOKEN, { nowSeconds: NOW });
  assert.deepEqual(result, { valid: false, reason: 'hash_mismatch' });
});

test('rejects expired initData (older than 24h by default)', () => {
  const result = validateInitData(validInitData(NOW - 25 * 3600), TEST_TOKEN, {
    nowSeconds: NOW,
  });
  assert.deepEqual(result, { valid: false, reason: 'expired' });
});

test('honors a custom maxAgeSeconds window', () => {
  const oneHourOld = validInitData(NOW - 3600);
  const strict = validateInitData(oneHourOld, TEST_TOKEN, {
    nowSeconds: NOW,
    maxAgeSeconds: 60,
  });
  assert.deepEqual(strict, { valid: false, reason: 'expired' });
  const relaxed = validateInitData(oneHourOld, TEST_TOKEN, {
    nowSeconds: NOW,
    maxAgeSeconds: 7200,
  });
  assert.equal(relaxed.valid, true);
});

test('rejects initData dated too far in the future, allows small skew', () => {
  const future = validateInitData(validInitData(NOW + 3600), TEST_TOKEN, {
    nowSeconds: NOW,
  });
  assert.deepEqual(future, { valid: false, reason: 'future_auth_date' });
  const skewed = validateInitData(validInitData(NOW + 120), TEST_TOKEN, {
    nowSeconds: NOW,
  });
  assert.equal(skewed.valid, true);
});

test('rejects missing hash, empty input and missing token', () => {
  assert.deepEqual(validateInitData('auth_date=1', TEST_TOKEN, { nowSeconds: NOW }), {
    valid: false,
    reason: 'missing_hash',
  });
  assert.deepEqual(validateInitData('', TEST_TOKEN, { nowSeconds: NOW }), {
    valid: false,
    reason: 'empty_init_data',
  });
  assert.deepEqual(validateInitData(validInitData(), '', { nowSeconds: NOW }), {
    valid: false,
    reason: 'no_bot_token',
  });
});

test('accepts valid initData without a user field (user is optional)', () => {
  const noUser = signInitData({ auth_date: String(NOW), query_id: 'AAE' });
  const result = validateInitData(noUser, TEST_TOKEN, { nowSeconds: NOW });
  assert.equal(result.valid, true);
  if (result.valid) assert.equal(result.data.user, undefined);
});

test('parseInitData extracts fields without validating', () => {
  const parsed = parseInitData(validInitData());
  assert.equal(parsed?.user?.id, 424242);
  assert.equal(parsed?.authDate, NOW);
  assert.equal(parseInitData(''), undefined);
  assert.equal(parseInitData('user=%7B%7D'), undefined);
});
