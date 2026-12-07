import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { requireTelegramAuth } from '../src/express.js';

const TEST_TOKEN = '123456:TEST-TOKEN-NOT-REAL';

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

function freshInitData(): string {
  return signInitData({
    auth_date: String(Math.floor(Date.now() / 1000)),
    user: JSON.stringify({ id: 777, username: 'tester' }),
  });
}

function fakeExchange(headers: Record<string, string>) {
  const state: { status?: number; body?: unknown; nextCalled: boolean } = {
    nextCalled: false,
  };
  const req = {
    header: (name: string) => headers[name.toLowerCase()],
    telegramUser: undefined as unknown,
    telegramInitData: undefined as unknown,
  };
  const res = {
    status(code: number) {
      state.status = code;
      return this;
    },
    json(body: unknown) {
      state.body = body;
      return this;
    },
  };
  const next = () => {
    state.nextCalled = true;
  };
  return { req, res, next, state };
}

test('401 without the initData header', () => {
  const { req, res, next, state } = fakeExchange({});
  requireTelegramAuth(TEST_TOKEN)(req as never, res as never, next);
  assert.equal(state.status, 401);
  assert.deepEqual(state.body, { error: 'missing_init_data' });
  assert.equal(state.nextCalled, false);
});

test('401 for a forged header (client-claimed identity)', () => {
  const forged = new URLSearchParams({
    auth_date: String(Math.floor(Date.now() / 1000)),
    user: JSON.stringify({ id: 1 }),
    hash: 'deadbeef',
  }).toString();
  const { req, res, next, state } = fakeExchange({ 'x-telegram-init-data': forged });
  requireTelegramAuth(TEST_TOKEN)(req as never, res as never, next);
  assert.equal(state.status, 401);
  assert.deepEqual(state.body, { error: 'invalid_init_data', reason: 'hash_mismatch' });
  assert.equal(state.nextCalled, false);
});

test('passes and attaches the user for valid initData', () => {
  const { req, res, next, state } = fakeExchange({
    'x-telegram-init-data': freshInitData(),
  });
  requireTelegramAuth(TEST_TOKEN)(req as never, res as never, next);
  assert.equal(state.nextCalled, true);
  assert.equal((req.telegramUser as { id: number }).id, 777);
  assert.equal((req.telegramInitData as { user?: { id: number } }).user?.id, 777);
});

test('401 when valid initData carries no user', () => {
  const noUser = signInitData({
    auth_date: String(Math.floor(Date.now() / 1000)),
    query_id: 'AAE',
  });
  const { req, res, next, state } = fakeExchange({ 'x-telegram-init-data': noUser });
  requireTelegramAuth(TEST_TOKEN)(req as never, res as never, next);
  assert.equal(state.status, 401);
  assert.deepEqual(state.body, { error: 'missing_user' });
});

test('503 without a bot token — fail closed, no dev backdoor', () => {
  const { req, res, next, state } = fakeExchange({
    'x-telegram-init-data': freshInitData(),
  });
  requireTelegramAuth(undefined)(req as never, res as never, next);
  assert.equal(state.status, 503);
  assert.deepEqual(state.body, { error: 'auth_not_configured' });
  assert.equal(state.nextCalled, false);
});

test('honors a custom header name', () => {
  const { req, res, next, state } = fakeExchange({
    'x-tg-init-data': freshInitData(),
  });
  requireTelegramAuth(TEST_TOKEN, { headerName: 'x-tg-init-data' })(
    req as never,
    res as never,
    next,
  );
  assert.equal(state.nextCalled, true);
});
