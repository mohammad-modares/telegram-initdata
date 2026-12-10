# telegram-initdata

Server-side validation of [Telegram Mini App](https://core.telegram.org/bots/webapps) `initData` for Node.js — HMAC-SHA256 signature check with a timing-safe comparison, an `auth_date` freshness window, typed user extraction, and an Express middleware. **Zero runtime dependencies** (only `node:crypto`). TypeScript types included.

Extracted from production Mini Apps: a Persian Mini App marketplace with real Telegram Stars/TON payments, a 5-language daily word game, and an 8-language group admin toolkit.

## Why

In a Telegram Mini App, the only trustworthy identity is the user inside `initData` whose HMAC signature validates against your bot token. Anything else the client sends — a `userId` in the body, `initDataUnsafe`, a custom header — is attacker-controlled. This package implements Telegram's official validation algorithm so you don't have to hand-roll it:

```
secret = HMAC_SHA256(key = "WebAppData", message = botToken)
hash   = HMAC_SHA256(key = secret, message = dataCheckString)
```

where `dataCheckString` is every field except `hash`, sorted alphabetically and joined as `key=value` lines. On top of the signature check it enforces freshness: `auth_date` must not be older than 24 hours (configurable) or more than 5 minutes in the future.

## Install

```bash
npm install telegram-initdata
```

Requires Node.js ≥ 18. ESM only.

## Quick start

Your Mini App client reads the signed string from `Telegram.WebApp.initData` and sends it to your API (commonly in an `x-telegram-init-data` header). The server validates it:

```ts
import { validateInitData } from 'telegram-initdata';

const result = validateInitData(initDataFromClient, process.env.BOT_TOKEN!);

if (!result.valid) {
  // result.reason: 'hash_mismatch' | 'expired' | 'future_auth_date' | ...
  return res.status(401).json({ error: 'invalid_init_data', reason: result.reason });
}

const userId = result.data.user?.id; // trustworthy — signed by Telegram
```

### Express

```ts
import express from 'express';
import { requireTelegramAuth } from 'telegram-initdata/express';

const app = express();

app.get('/api/me', requireTelegramAuth(process.env.BOT_TOKEN), (req, res) => {
  res.json({ user: req.telegramUser });
});
```

The middleware reads the `x-telegram-init-data` header (configurable), and:

| Situation | Response |
|---|---|
| No bot token configured | `503 { error: 'auth_not_configured' }` |
| Header missing | `401 { error: 'missing_init_data' }` |
| Bad signature / stale `auth_date` | `401 { error: 'invalid_init_data', reason }` |
| Valid, but no `user` field | `401 { error: 'missing_user' }` |
| Valid | sets `req.telegramUser` + `req.telegramInitData`, calls `next()` |

It fails closed: without a bot token there is no dev backdoor that trusts the client.

## Examples

- [`examples/node-http.ts`](./examples/node-http.ts) — a complete, dependency-free Node.js `http` server: `GET /api/me` validates the `x-telegram-init-data` header (1-hour freshness window), returns the signed user on success, and a machine-readable `reason` on failure. Run it with `BOT_TOKEN=<your-bot-token> npx tsx examples/node-http.ts`.

## API

### `validateInitData(initData, botToken, options?)`

Returns `{ valid: true, data }` or `{ valid: false, reason }`.

Options:

- `maxAgeSeconds` — maximum accepted age of `auth_date`. Default `86400` (24h).
- `futureSkewSeconds` — allowed future clock skew. Default `300` (5m).
- `nowSeconds` — override "now" (Unix seconds), mainly for tests.

`data` is a typed `InitData`:

```ts
interface InitData {
  authDate: number;
  queryId?: string;
  user?: TelegramUser;      // { id, firstName?, lastName?, username?, languageCode?, isPremium?, allowsWriteToPm?, photoUrl? }
  chatType?: string;
  chatInstance?: string;
  startParam?: string;
  canSendAfter?: number;
  hash: string;
  raw: Record<string, string>; // every field as received
}
```

Failure reasons: `no_bot_token`, `empty_init_data`, `missing_hash`, `hash_mismatch`, `missing_auth_date`, `expired`, `future_auth_date`.

### `parseInitData(initData)`

Parses into the same typed shape **without** validating the signature. For diagnostics and tests only — never authenticate with it.

### `requireTelegramAuth(botToken, options?)` — from `telegram-initdata/express`

Express middleware as shown above. Extra option: `headerName` (default `'x-telegram-init-data'`). `express` is an optional peer dependency; the middleware only imports its types.

## Security notes

- **Never trust `initDataUnsafe`.** It is parsed client-side and can be forged. Send the raw `Telegram.WebApp.initData` string and validate it here.
- **Keep the bot token server-side.** Load it from an environment variable; never ship it to the client or commit it.
- **Freshness matters.** A captured initData string is a bearer credential until it expires — the 24h default window bounds replay. Tighten `maxAgeSeconds` for sensitive actions.
- **Compare in constant time.** This package uses `crypto.timingSafeEqual`; keep it that way if you fork.
- **Don't log initData.** It contains user data and a reusable signature. Log the failure `reason` instead.

## Development

```bash
npm install
npm run typecheck
npm test
npm run build
```

Tests use a synthetic bot token and self-signed fixtures.

## License

[MIT](./LICENSE)
