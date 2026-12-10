/**
 * Minimal, dependency-free example: authenticate Telegram Mini App
 * requests with a plain Node.js `http` server.
 *
 * The Mini App client sends the raw signed string from
 * `Telegram.WebApp.initData` in the `x-telegram-init-data` header.
 * Only the user inside initData whose HMAC signature validates
 * against your bot token is trusted — never a user id from the
 * request body, query string, or `initDataUnsafe`.
 *
 * Run it (from the repo root, after `npm install`):
 *
 *   BOT_TOKEN=<your-bot-token> npx tsx examples/node-http.ts
 *
 * Then, from your Mini App (or any HTTP client):
 *
 *   curl -H "x-telegram-init-data: <initData from Telegram.WebApp>" \
 *     http://localhost:3000/api/me
 *
 * In a real app, import from the published package instead:
 * `import { validateInitData } from 'telegram-initdata';`
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { validateInitData } from '../src/index.js';

const botToken = process.env.BOT_TOKEN;
const port = Number(process.env.PORT ?? 3000);

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function handleMe(req: IncomingMessage, res: ServerResponse): void {
  // Fail closed: without a bot token there is no safe way to trust
  // the client, so never fall back to a dev backdoor.
  if (!botToken) {
    sendJson(res, 503, { error: 'auth_not_configured' });
    return;
  }

  const initData = req.headers['x-telegram-init-data'];
  if (typeof initData !== 'string' || initData.length === 0) {
    sendJson(res, 401, { error: 'missing_init_data' });
    return;
  }

  // Tighten the freshness window for sensitive actions: a captured
  // initData string is a bearer credential until it expires.
  const result = validateInitData(initData, botToken, { maxAgeSeconds: 3600 });
  if (!result.valid) {
    // Log/return the machine-readable reason — never log initData
    // itself, it contains user data and a reusable signature.
    sendJson(res, 401, { error: 'invalid_init_data', reason: result.reason });
    return;
  }

  if (!result.data.user) {
    sendJson(res, 401, { error: 'missing_user' });
    return;
  }

  // result.data.user.id is trustworthy: Telegram signed it.
  sendJson(res, 200, { user: result.data.user, authDate: result.data.authDate });
}

const server = createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    sendJson(res, 200, { ok: true });
    return;
  }
  if (req.method === 'GET' && req.url === '/api/me') {
    handleMe(req, res);
    return;
  }
  sendJson(res, 404, { error: 'not_found' });
});

server.listen(port, () => {
  console.log(`Listening on http://localhost:${port} — try GET /api/me`);
  if (!botToken) {
    console.log('BOT_TOKEN is not set: /api/me will return 503 auth_not_configured');
  }
});
