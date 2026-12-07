/**
 * Express middleware for Telegram Mini App authentication.
 *
 * Usage:
 *   import { requireTelegramAuth } from 'telegram-initdata/express';
 *   app.get('/api/me', requireTelegramAuth(process.env.BOT_TOKEN), handler);
 *
 * The Mini App client sends the signed string from
 * `Telegram.WebApp.initData` in the `x-telegram-init-data` header.
 * On success the middleware sets `req.telegramUser` (and
 * `req.telegramInitData`) and calls `next()`.
 *
 * Failure behavior (fail closed, no dev backdoors):
 * - no bot token configured  -> 503 { error: 'auth_not_configured' }
 * - header missing           -> 401 { error: 'missing_init_data' }
 * - signature/freshness bad  -> 401 { error: 'invalid_init_data', reason }
 * - valid but no user field  -> 401 { error: 'missing_user' }
 *
 * `express` is an optional peer dependency; this module only imports
 * its types, so the core package stays dependency-free.
 */
import type { NextFunction, Request, Response } from 'express';
import {
  validateInitData,
  type InitData,
  type TelegramUser,
  type ValidateInitDataOptions,
} from './index.js';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Set by requireTelegramAuth after successful validation. */
      telegramUser?: TelegramUser;
      /** The full validated initData, set alongside telegramUser. */
      telegramInitData?: InitData;
    }
  }
}

export interface RequireTelegramAuthOptions extends ValidateInitDataOptions {
  /**
   * Header the client sends initData in. Default: 'x-telegram-init-data'.
   */
  headerName?: string;
}

/**
 * Returns Express middleware requiring a valid Telegram initData header.
 *
 * @param botToken Your bot token (from the environment — never hardcode
 *   or commit it). Pass `undefined`/empty to get the 503
 *   `auth_not_configured` behavior in demo environments.
 */
export function requireTelegramAuth(
  botToken: string | undefined,
  options: RequireTelegramAuthOptions = {},
) {
  const headerName = (options.headerName ?? 'x-telegram-init-data').toLowerCase();
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!botToken) {
      res.status(503).json({ error: 'auth_not_configured' });
      return;
    }
    const initData = req.header(headerName) ?? '';
    if (!initData) {
      res.status(401).json({ error: 'missing_init_data' });
      return;
    }
    const validation = validateInitData(initData, botToken, options);
    if (!validation.valid) {
      res
        .status(401)
        .json({ error: 'invalid_init_data', reason: validation.reason });
      return;
    }
    if (!validation.data.user) {
      res.status(401).json({ error: 'missing_user' });
      return;
    }
    req.telegramUser = validation.data.user;
    req.telegramInitData = validation.data;
    next();
  };
}
