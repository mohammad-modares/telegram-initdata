# Security policy

`telegram-initdata` validates Telegram Mini App authentication data, so
security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private
vulnerability reporting for this repository (**Security → Report a
vulnerability**) instead of opening a public issue. That keeps details
out of public view until a fix is available.

## Never share secrets in a report

- **Never paste your bot token** in an issue, pull request, or report.
  If you already have, revoke it immediately with
  [@BotFather](https://t.me/BotFather) (`/revoke`) and issue a new one —
  anyone holding the token can impersonate your bot and forge valid
  `initData`.
- **Never paste a real `initData` string.** Until it expires it is a
  bearer credential for that user. Reproduce problems with a synthetic
  bot token and self-signed fixtures instead, the way the test suite
  in `test/` does. If a real string is essential, redact the `hash`
  value and the user fields first.

## Supported versions

Only the latest published version on npm receives security fixes.

## Scope

In scope: signature validation, `auth_date` freshness checks, typed
field extraction, and the Express middleware in
`telegram-initdata/express`.

Out of scope: Telegram's own clients and Bot API, and applications
that trust client-supplied identity (`initDataUnsafe`, user ids from
the request body) instead of validating `initData` server-side — see
the security notes in the README.
