# Axoflow-IdP

A lightweight OpenID Connect (OIDC) Identity Provider, designed to work seamlessly with Axoflow.

## Overview

Axoflow-IdP is a simple yet feature-rich OIDC provider that enables authentication for your applications. It supports multiple clients, user self-registration, administrative user management, and JWT-based token signing. The provider implements standard OIDC endpoints including authorization, token exchange, and JWKS discovery.

## Quickstart

1. Create a `config.json` file with your OIDC clients and base URL:

```json
{
    "baseUrl": "http://localhost:8080",
    "clients": [
    {
        "id": "your-client-id",
        "clientSecret": "change-me",
        "redirectUri": "http://localhost:3000/callback"
    }
    ],
    "signingKey": {
        "filePath": "signing-key.pem",
        "generateIfMissing": true
    }
}
```

2. Run the IdP:

```bash
go run main.go
```

3. The IdP will be available at `http://localhost:8080` with OIDC discovery at `/.well-known/openid-configuration`

> `baseUrl` may include a path, e.g. `https://sso.example.com/idp`. The IdP then
> serves every page, every OIDC endpoint and the discovery document under that
> prefix, and advertises it as the `issuer`. A reverse proxy in front of it must
> pass the prefix through rather than strip it, and health/readiness probes must
> target the prefix root (`/idp/`) — outside the prefix everything is 404.
> A trailing slash in `baseUrl` is trimmed, so `https://host/` and `https://host`
> both yield the issuer `https://host`; relying parties that pinned an issuer
> string ending in `/` must drop the slash.

> `redirect_uri` is matched by **exact string comparison** against a client's
> registered URIs at both `/oidc/auth` and `/token`. Register additional
> callbacks with a `redirectUris` array alongside (or instead of) the singular
> `redirectUri`; any request whose `redirect_uri` is not an exact match is
> rejected.

Every client needs a `clientSecret`; the IdP refuses to start with a client
that has none. An authorization code is redeemed only by the client it was
issued to, with the `redirect_uri` it was issued for, and `/revoke` records a
token only for the client it was issued to.

PKCE (RFC 7636) is supported with the `S256` method only. A code issued for a
`code_challenge` is redeemed only with the matching `code_verifier`, and a
`code_verifier` sent for a code issued without a challenge is refused.

## Refresh tokens

Refresh tokens are off unless the `refreshTokens` block of the configuration
has `"enabled": true`. With them on, a client that asks for the
`offline_access` scope gets a `refresh_token` next to its ID token, and trades
it at `/token` (`grant_type=refresh_token`) for a new ID token and a new
refresh token. Discovery lists `offline_access` only when they are on.

| Key | Meaning | Default |
| --- | --- | --- |
| `enabled` | turns refresh tokens on | `false` |
| `idleTTL` | a token not used for this long expires | `168h` |
| `absoluteTTL` | no sign-in is refreshed for longer than this | `720h` |

The two limits are Go duration strings, as in the `session` block, and
neither can be `"0"`. A refresh token outlives the session it came from:
`absoluteTTL` here is what bounds it, not the one of the session.

- Every refresh replaces the token. Using a replaced token again revokes all
  the tokens that descend from the same sign-in, except within 10 seconds of
  the refresh, when it returns the same replacement, so two requests that
  race do not sign the user out. Both cases are logged.
- There is no consent step. Every client is configured by the operator, so a
  client that asks for `offline_access` gets a refresh token through a session
  the user already has, without a prompt.
- Signing out, a password change or a password reset revokes all the refresh
  tokens of the user. `/revoke` with a refresh token revokes the tokens of
  that sign-in.
- The tokens are kept in memory: a restart signs everyone out at their next
  refresh.

## Sessions

The `session` block of the configuration bounds a sign-in. Each value is a Go
duration string such as `"168h"` (`"7d"` is not one).

| Key | Meaning | Default |
| --- | --- | --- |
| `cookieTTL` | how long the browser keeps the session cookie | `168h` |
| `idleTTL` | ends a session not used for this long | never |
| `absoluteTTL` | ends a session this long after the sign-in, used or not | the `cookieTTL` |

`"0"` turns `idleTTL` or `absoluteTTL` off. Shortening the session does not
shorten an ID token that is already out: relying parties accept it until it
expires, so the IdP warns at start when the ID token outlives `absoluteTTL`.

Expired sessions, authorization codes and refresh tokens are dropped from
memory once an hour.

## Request handling

- Requests above 64 KiB (headers or body) are refused. The server times out a
  request header after 5s, a request after 30s, a response after 30s and an
  idle connection after 120s.
- Password hashing runs at most 4 at a time. A request that cannot get a slot
  within 2s is answered `503 Service Unavailable` with `Retry-After: 2`.
- Each username has 5 sign-in attempts that never wait, refilled one every
  30s. Beyond that, a sign-in is answered like a wrong password, with
  `Retry-After`. A successful sign-in sets a `device` cookie: sign-ins of that
  username from that browser skip the limit, so nobody else can lock the
  owner out by using up the attempts. The cookie is derived from the signing
  key and stays valid until that key changes. The current-password check of
  `/password` uses the same attempts and answers `429` when none are left.
- Pages cannot be framed (`X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'`), and the pages that sign
  in, show an account or carry a token are sent with `Cache-Control: no-store`.
- A browser form posted to `/login`, `/register` or the login form of
  `/oidc/auth` from another origin is refused with `403`. Clients that send
  neither `Origin` nor `Sec-Fetch-Site` are not affected.

## Seeding the user database

With `users.createIfMissing: true`, the IdP writes `users.users` to
`users.filePath` at startup **only if the file does not exist**. An existing
database is never reseeded, so accounts added or edited via the admin panel
survive restarts and upgrades; conversely, an entry added to the list later
reaches new deployments only.

With `users.updateSeedPasswords: true`, the configuration owns the seed users'
passwords. At every start, a seed user whose password hash differs from its
configured hash gets the configured one, so a deployment can reset a seeded
password through its configuration. A password changed in the IdP lasts until
the next start. Leave the option off when the hash is regenerated at every
deploy, because every deploy would reset the password. An empty configured hash
is not applied, and a seed user deleted from the database is not recreated.

```json
"users": {
    "filePath": "/users/users.json",
    "createIfMissing": true,
    "userAdminGroup": "admin",
    "users": [
        { "Username": "admin", "Password": "$2y$10$…", "Groups": ["admin"], "Email": "admin@example.com" }
    ]
}
```

`Password` must already be an argon2id or bcrypt hash — the value is stored as
given. `ID` is optional (a ULID is generated). Duplicate usernames or ids are
rejected before anything is written.

## Contributing

If you find this project useful, help us:

- Support the development of this project and star this repo! :star:
- Help new users with issues they may encounter. :muscle:
- Send a pull request with your new features and bug fixes. :rocket:

## License

The project is licensed under the [Apache 2.0 License](LICENSE).
