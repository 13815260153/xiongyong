# xiongyong

A standalone JWT authentication API built with Node.js 22+, TypeScript, Express 5, PostgreSQL, Argon2id and jose. The refresh-cookie parser is enabled with cookie-parser.

## Features

- Email/password registration and login; email is normalized to lowercase.
- Argon2id password hashing; plaintext passwords are never persisted.
- 15-minute HS256 access JWTs with issuer, audience, subject and expiry validation.
- 30-day opaque refresh tokens in HttpOnly, SameSite=Strict cookies. Only SHA-256 token hashes are stored.
- Refresh-token rotation, one-time use, session-family revocation on detected replay, and logout.
- Bearer-token middleware, Zod request validation, Helmet, CORS, and authentication rate limiting.
- PostgreSQL-backed users and refresh sessions.

## Architecture

```text
Client
  | POST /api/auth/register or /login
  v
Express route -> Zod validation -> Argon2id verification/hash
  |                           |
  |                           +--> PostgreSQL users
  v
Access JWT (response JSON) + Refresh token (HttpOnly cookie)
  |
  +--> Authorization: Bearer <accessToken> -> requireAuth -> protected API
  |
  +--> POST /api/auth/refresh -> lock old session -> rotate token -> issue new JWT
  +--> POST /api/auth/logout  -> revoke refresh session + clear cookie
```

## Requirements and setup

- Node.js 22+
- PostgreSQL 14+
- npm

```bash
npm install
cp .env.example .env
```

Set a unique random signing secret (at least 32 bytes). Generate one with:

```bash
openssl rand -base64 48
```

Put it in `JWT_ACCESS_SECRET` in `.env`. Configure `DATABASE_URL`, `CORS_ORIGIN`, and `JWT_ISSUER`. Do not commit `.env`.

Create the database, export the variables from your local environment file, then apply the schema:

```bash
createdb xiongyong
set -a && source .env && set +a
npm run db:migrate
npm run dev
```

Run static checks and unit tests:

```bash
npm run typecheck
npm test
npm run build
```

Production:

```bash
npm run build
npm start
```

Terminate TLS at a trusted reverse proxy. In production the refresh cookie is marked Secure. The app does not trust forwarded proxy headers by default. If deployed behind a trusted reverse proxy, configure Express `trust proxy` explicitly in `src/server.ts` for that exact proxy topology; do not enable it broadly or expose the app directly to untrusted networks. This prevents clients from spoofing their IP through forwarded headers and bypassing IP-based rate limits.

## Environment variables

| Name | Purpose |
|---|---|
| `NODE_ENV` | development, test, production |
| `PORT` | HTTP port (default 3000) |
| `DATABASE_URL` | PostgreSQL connection URL |
| `JWT_ACCESS_SECRET` | HS256 signing key, minimum 32 characters; use a random secret |
| `JWT_ISSUER` | JWT issuer |
| `CORS_ORIGIN` | Exact frontend origin |
| `COOKIE_DOMAIN` | Optional cookie domain |

## API

All request bodies are JSON.

### Register

`POST /api/auth/register`

```json
{ "email": "person@example.com", "password": "at-least-12-characters" }
```

Returns `201 { user, accessToken }` and sets the refresh cookie.

### Login

`POST /api/auth/login`

Returns `200 { user, accessToken }` and sets the refresh cookie. Invalid credentials return a generic 401.

### Refresh

`POST /api/auth/refresh`

Send the refresh cookie automatically with credentials enabled. The old refresh token is invalidated and replaced. Reuse of a rotated token revokes the whole token family.

### Current user

`GET /api/auth/me`

Send `Authorization: Bearer <accessToken>`.

### Logout

`POST /api/auth/logout`

Revokes the presented refresh token and clears the cookie.

### Health

`GET /health`

## Browser client example

Use `credentials: 'include'` for login, register, refresh and logout so the browser sends/receives the HttpOnly cookie. Keep the access token in memory where practical; avoid localStorage for long-lived credentials. On a 401, call refresh once and retry the original request.

## Security notes and production checklist

- JWT payloads are signed, not encrypted. Do not put secrets or sensitive personal data in claims.
- Access tokens remain valid until their 15-minute expiry. Logout revokes the refresh session; it does not instantly invalidate an already-issued access JWT.
- For browser clients, use HTTPS, exact CORS origins, SameSite cookies, and Origin checks. If you deploy cross-site frontend/API origins, revisit cookie SameSite and add a robust CSRF-token strategy rather than weakening the defaults blindly.
- Rate limiting in this starter is per process/IP. Use a shared store (for example Redis) and account-based throttling for multi-instance production deployments.
- Add email verification, password reset, MFA, audit logging, anomaly detection, backups, and operational secret rotation before exposing a high-risk production system.
- Run database migrations through a controlled deployment process; do not run schema changes automatically on every API startup.

## Development status

This repository previously contained only project metadata. This branch adds a runnable authentication API baseline; it is not yet integrated with a frontend or any domain-specific application endpoints.
