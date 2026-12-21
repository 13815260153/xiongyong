import { createHash, randomBytes, randomUUID } from 'node:crypto';
import argon2 from 'argon2';
import type { Request, Response } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import { pool } from './db.js';
import { config, isProduction } from './config.js';

const accessKey = new TextEncoder().encode(config.JWT_ACCESS_SECRET);
const ACCESS_TTL_SECONDS = 15 * 60;
const REFRESH_TTL_DAYS = 30;
const COOKIE_NAME = 'xiongyong_refresh';

export type AuthUser = { id: string; email: string };
declare global {
  namespace Express {
    interface Request { authUser?: AuthUser }
  }
}

const hashToken = (token: string) => createHash('sha256').update(token).digest('hex');
const refreshExpiry = () => new Date(Date.now() + REFRESH_TTL_DAYS * 86400_000);

function cookieOptions() {
  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'strict' as const,
    path: '/api/auth',
    maxAge: REFRESH_TTL_DAYS * 86400_000,
    ...(config.COOKIE_DOMAIN ? { domain: config.COOKIE_DOMAIN } : {})
  };
}

export function clearRefreshCookie(res: Response) {
  res.clearCookie(COOKIE_NAME, cookieOptions());
}

function setRefreshCookie(res: Response, token: string) {
  res.cookie(COOKIE_NAME, token, cookieOptions());
}

async function issueAccessToken(user: AuthUser) {
  return new SignJWT({ email: user.email })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(user.id)
    .setIssuer(config.JWT_ISSUER)
    .setAudience('xiongyong-api')
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(accessKey);
}

async function createRefreshSession(
  userId: string, familyId: string, req: Request, client = pool
) {
  const raw = randomBytes(48).toString('base64url');
  const result = await client.query(
    `INSERT INTO refresh_sessions
      (user_id, family_id, token_hash, expires_at, user_agent, ip_address)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
    [userId, familyId, hashToken(raw), refreshExpiry(), req.get('user-agent') ?? null, req.ip]
  );
  return { raw, id: result.rows[0].id as string };
}

export async function register(email: string, password: string, req: Request, res: Response) {
  const normalized = email.trim().toLowerCase();
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const inserted = await client.query(
      'INSERT INTO users(email, password_hash) VALUES($1, $2) RETURNING id, email',
      [normalized, passwordHash]
    );
    const user: AuthUser = inserted.rows[0];
    const familyId = randomUUID();
    const refresh = await createRefreshSession(user.id, familyId, req, client);
    await client.query('COMMIT');
    setRefreshCookie(res, refresh.raw);
    return { user, accessToken: await issueAccessToken(user) };
  } catch (error) {
    await client.query('ROLLBACK');
    if ((error as { code?: string }).code === '23505') {
      throw Object.assign(new Error('Email already registered'), { status: 409 });
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function login(email: string, password: string, req: Request, res: Response) {
  const result = await pool.query(
    'SELECT id, email, password_hash FROM users WHERE email = $1',
    [email.trim().toLowerCase()]
  );
  const row = result.rows[0];
  // Verify against a fixed dummy hash when the user does not exist to reduce timing leaks.
  const valid = row
    ? await argon2.verify(row.password_hash, password)
    : await argon2.verify('$argon2id$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$eJzVfR8Y9l6Jj9J6jY9n9Y9n9Y9n9Y9n9Y9n9Y9n9Y9', password).catch(() => false);
  if (!row || !valid) throw Object.assign(new Error('Invalid email or password'), { status: 401 });

  const user: AuthUser = { id: row.id, email: row.email };
  const familyId = randomUUID();
  const refresh = await createRefreshSession(user.id, familyId, req);
  setRefreshCookie(res, refresh.raw);
  return { user, accessToken: await issueAccessToken(user) };
}

export async function refresh(req: Request, res: Response) {
  const raw = req.cookies?.[COOKIE_NAME] as string | undefined;
  if (!raw) throw Object.assign(new Error('Refresh token required'), { status: 401 });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query(
      `SELECT id, user_id, family_id, expires_at, revoked_at, replaced_by
       FROM refresh_sessions WHERE token_hash = $1 FOR UPDATE`,
      [hashToken(raw)]
    );
    const old = found.rows[0];
    if (!old) {
      await client.query('ROLLBACK');
      clearRefreshCookie(res);
      throw Object.assign(new Error('Invalid refresh token'), { status: 401 });
    }

    if (old.revoked_at || old.replaced_by) {
      // A rotated token was replayed: revoke the entire token family.
      await client.query(
        'UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id = $1',
        [old.family_id]
      );
      await client.query('COMMIT');
      clearRefreshCookie(res);
      throw Object.assign(new Error('Refresh token reuse detected; session revoked'), { status: 401 });
    }
    if (new Date(old.expires_at).getTime() <= Date.now()) {
      await client.query('UPDATE refresh_sessions SET revoked_at = now() WHERE id = $1', [old.id]);
      await client.query('COMMIT');
      clearRefreshCookie(res);
      throw Object.assign(new Error('Refresh token expired'), { status: 401 });
    }

    const userResult = await client.query('SELECT id, email FROM users WHERE id = $1', [old.user_id]);
    if (!userResult.rows[0]) throw new Error('User no longer exists');
    const user: AuthUser = userResult.rows[0];
    const next = await createRefreshSession(user.id, old.family_id, req, client);
    await client.query(
      'UPDATE refresh_sessions SET revoked_at = now(), replaced_by = $2 WHERE id = $1',
      [old.id, next.id]
    );
    await client.query('COMMIT');
    setRefreshCookie(res, next.raw);
    return { user, accessToken: await issueAccessToken(user) };
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch { /* transaction may already be closed */ }
    throw error;
  } finally {
    client.release();
  }
}

export async function logout(req: Request, res: Response) {
  const raw = req.cookies?.[COOKIE_NAME] as string | undefined;
  if (raw) {
    await pool.query(
      'UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, now()) WHERE token_hash = $1',
      [hashToken(raw)]
    );
  }
  clearRefreshCookie(res);
}

export async function authenticateAccessToken(token: string): Promise<AuthUser> {
  const { payload } = await jwtVerify(token, accessKey, {
    algorithms: ['HS256'],
    issuer: config.JWT_ISSUER,
    audience: 'xiongyong-api'
  });
  if (!payload.sub || typeof payload.email !== 'string') throw new Error('Invalid token claims');
  return { id: payload.sub, email: payload.email };
}

export async function getUser(userId: string) {
  const result = await pool.query('SELECT id, email, created_at FROM users WHERE id = $1', [userId]);
  return result.rows[0] ?? null;
}
