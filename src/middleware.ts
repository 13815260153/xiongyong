import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import { authenticateAccessToken } from './auth.js';
import { config } from './config.js';

export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  try {
    const header = req.get('authorization');
    if (!header?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    req.authUser = await authenticateAccessToken(header.slice(7));
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired access token' });
  }
}

export function requireSameOrigin(req: Request, res: Response, next: NextFunction) {
  const origin = req.get('origin');
  if (origin && origin !== config.CORS_ORIGIN) {
    res.status(403).json({ error: 'Origin not allowed' });
    return;
  }
  next();
}

export function errorHandler(
  error: Error & { status?: number },
  _req: Request,
  res: Response,
  _next: NextFunction
) {
  const status = error instanceof ZodError ? 400 : (error.status ?? 500);
  if (status >= 500) console.error(error);
  res.status(status).json({
    error: status >= 500 ? 'Internal server error' : error instanceof ZodError ? 'Invalid request' : error.message
  });
}
