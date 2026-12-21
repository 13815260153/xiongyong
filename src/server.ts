import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { config } from './config.js';
import { pool } from './db.js';
import { getUser, login, logout, refresh, register } from './auth.js';
import { errorHandler, requireAuth, requireSameOrigin } from './middleware.js';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: config.CORS_ORIGIN, credentials: true }));
app.use(express.json({ limit: '16kb' }));
app.use(cookieParser());

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts; try again later' }
});

const credentialsSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(12).max(128)
});

app.get('/health', async (_req, res, next) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok' });
  } catch (error) { next(error); }
});

app.post('/api/auth/register', authLimiter, requireSameOrigin, async (req, res, next) => {
  try {
    const input = credentialsSchema.parse(req.body);
    const result = await register(input.email, input.password, req, res);
    res.status(201).json(result);
  } catch (error) { next(error); }
});

app.post('/api/auth/login', authLimiter, requireSameOrigin, async (req, res, next) => {
  try {
    const input = z.object({
      email: z.string().email().max(254),
      password: z.string().min(1).max(128)
    }).parse(req.body);
    res.json(await login(input.email, input.password, req, res));
  } catch (error) { next(error); }
});

app.post('/api/auth/refresh', authLimiter, requireSameOrigin, async (req, res, next) => {
  try { res.json(await refresh(req, res)); } catch (error) { next(error); }
});

app.post('/api/auth/logout', requireSameOrigin, async (req, res, next) => {
  try {
    await logout(req, res);
    res.status(204).end();
  } catch (error) { next(error); }
});

app.get('/api/auth/me', requireAuth, async (req, res, next) => {
  try {
    const user = await getUser(req.authUser!.id);
    if (!user) { res.status(404).json({ error: 'User not found' }); return; }
    res.json({ user });
  } catch (error) { next(error); }
});

app.use((_req, res) => res.status(404).json({ error: 'Not found' }));
app.use(errorHandler);

app.listen(config.PORT, () => {
  console.log(`xiongyong auth API listening on port ${config.PORT}`);
});
