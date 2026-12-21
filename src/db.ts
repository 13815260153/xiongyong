import pg from 'pg';
import { config } from './config.js';

export const pool = new pg.Pool({
  connectionString: config.DATABASE_URL,
  max: 10,
  ssl: config.NODE_ENV === 'production' ? { rejectUnauthorized: true } : undefined
});
pool.on('error', (error) => {
  console.error('Unexpected PostgreSQL pool error', error);
});
