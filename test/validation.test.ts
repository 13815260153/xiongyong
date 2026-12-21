import test from 'node:test';
import assert from 'node:assert/strict';
import { loginSchema, registerSchema } from '../src/validation.js';

test('registration accepts valid credentials and trims email', () => {
  const parsed = registerSchema.parse({ email: '  person@example.com  ', password: 'a-strong-password' });
  assert.equal(parsed.email, 'person@example.com');
});

test('registration rejects passwords shorter than 12 characters', () => {
  assert.equal(registerSchema.safeParse({ email: 'person@example.com', password: 'short' }).success, false);
});

test('login accepts existing short passwords so users are not locked out by new policy', () => {
  assert.equal(loginSchema.safeParse({ email: 'person@example.com', password: 'x' }).success, true);
});

test('schemas reject unexpected properties', () => {
  assert.equal(loginSchema.safeParse({ email: 'person@example.com', password: 'x', admin: true }).success, false);
});
