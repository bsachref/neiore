import { randomBytes } from 'crypto';

/**
 * Generate a cryptographically random secret (default 256 bits, base64url, 43 characters).
 * Use this for HS256/384/512 keys and refresh-token secrets:
 *   node -e "console.log(require('@neiore/core').generateSecret())"
 */
export function generateSecret(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 32) {
    throw new Error('generateSecret: size must be an integer of at least 32 bytes (256 bits)');
  }
  return randomBytes(bytes).toString('base64url');
}

const PLACEHOLDER_TOKENS = [
  'changeme',
  'change-me',
  'change_me',
  'replaceme',
  'replace-me',
  'replace_me',
  'your-secret',
  'your_secret',
  'yoursecret',
  'placeholder',
  'password',
  'passw0rd',
  'example',
  'default',
  'mysecret',
  'my-secret',
  'jwtsecret',
  'jwt-secret',
  'secretsecret',
  'insert-',
  'todo',
];
const ALPHANUM_RUN = 'abcdefghijklmnopqrstuvwxyz'.repeat(3) + '0123456789'.repeat(8);

/**
 * True for secrets that are recognisably placeholders or trivial sequences. This is a denylist of
 * KNOWN-bad values only: it cannot prove a secret is random, and a `false` result says nothing
 * about entropy. Real assurance comes from generating the secret with generateSecret().
 */
export function isKnownWeakSecret(secret: string): boolean {
  const lower = secret.toLowerCase();
  return PLACEHOLDER_TOKENS.some((t) => lower.includes(t)) || ALPHANUM_RUN.includes(lower);
}
