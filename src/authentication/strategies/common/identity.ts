import { UnauthorizedException } from '@nestjs/common';
import { AuthenticatedUser, OAuthProfile } from '../../../common/types/auth.types';
import { UserResolver } from '../../authentication.types';

/** Run the application's UserResolver (if any) on a normalized identity. */
export async function finalizeIdentity(
  identity: AuthenticatedUser,
  resolver?: UserResolver,
): Promise<AuthenticatedUser> {
  if (!resolver) return identity;
  const user = await resolver.resolve(identity);
  if (!user) throw new UnauthorizedException('Unable to resolve user');
  return user;
}

/**
 * True only when the provider explicitly asserts that the email is verified. Never link accounts
 * by `email` unless `emailVerified` is true.
 */
function isEmailVerified(profile: OAuthProfile): boolean {
  const json = (profile as { _json?: Record<string, unknown> })._json;
  const flag =
    profile.email_verified ??
    profile.emails?.[0]?.verified ??
    json?.email_verified ??
    json?.verified_email;
  return flag === true || flag === 'true';
}

/** Build the normalized identity for OAuth-style providers. Tokens are kept under `oauth`. */
export function buildOAuthIdentity(
  provider: string,
  profile: OAuthProfile,
  tokens: { accessToken?: string; refreshToken?: string; [key: string]: unknown },
): AuthenticatedUser {
  const id = profile.id ?? profile.sub;
  if (id === undefined || id === null || id === '') {
    throw new UnauthorizedException(`${provider} profile does not contain an id`);
  }
  const email = (profile.email as string | undefined) ?? profile.emails?.[0]?.value;
  const identity: AuthenticatedUser = {
    id: String(id),
    email,
    emailVerified: email !== undefined && isEmailVerified(profile),
    name: (profile.name as string | undefined) ?? profile.displayName,
    picture: profile.photos?.[0]?.value ?? (profile.picture as string | undefined),
    username: profile.username,
    provider,
    profile,
  };
  // Provider credentials are bearer secrets. They are attached as a NON-ENUMERABLE property so
  // that `res.json(req.user)`, object spread, JSON.stringify and util.inspect/loggers never emit
  // them by accident. Read them explicitly with getProviderCredentials() (a UserResolver can also
  // read `identity.oauth` and persist what it needs).
  Object.defineProperty(identity, 'oauth', {
    value: tokens,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return identity;
}

/** Read a response body, aborting as soon as `maxBytes` is exceeded (never buffers unboundedly). */
async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text) > maxBytes) throw new Error('User profile response is too large');
    return text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error('User profile response is too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const PROFILE_TIMEOUT_MS = 10_000;
const PROFILE_MAX_BYTES = 1_000_000;

/** Fetch a JSON profile with a bearer token (timeout, no redirects, bounded size). */
export async function fetchJsonProfile<T = OAuthProfile>(
  url: string,
  accessToken: string,
): Promise<T> {
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
    signal: AbortSignal.timeout(PROFILE_TIMEOUT_MS),
    redirect: 'error',
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch user profile (${response.status})`);
  }
  const declared = Number(response.headers?.get?.('content-length') ?? 0);
  if (declared > PROFILE_MAX_BYTES) throw new Error('User profile response is too large');
  const text = await readBoundedText(response, PROFILE_MAX_BYTES);
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error('User profile response is not valid JSON');
  }
}

/** Provider credentials captured at login (access/refresh/id tokens), when present. */
export function getProviderCredentials(
  user: unknown,
): { accessToken?: string; refreshToken?: string; [key: string]: unknown } | undefined {
  return (user as { oauth?: never } | undefined)?.oauth;
}
