/**
 * Temporal claim checks applied AFTER the signature has been verified (passport-jwt/jsonwebtoken
 * verify the signature first). A well-formed timestamp is not proof of authenticity on its own.
 *
 * jsonwebtoken only checks `exp` when it is present, so a signed token without `exp` would be
 * valid forever. Neiore access tokens must always carry a finite, positive numeric `exp`.
 */
export const MAX_IAT_FUTURE_SKEW_SECONDS = 60;

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/** Returns a short, secret-free reason when the claims are unacceptable, otherwise undefined. */
export function temporalClaimsProblem(
  payload: Record<string, unknown>,
  clockToleranceSeconds = 0,
  nowSeconds = Math.floor(Date.now() / 1000),
): string | undefined {
  const { exp, iat, nbf } = payload;
  if (!isFiniteNumber(exp) || exp <= 0) return 'missing or invalid exp';
  if (exp + clockToleranceSeconds < nowSeconds) return 'expired';
  if (iat !== undefined) {
    if (!isFiniteNumber(iat) || iat < 0) return 'invalid iat';
    if (iat > nowSeconds + clockToleranceSeconds + MAX_IAT_FUTURE_SKEW_SECONDS) {
      return 'iat is in the future';
    }
    if (exp < iat) return 'exp precedes iat';
  }
  if (nbf !== undefined && (!isFiniteNumber(nbf) || nbf < 0)) return 'invalid nbf';
  return undefined;
}
