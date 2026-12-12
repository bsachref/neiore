import {
  Inject,
  Injectable,
  OnModuleInit,
  Optional,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import * as jwt from 'jsonwebtoken';
import { randomUUID } from 'crypto';
import { ModuleRef } from '@nestjs/core';
import { AUTH_MODULE_CONFIG } from '../common/constants';
import { JwtPayload, RefreshTokenStore } from '../common/types/auth.types';
import { resolveInstance } from '../common/utils/di.util';
import { parseDurationSeconds } from '../common/utils/duration.util';
import { SYMMETRIC_ALGORITHMS, ValidatedAuthModuleConfig } from '../config/configuration';

export interface TokenPair {
  accessToken: string;
  refreshToken?: string;
}

const RESERVED_CLAIMS = [
  'iat',
  'exp',
  'nbf',
  'iss',
  'aud',
  'jti',
  'token_use',
  'fid',
  'session_exp',
];
const DEFAULT_REFRESH_TTL = '7d';
const DEFAULT_SESSION_TTL = '30d';

/** Session bookkeeping carried by refresh tokens across rotations. */
interface RefreshSession {
  familyId: string;
  /** Absolute end of the session (seconds since epoch); rotation never extends it. */
  sessionExp: number;
}
const REFRESH_ALGORITHM: jwt.Algorithm = 'HS256';

/**
 * AuthService - token issuing and verification helpers.
 */
@Injectable()
export class AuthService implements OnModuleInit {
  private refreshTokenStore?: RefreshTokenStore;

  constructor(
    @Inject(AUTH_MODULE_CONFIG) private readonly config: ValidatedAuthModuleConfig,
    @Optional() private readonly moduleRef?: ModuleRef,
  ) {
    const configured = config.authentication.refreshTokenStore;
    if (configured && typeof configured !== 'function') {
      this.refreshTokenStore = configured as RefreshTokenStore;
    }
  }

  async onModuleInit(): Promise<void> {
    const configured = this.config.authentication.refreshTokenStore;
    if (configured && typeof configured === 'function') {
      if (!this.moduleRef) {
        throw new Error('ModuleRef is required to resolve authentication.refreshTokenStore class');
      }
      this.refreshTokenStore = await resolveInstance<RefreshTokenStore>(this.moduleRef, configured);
      if (
        typeof this.refreshTokenStore?.store !== 'function' ||
        typeof this.refreshTokenStore?.consume !== 'function' ||
        typeof this.refreshTokenStore?.revoke !== 'function'
      ) {
        throw new Error(
          'authentication.refreshTokenStore must implement store(), consume(), and revoke()',
        );
      }
      if (
        process.env.NODE_ENV === 'production' &&
        typeof this.refreshTokenStore.revokeFamily !== 'function'
      ) {
        throw new Error(
          'authentication.refreshTokenStore must implement revokeFamily() in production ' +
            '(needed to neutralise a stolen token family on reuse)',
        );
      }
    }
  }

  /**
   * `single-use` only when a persistent store makes consumption atomic and detects reuse.
   * Without a store refresh tokens are merely re-issued: they can be replayed until they expire.
   */
  get refreshRotationMode(): 'single-use' | 'stateless' {
    return this.refreshTokenStore ||
      typeof this.config.authentication.refreshTokenStore === 'function'
      ? 'single-use'
      : 'stateless';
  }

  getConfig(): ValidatedAuthModuleConfig {
    return this.config;
  }

  isGlobalAuthEnabled(): boolean {
    return this.config.authentication.globalGuard;
  }

  isAuthorizationEnabled(): boolean {
    return this.config.authorization.enabled;
  }

  getDefaultStrategy(): string {
    return this.config.authentication.defaultStrategy;
  }

  /**
   * Sign an access token (and a refresh token when `jwt.refreshToken` is configured).
   * Registered claims in the payload (iat, exp, iss, aud...) are ignored; they come from the config.
   */
  async generateTokens(payload: JwtPayload): Promise<TokenPair> {
    return this.issue(payload);
  }

  private async issue(payload: JwtPayload, session?: RefreshSession): Promise<TokenPair> {
    const jwtConfig = this.config.authentication.jwt;
    if (!jwtConfig) {
      throw new Error('JWT configuration is required to generate tokens');
    }
    if (!payload?.sub) {
      throw new Error('The token payload must contain a "sub" claim');
    }

    const algorithm = (jwtConfig.algorithm ?? 'HS256') as jwt.Algorithm;
    const key = SYMMETRIC_ALGORITHMS.includes(algorithm)
      ? (jwtConfig.accessToken?.secret ?? jwtConfig.secret)
      : jwtConfig.privateKey;
    if (!key) {
      throw new Error(
        SYMMETRIC_ALGORITHMS.includes(algorithm)
          ? 'JWT secret is required to generate access tokens'
          : 'JWT privateKey is required to sign tokens with an asymmetric algorithm',
      );
    }

    const claims = this.cleanPayload(payload);
    const base: jwt.SignOptions = {};
    if (jwtConfig.issuer) base.issuer = jwtConfig.issuer;
    if (jwtConfig.audience) base.audience = jwtConfig.audience;

    const accessToken = jwt.sign(claims, key, {
      ...base,
      algorithm,
      expiresIn: (jwtConfig.accessToken?.expiresIn ??
        jwtConfig.expiresIn ??
        '15m') as jwt.SignOptions['expiresIn'],
    });

    let refreshToken: string | undefined;
    if (jwtConfig.refreshToken) {
      const tokenId = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      const current: RefreshSession = session ?? {
        familyId: randomUUID(),
        sessionExp:
          now +
          parseDurationSeconds(
            jwtConfig.refreshToken.absoluteExpiresIn ?? DEFAULT_SESSION_TTL,
            'jwt.refreshToken.absoluteExpiresIn',
          ),
      };
      // The refresh token never outlives the absolute session, however often it is rotated.
      const exp = Math.min(
        now +
          parseDurationSeconds(
            jwtConfig.refreshToken.expiresIn ?? DEFAULT_REFRESH_TTL,
            'jwt.refreshToken.expiresIn',
          ),
        current.sessionExp,
      );
      refreshToken = jwt.sign(
        {
          ...claims,
          token_use: 'refresh',
          jti: tokenId,
          fid: current.familyId,
          session_exp: current.sessionExp,
          exp,
        },
        jwtConfig.refreshToken.secret,
        { ...base, algorithm: REFRESH_ALGORITHM },
      );
      if (this.refreshTokenStore) {
        await this.refreshTokenStore.store(tokenId, String(claims.sub), exp, current.familyId);
      }
    }

    return { accessToken, refreshToken };
  }

  /**
   * Verify a refresh token and return its claims. Throws UnauthorizedException when it is
   * invalid, expired, or not a refresh token.
   */
  async verifyRefreshToken(token: string): Promise<JwtPayload> {
    const jwtConfig = this.config.authentication.jwt;
    if (!jwtConfig?.refreshToken) {
      throw new Error('jwt.refreshToken must be configured to verify refresh tokens');
    }
    try {
      const verifyOptions: jwt.VerifyOptions = {
        algorithms: [REFRESH_ALGORITHM],
        clockTolerance: jwtConfig.clockTolerance ?? 0,
      };
      if (jwtConfig.issuer) verifyOptions.issuer = jwtConfig.issuer;
      if (jwtConfig.audience) verifyOptions.audience = jwtConfig.audience;
      const payload = jwt.verify(token, jwtConfig.refreshToken.secret, verifyOptions) as JwtPayload;
      if (payload.token_use !== 'refresh' || !payload.sub) {
        throw new Error('not a refresh token');
      }
      return payload;
    } catch {
      throw new UnauthorizedException('Invalid or expired refresh token');
    }
  }

  /**
   * Exchange a valid refresh token for a new token pair.
   * `transform` lets the caller reload claims (roles, permissions...) from the database. When a
   * RefreshTokenStore is configured, the current token is atomically consumed before rotation.
   */
  async refreshTokens(
    refreshToken: string,
    transform?: (claims: JwtPayload) => JwtPayload | Promise<JwtPayload>,
  ): Promise<TokenPair> {
    const claims = await this.verifyRefreshToken(refreshToken);
    // Resolve application claims before consuming the one-time token. If the caller's database
    // lookup or transform fails, the user can retry instead of losing a valid refresh token.
    const next = transform ? await transform(claims) : claims;
    if (!next?.sub || String(next.sub) !== String(claims.sub)) {
      throw new UnauthorizedException('Refresh-token transformation must preserve the subject');
    }
    const session: RefreshSession | undefined =
      typeof claims.fid === 'string' && typeof claims.session_exp === 'number'
        ? { familyId: claims.fid, sessionExp: claims.session_exp }
        : undefined;
    if (!this.refreshTokenStore) return this.issue(next, session);

    if (typeof claims.jti !== 'string' || !claims.jti) {
      throw new UnauthorizedException('Refresh token is missing its token identifier');
    }
    // Issue first, consume second: a failure while issuing never burns the caller's token.
    const pair = await this.issue(next, session);
    let consumed: boolean;
    try {
      consumed = await this.refreshTokenStore.consume(claims.jti, claims.sub);
    } catch {
      // Fail closed: without proof of atomic consumption no replacement is handed out. The error
      // is not forwarded (it may carry connection details).
      await this.discardIssued(pair, claims, false).catch(() => undefined);
      throw new ServiceUnavailableException('Refresh token store is unavailable');
    }
    if (!consumed) {
      // The token was already used or revoked: treat it as reuse (possible theft). Drop the pair
      // that was just issued and, when the store supports it, the whole token family.
      await this.discardIssued(pair, claims);
      throw new UnauthorizedException('Refresh token has already been used or revoked');
    }
    return pair;
  }

  private async discardIssued(
    pair: TokenPair,
    claims: JwtPayload,
    revokeFamily = true,
  ): Promise<void> {
    const store = this.refreshTokenStore;
    if (!store) return;
    try {
      const issued = pair.refreshToken
        ? (jwt.decode(pair.refreshToken) as jwt.JwtPayload | null)
        : null;
      if (issued?.jti) await store.revoke(issued.jti, String(claims.sub));
      if (
        revokeFamily &&
        typeof claims.fid === 'string' &&
        typeof store.revokeFamily === 'function'
      ) {
        await store.revokeFamily(claims.fid, String(claims.sub));
      }
    } catch {
      // Best effort: the request is rejected either way.
    }
  }

  /** Revoke a refresh token when a persistence adapter is configured. */
  async revokeRefreshToken(token: string): Promise<void> {
    const claims = await this.verifyRefreshToken(token);
    if (!this.refreshTokenStore) {
      throw new Error('Configure authentication.refreshTokenStore to revoke refresh tokens');
    }
    if (typeof claims.jti !== 'string' || !claims.jti) {
      throw new UnauthorizedException('Refresh token is missing its token identifier');
    }
    await this.refreshTokenStore.revoke(claims.jti, claims.sub);
  }

  private cleanPayload(payload: JwtPayload): Record<string, unknown> {
    const claims: Record<string, unknown> = { ...payload };
    for (const claim of RESERVED_CLAIMS) delete claims[claim];
    return claims;
  }
}
