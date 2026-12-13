import { UnauthorizedException } from '@nestjs/common';
import { ExtractJwt, Strategy, StrategyOptions } from 'passport-jwt';
import { passportJwtSecret } from 'jwks-rsa';
import { JwtConfig, SYMMETRIC_ALGORITHMS } from '../../../config/configuration';
import { AuthenticatedUser, JwtPayload } from '../../../common/types/auth.types';
import { UserResolver } from '../../authentication.types';
import { finalizeIdentity } from '../common/identity';
import { NeiorePassportStrategy } from '../common/passport-strategy';
import { temporalClaimsProblem } from '../../../common/utils/jwt-claims.util';

/**
 * JWT strategy: bearer token verification for HS*, RS*, ES* and PS* algorithms, with optional
 * JWKS key discovery/rotation. The accepted algorithm is pinned to the configured one, so
 * `none` and algorithm-confusion tokens are rejected by the verifier.
 */
export class JwtStrategy extends NeiorePassportStrategy(Strategy, 'jwt') {
  constructor(
    jwtConfig: JwtConfig,
    private readonly userResolver?: UserResolver,
  ) {
    super(JwtStrategy.buildOptions(jwtConfig));
    this.clockToleranceSeconds = jwtConfig.clockTolerance ?? 0;
  }

  private readonly clockToleranceSeconds: number;

  private static buildOptions(jwt: JwtConfig): StrategyOptions {
    const algorithm = jwt.algorithm ?? 'HS256';
    const options: Record<string, unknown> = {
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      issuer: jwt.issuer,
      audience: jwt.audience,
      algorithms: [algorithm],
      jsonWebTokenOptions: { clockTolerance: jwt.clockTolerance ?? 0 },
    };

    if (SYMMETRIC_ALGORITHMS.includes(algorithm)) {
      const secret = jwt.accessToken?.secret ?? jwt.secret;
      if (!secret) throw new Error('JWT secret is required');
      options.secretOrKey = secret;
    } else if (jwt.jwksUri) {
      options.secretOrKeyProvider = passportJwtSecret({
        jwksUri: jwt.jwksUri,
        cache: true,
        cacheMaxEntries: 5,
        cacheMaxAge: 10 * 60 * 1000,
        rateLimit: true,
        jwksRequestsPerMinute: 10,
      });
    } else if (jwt.publicKey) {
      options.secretOrKey = jwt.publicKey;
    } else {
      throw new Error('JWT publicKey or jwksUri is required for asymmetric algorithms');
    }

    return options as unknown as StrategyOptions;
  }

  async validate(payload: JwtPayload): Promise<AuthenticatedUser> {
    if (!payload || typeof payload.sub !== 'string' || payload.sub.length === 0) {
      throw new UnauthorizedException('Invalid token payload: missing subject');
    }
    if (payload.token_use === 'refresh') {
      throw new UnauthorizedException('Refresh tokens cannot be used for authentication');
    }
    // The signature has already been verified at this point; now require sane temporal claims.
    if (temporalClaimsProblem(payload as Record<string, unknown>, this.clockToleranceSeconds)) {
      throw new UnauthorizedException('Invalid token: unacceptable temporal claims');
    }
    // `id` is applied last so that a claim can never override the subject.
    const identity: AuthenticatedUser = { ...payload, id: payload.sub };
    return finalizeIdentity(identity, this.userResolver);
  }
}
