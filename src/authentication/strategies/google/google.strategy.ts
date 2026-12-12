import { Strategy, StrategyOptions } from 'passport-google-oauth20';
import { SocialProviderConfig } from '../../../config/configuration';
import { AuthenticatedUser, OAuthProfile } from '../../../common/types/auth.types';
import { UserResolver } from '../../authentication.types';
import { StateStoreSource, resolveStateStore } from '../../state/state-store.factory';
import { AuthXPassportStrategy } from '../common/passport-strategy';
import { buildOAuthIdentity, finalizeIdentity } from '../common/identity';
import { asStrategyOptions } from '../common/strategy-options';

/**
 * Google OAuth 2.0 strategy (state + PKCE enforced through a signed cookie).
 */
export class GoogleStrategy extends AuthXPassportStrategy(Strategy, 'google') {
  constructor(
    config: SocialProviderConfig,
    private readonly userResolver?: UserResolver,
    cookie?: StateStoreSource,
  ) {
    if (!config?.enabled) {
      throw new Error('Google authentication is not enabled or configured');
    }
    super(
      asStrategyOptions<StrategyOptions>({
        clientID: config.clientId,
        clientSecret: config.clientSecret,
        callbackURL: config.callbackURL,
        scope: config.scope ?? ['email', 'profile'],
        state: true,
        pkce: true,
        store: resolveStateStore(cookie, 'google', config.clientSecret as string),
      }),
    );
  }

  async validate(
    accessToken: string,
    refreshToken: string,
    profile: OAuthProfile,
  ): Promise<AuthenticatedUser> {
    const identity = buildOAuthIdentity('google', profile, { accessToken, refreshToken });
    return finalizeIdentity(identity, this.userResolver);
  }
}
