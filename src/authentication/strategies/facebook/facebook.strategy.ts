import { Strategy, StrategyOptions } from 'passport-facebook';
import { SocialProviderConfig } from '../../../config/configuration';
import { AuthenticatedUser, OAuthProfile } from '../../../common/types/auth.types';
import { UserResolver } from '../../authentication.types';
import { StateStoreSource, resolveStateStore } from '../../state/state-store.factory';
import { AuthXPassportStrategy } from '../common/passport-strategy';
import { buildOAuthIdentity, finalizeIdentity } from '../common/identity';
import { asStrategyOptions } from '../common/strategy-options';

/**
 * Facebook OAuth 2.0 strategy (state enforced through a signed cookie).
 * Accepts `clientId`/`clientSecret` or the Facebook-style `appId`/`appSecret`.
 */
export class FacebookStrategy extends AuthXPassportStrategy(Strategy, 'facebook') {
  constructor(
    config: SocialProviderConfig,
    private readonly userResolver?: UserResolver,
    cookie?: StateStoreSource,
  ) {
    if (!config?.enabled) {
      throw new Error('Facebook authentication is not enabled or configured');
    }
    const clientSecret = (config.clientSecret ?? config.appSecret) as string;
    super(
      asStrategyOptions<StrategyOptions>({
        clientID: config.clientId ?? config.appId,
        clientSecret,
        callbackURL: config.callbackURL,
        scope: config.scope ?? ['email'],
        profileFields: ['id', 'displayName', 'emails', 'photos'],
        state: true,
        store: resolveStateStore(cookie, 'facebook', clientSecret),
      }),
    );
  }

  async validate(
    accessToken: string,
    refreshToken: string,
    profile: OAuthProfile,
  ): Promise<AuthenticatedUser> {
    const identity = buildOAuthIdentity('facebook', profile, { accessToken, refreshToken });
    return finalizeIdentity(identity, this.userResolver);
  }
}
