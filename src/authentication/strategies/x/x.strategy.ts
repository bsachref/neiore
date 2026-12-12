import { Strategy, StrategyOptions } from 'passport-oauth2';
import { SocialProviderConfig } from '../../../config/configuration';
import { AuthenticatedUser, OAuthProfile } from '../../../common/types/auth.types';
import { UserResolver } from '../../authentication.types';
import { StateStoreSource, resolveStateStore } from '../../state/state-store.factory';
import { AuthXPassportStrategy } from '../common/passport-strategy';
import { buildOAuthIdentity, fetchJsonProfile, finalizeIdentity } from '../common/identity';
import { asStrategyOptions } from '../common/strategy-options';

export const X_AUTHORIZATION_URL = 'https://twitter.com/i/oauth2/authorize';
export const X_TOKEN_URL = 'https://api.twitter.com/2/oauth2/token';
export const X_PROFILE_URL =
  'https://api.twitter.com/2/users/me?user.fields=name,username,profile_image_url';

/**
 * X (Twitter) sign-in using OAuth 2.0 Authorization Code with PKCE (API v2).
 * X does not expose the user's email through this flow.
 */
export class XStrategy extends AuthXPassportStrategy(Strategy, 'x') {
  constructor(
    config: SocialProviderConfig,
    private readonly userResolver?: UserResolver,
    cookie?: StateStoreSource,
  ) {
    if (!config?.enabled) {
      throw new Error('X authentication is not enabled or configured');
    }
    const basic = Buffer.from(`${config.clientId}:${config.clientSecret}`).toString('base64');
    super(
      asStrategyOptions<StrategyOptions>({
        authorizationURL: X_AUTHORIZATION_URL,
        tokenURL: X_TOKEN_URL,
        clientID: config.clientId,
        clientSecret: config.clientSecret,
        callbackURL: config.callbackURL,
        scope: config.scope ?? ['tweet.read', 'users.read', 'offline.access'],
        customHeaders: { Authorization: `Basic ${basic}` },
        state: true,
        pkce: true,
        store: resolveStateStore(cookie, 'x', config.clientSecret as string),
      }),
    );
  }

  override userProfile(
    accessToken: string,
    done: (err?: Error | null, profile?: OAuthProfile) => void,
  ): void {
    fetchJsonProfile<{ data?: OAuthProfile }>(X_PROFILE_URL, accessToken).then(
      (body) => done(null, body?.data ?? {}),
      (err) => done(err),
    );
  }

  async validate(
    accessToken: string,
    refreshToken: string,
    profile: OAuthProfile,
  ): Promise<AuthenticatedUser> {
    const identity = buildOAuthIdentity(
      'x',
      { ...profile, picture: profile.profile_image_url as string },
      {
        accessToken,
        refreshToken,
      },
    );
    identity.name = (profile.name as string | undefined) ?? identity.name;
    return finalizeIdentity(identity, this.userResolver);
  }
}
