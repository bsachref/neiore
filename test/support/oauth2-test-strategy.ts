import { Strategy } from 'passport-oauth2';
import {
  asStrategyOptions,
  buildOAuthIdentity,
  CookieStateStore,
  fetchJsonProfile,
  finalizeIdentity,
  StrategyFactoryContext,
  OAuthProfile,
} from '../../src/extension';

export interface TestOAuth2Config {
  authorizationURL: string;
  tokenURL: string;
  userProfileURL: string;
  clientID: string;
  clientSecret: string;
  callbackURL: string;
}

/**
 * A minimal OAuth2 provider built ONLY from the public extension API. It proves that an extension
 * package can reuse the Community state store, identity mapping and UserResolver.
 */
export function oauth2Factory(name: string, config: TestOAuth2Config) {
  return (ctx: StrategyFactoryContext): Strategy => {
    class TestStrategy extends Strategy {
      override userProfile(
        accessToken: string,
        done: (err?: Error | null, profile?: OAuthProfile) => void,
      ): void {
        fetchJsonProfile(config.userProfileURL, accessToken).then(
          (p) => done(null, p),
          (e) => done(e),
        );
      }
    }
    return new TestStrategy(
      asStrategyOptions({
        ...config,
        state: true,
        pkce: true,
        store: ctx.createStateStore
          ? ctx.createStateStore(name, config.clientSecret)
          : new CookieStateStore(name, config.clientSecret, ctx.cookie),
      }),
      (
        accessToken: string,
        refreshToken: string,
        profile: OAuthProfile,
        done: (e: unknown, u?: unknown) => void,
      ) => {
        finalizeIdentity(
          buildOAuthIdentity(name, profile, { accessToken, refreshToken }),
          ctx.userResolver,
        ).then(
          (user) => done(null, user),
          (err) => done(err),
        );
      },
    );
  };
}
