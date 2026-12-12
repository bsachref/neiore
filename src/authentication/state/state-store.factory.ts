import { CookieStateOptions, CookieStateStore } from './cookie-state-store';
import { OAuthStateBackend, ServerStateOptions, ServerStateStore } from './server-state-store';

/** The part of a passport-oauth2 custom state store that strategies consume. */
export interface PassportStateStore {
  store: (...args: never[]) => void;
  verify: (...args: never[]) => void;
}

/** Builds the state store of one provider. `clientSecret` is only used by the cookie store. */
export type StateStoreFactory = (name: string, clientSecret: string) => PassportStateStore;

/** Either legacy cookie options (stateless cookie store) or a ready store factory. */
export type StateStoreSource = CookieStateOptions | StateStoreFactory;

/** `authentication.stateStore`: select where OAuth state/PKCE/nonce live. */
export interface StateStoreConfig {
  /**
   * `cookie` (default): signed, stateless cookie. `server`: random handle + server-side record,
   * browser-bound, single use, bounded. Use `server` when replay resistance matters.
   */
  mode: 'cookie' | 'server';
  /** Required for `server`. */
  backend?: OAuthStateBackend;
  maxAgeSeconds?: number;
  maxOutstandingPerBrowser?: number;
  secure?: boolean;
}

export function createStateStoreFactory(
  stateCookie?: CookieStateOptions,
  stateStore?: StateStoreConfig,
): StateStoreFactory {
  if (stateStore?.mode === 'server') {
    const options = stateStore as ServerStateOptions & StateStoreConfig;
    return (name) => new ServerStateStore(name, options);
  }
  return (name, clientSecret) =>
    new CookieStateStore(name, clientSecret, { ...stateCookie, ...stateStore });
}

/** Resolve a strategy's state store from the legacy cookie options or a factory. */
export function resolveStateStore(
  source: StateStoreSource | undefined,
  name: string,
  clientSecret: string,
): PassportStateStore {
  if (typeof source === 'function') return source(name, clientSecret);
  return new CookieStateStore(name, clientSecret, source);
}
