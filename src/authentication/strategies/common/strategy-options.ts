/**
 * Narrow a strategy options object to the option type of a Passport library.
 *
 * This is the single place where the library typings are bypassed, because the published
 * `@types` do not model what the runtime supports and this package relies on:
 *  - passport-oauth2 accepts a custom state store with the 5-argument `store(req, verifier,
 *    state, meta, cb)` form (needed for PKCE without sessions); the typings only declare the
 *    2- and 3-argument forms;
 * This behaviour is covered by the end-to-end OAuth tests.
 */
export function asStrategyOptions<TOptions>(options: object): TOptions {
  return options as unknown as TOptions;
}
