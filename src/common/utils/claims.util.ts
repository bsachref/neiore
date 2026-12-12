/**
 * Normalize a role/permission claim to a list of strings.
 *
 * Claims come from tokens or resolvers, so their runtime type is not guaranteed. A bare string is
 * treated as a single exact value (never as a substring source: `'administrator'.includes('admin')`
 * is true), and anything that is not a string or an array of strings grants nothing.
 */
export function claimList(value: unknown): string[] {
  if (typeof value === 'string') return value.length > 0 ? [value] : [];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}
