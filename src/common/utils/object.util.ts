/** Read a dotted path (`a.b.c`) from an object. */
export function getPath(source: unknown, path: string): unknown {
  let current = source;
  for (const part of path.split('.')) {
    if (current === null || current === undefined) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/** Equality that tolerates number/string ids (`1` equals `'1'`), but never null/undefined. */
export function looseEquals(a: unknown, b: unknown): boolean {
  if (a === null || a === undefined || b === null || b === undefined) return false;
  if (a === b) return true;
  const primitive = (v: unknown) => ['string', 'number', 'bigint'].includes(typeof v);
  return primitive(a) && primitive(b) && String(a) === String(b);
}
