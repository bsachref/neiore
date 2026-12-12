import { getPath, looseEquals } from './object.util';

describe('object utils', () => {
  it('reads dotted paths safely', () => {
    expect(getPath({ a: { b: 1 } }, 'a.b')).toBe(1);
    expect(getPath({ a: null }, 'a.b')).toBeUndefined();
    expect(getPath(undefined, 'a')).toBeUndefined();
  });

  it('compares ids loosely but never null/undefined', () => {
    expect(looseEquals(1, '1')).toBe(true);
    expect(looseEquals('a', 'a')).toBe(true);
    expect(looseEquals('a', 'b')).toBe(false);
    expect(looseEquals(undefined, undefined)).toBe(false);
    expect(looseEquals(null, null)).toBe(false);
    expect(looseEquals({}, {})).toBe(false);
  });
});
