const UNITS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86_400,
  w: 604_800,
};

/**
 * Parse a duration into seconds: a number of seconds, or a string such as `15m`, `12h`, `7d`, `2w`.
 * Unit-less strings and anything else are rejected (jsonwebtoken would read them as milliseconds).
 */
export function parseDurationSeconds(value: string | number, label = 'duration'): number {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0)
      throw new Error(`${label} must be a positive number`);
    return Math.floor(value);
  }
  const match = /^\s*(\d+)\s*([smhdw])\s*$/i.exec(value);
  if (!match)
    throw new Error(`${label} "${value}" is not supported: use seconds or e.g. 15m, 12h, 7d`);
  const seconds = Number(match[1]) * UNITS[match[2].toLowerCase()];
  if (seconds <= 0) throw new Error(`${label} must be positive`);
  return seconds;
}
