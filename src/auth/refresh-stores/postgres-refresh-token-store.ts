import { createHash } from 'crypto';
import type { RefreshTokenStore } from '../../common/types/auth.types';

/** The subset of `pg` (Pool or Client) used here. */
export interface PgQueryable {
  query(text: string, values?: unknown[]): Promise<{ rowCount: number | null; rows: unknown[] }>;
}

export interface PostgresRefreshTokenStoreOptions {
  /** Tenant / environment isolation boundary: part of the primary key and of every WHERE clause. Default `default`. */
  tenantId?: string;
  /** Table name (a plain identifier). Default `authx_refresh_tokens`. */
  table?: string;
  /** Family-state table (a plain identifier). Default `<table>_families`. */
  familyTable?: string;
  /** How long a revocation of a family with no known tokens is remembered. Default one day. */
  tombstoneSeconds?: number;
}

const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
const sha = (...parts: string[]) => createHash('sha256').update(parts.join('\u0000')).digest('hex');

/**
 * DDL for the token table and the family-state table. Idempotent; run it in your migrations.
 *
 * Phase 18: the family table is the serialisation point for `store` and `revokeFamily` (see the class comment). Databases
 * created by Phase 17 only have the token table: run this DDL (it adds the family table) and then
 * {@link refreshTokenBackfillSql} once. Both are additive; {@link refreshTokenDropFamilySql} is the down migration.
 */
export const refreshTokenTableSql = (
  table = 'authx_refresh_tokens',
  familyTable = `${table}_families`,
): string => {
  if (!IDENT.test(table) || !IDENT.test(familyTable)) {
    throw new Error('table names must be plain lower-case identifiers');
  }
  return `
CREATE TABLE IF NOT EXISTS ${table} (
  tenant_id   text        NOT NULL,
  token_hash  text        NOT NULL,
  subject     text        NOT NULL,
  family_hash text        NOT NULL,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  revoked_at  timestamptz,
  PRIMARY KEY (tenant_id, token_hash)
);
CREATE INDEX IF NOT EXISTS ${table}_family ON ${table} (tenant_id, family_hash);
CREATE INDEX IF NOT EXISTS ${table}_expiry ON ${table} (expires_at);
CREATE TABLE IF NOT EXISTS ${familyTable} (
  tenant_id   text        NOT NULL,
  family_hash text        NOT NULL,
  subject     text        NOT NULL,
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  PRIMARY KEY (tenant_id, family_hash)
);
CREATE INDEX IF NOT EXISTS ${familyTable}_expiry ON ${familyTable} (expires_at);`;
};

/**
 * One-off data migration for a Phase 17 database. Creates a family row for every existing family; a family is marked
 * revoked only if EVERY token in it is revoked (that is exactly what `revokeFamily` produced). A family with a single
 * individually revoked token stays active, so the migration never revokes more than Phase 17 did and never revokes less
 * of what Phase 17 recorded. Safe to re-run.
 */
export const refreshTokenBackfillSql = (
  table = 'authx_refresh_tokens',
  familyTable = `${table}_families`,
): string => {
  if (!IDENT.test(table) || !IDENT.test(familyTable)) {
    throw new Error('table names must be plain lower-case identifiers');
  }
  return `
INSERT INTO ${familyTable} (tenant_id, family_hash, subject, expires_at, revoked_at)
SELECT tenant_id, family_hash, min(subject), max(expires_at),
       CASE WHEN bool_and(revoked_at IS NOT NULL) THEN max(revoked_at) END
  FROM ${table}
 GROUP BY tenant_id, family_hash
HAVING count(DISTINCT subject) = 1
ON CONFLICT (tenant_id, family_hash) DO NOTHING;`;
};

/** Down migration: removes the family-state table (tokens are untouched; Phase 17 code keeps working). */
export const refreshTokenDropFamilySql = (
  familyTable = 'authx_refresh_tokens_families',
): string => {
  if (!IDENT.test(familyTable)) throw new Error('table name must be a plain lower-case identifier');
  return `DROP TABLE IF EXISTS ${familyTable};`;
};

/**
 * PostgreSQL-backed {@link RefreshTokenStore}.
 *
 * Concurrency design (Phase 18). Every invariant is enforced by ONE SQL statement, so no multi-statement transaction or
 * advisory lock is needed and the store works with a plain `Pool`:
 *
 *  - `consume`: one conditional UPDATE (token unused, not revoked, not expired, and its family not revoked). Concurrent
 *    consumers of a token serialise on the row lock; the loser re-evaluates and updates nothing.
 *  - `store` and `revokeFamily` both upsert the FAMILY row inside the same statement (data-modifying CTE). The row lock of
 *    the family row serialises them: whichever commits second sees the other's effect (READ COMMITTED re-reads the locked
 *    row for ON CONFLICT DO UPDATE). So a token stored while its family is being revoked is inserted already revoked, and
 *    a revoked family can never gain a usable token. Revoking a family that has no tokens yet leaves a tombstone.
 *  - Revocation is never undone: `revoked_at` is only ever set through COALESCE; nothing writes it back to NULL.
 *  - A token id is stored once: duplicates are rejected (`store` throws) and never modify the existing row, so a consumed
 *    token cannot be reset by a re-insert.
 *  - A family belongs to one subject; storing or revoking under another subject is refused.
 *  - Only SHA-256 digests of token id and family id are stored.
 *  - Expired rows are removed by {@link deleteExpired}; expired rows are never consumable.
 *  - Errors are thrown (fail closed in the auth service).
 *
 * Isolation: the default READ COMMITTED is sufficient because each statement touches the family row first.
 * Statements are retried by nobody here; a serialization failure surfaces as an error (fail closed).
 */
export class PostgresRefreshTokenStore implements RefreshTokenStore {
  private readonly tenant: string;
  private readonly table: string;
  private readonly families: string;
  private readonly tombstoneSeconds: number;
  constructor(
    private readonly db: PgQueryable,
    options: PostgresRefreshTokenStoreOptions = {},
  ) {
    this.tenant = options.tenantId ?? 'default';
    this.table = options.table ?? 'authx_refresh_tokens';
    this.families = options.familyTable ?? `${this.table}_families`;
    this.tombstoneSeconds = options.tombstoneSeconds ?? 86_400;
    if (!IDENT.test(this.table) || !IDENT.test(this.families)) {
      throw new Error('table names must be plain lower-case identifiers');
    }
    if (!Number.isInteger(this.tombstoneSeconds) || this.tombstoneSeconds < 60) {
      throw new Error('tombstoneSeconds must be an integer >= 60');
    }
  }

  private th(tokenId: string) {
    return sha('t', this.tenant, tokenId);
  }
  private fh(familyId: string) {
    return sha('f', this.tenant, familyId);
  }

  async store(
    tokenId: string,
    subject: string,
    expiresAtSeconds: number,
    familyId?: string,
  ): Promise<void> {
    if (expiresAtSeconds * 1000 <= Date.now()) return;
    const fam = this.fh(familyId ?? tokenId);
    // Upsert the family row first (this takes its row lock and returns its CURRENT revoked state), then insert the
    // token carrying that state. A concurrent revokeFamily either committed before (we see revoked_at) or waits for us
    // and then revokes our new token as well.
    const r = await this.db.query(
      `WITH fam AS (
         INSERT INTO ${this.families} AS f (tenant_id, family_hash, subject, expires_at)
         VALUES ($1, $2, $3, to_timestamp($4))
         ON CONFLICT (tenant_id, family_hash) DO UPDATE
           SET expires_at = GREATEST(f.expires_at, EXCLUDED.expires_at)
           WHERE f.subject = EXCLUDED.subject
         RETURNING f.revoked_at
       )
       INSERT INTO ${this.table} (tenant_id, token_hash, subject, family_hash, expires_at, revoked_at)
       SELECT $1, $5, $3, $2, to_timestamp($4), fam.revoked_at FROM fam
       ON CONFLICT (tenant_id, token_hash) DO NOTHING`,
      [this.tenant, fam, subject, expiresAtSeconds, this.th(tokenId)],
    );
    if (r.rowCount !== 1) {
      throw new Error(
        'refresh token not stored: duplicate token id, or the family belongs to another subject',
      );
    }
  }

  async consume(tokenId: string, subject: string): Promise<boolean> {
    const r = await this.db.query(
      `UPDATE ${this.table} t SET used_at = now()
       WHERE t.tenant_id = $1 AND t.token_hash = $2 AND t.subject = $3
         AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()
         AND NOT EXISTS (SELECT 1 FROM ${this.families} f
                          WHERE f.tenant_id = t.tenant_id AND f.family_hash = t.family_hash AND f.revoked_at IS NOT NULL)`,
      [this.tenant, this.th(tokenId), subject],
    );
    return r.rowCount === 1;
  }

  async revoke(tokenId: string, subject: string): Promise<void> {
    await this.db.query(
      `UPDATE ${this.table} SET revoked_at = COALESCE(revoked_at, now())
       WHERE tenant_id = $1 AND token_hash = $2 AND subject = $3`,
      [this.tenant, this.th(tokenId), subject],
    );
  }

  async revokeFamily(familyId: string, subject: string): Promise<void> {
    // One statement: mark the family (creating a tombstone if it has no tokens yet) and revoke its tokens. Another
    // subject's revoke is a no-op (the WHERE on the conflict update), and nothing ever clears revoked_at.
    await this.db.query(
      `WITH fam AS (
         INSERT INTO ${this.families} AS f (tenant_id, family_hash, subject, expires_at, revoked_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4), now())
         ON CONFLICT (tenant_id, family_hash) DO UPDATE
           SET revoked_at = COALESCE(f.revoked_at, now()),
               expires_at = GREATEST(f.expires_at, EXCLUDED.expires_at)
           WHERE f.subject = EXCLUDED.subject
         RETURNING 1
       )
       UPDATE ${this.table} SET revoked_at = COALESCE(revoked_at, now())
        WHERE tenant_id = $1 AND family_hash = $2 AND subject = $3 AND EXISTS (SELECT 1 FROM fam)`,
      [this.tenant, this.fh(familyId), subject, this.tombstoneSeconds],
    );
  }

  /** Remove rows that expired more than `graceSeconds` ago (default one hour). Returns the number of tokens removed. */
  async deleteExpired(graceSeconds = 3600): Promise<number> {
    const r = await this.db.query(
      `DELETE FROM ${this.table} WHERE tenant_id = $1 AND expires_at < now() - make_interval(secs => $2)`,
      [this.tenant, graceSeconds],
    );
    await this.db.query(
      `DELETE FROM ${this.families} WHERE tenant_id = $1 AND expires_at < now() - make_interval(secs => $2)`,
      [this.tenant, graceSeconds],
    );
    return r.rowCount ?? 0;
  }
}
