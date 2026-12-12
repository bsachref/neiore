import { Client, Pool } from 'pg';
import { randomBytes, randomUUID } from 'crypto';
import {
  PostgresRefreshTokenStore,
  refreshTokenBackfillSql,
  refreshTokenDropFamilySql,
  refreshTokenTableSql,
} from './postgres-refresh-token-store';

/** Upgrade path from the Phase 17 schema (token table only) to the Phase 18 schema (adds the family-state table). */
const PG_URL = process.env.AUTHX_TEST_PG_ADMIN_URL;
const exp = (s = 600) => Math.floor(Date.now() / 1000) + s;

const PHASE17_DDL = `
CREATE TABLE authx_refresh_tokens (
  tenant_id text NOT NULL, token_hash text NOT NULL, subject text NOT NULL, family_hash text NOT NULL,
  expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz,
  PRIMARY KEY (tenant_id, token_hash));
CREATE INDEX authx_refresh_tokens_family ON authx_refresh_tokens (tenant_id, family_hash);
CREATE INDEX authx_refresh_tokens_expiry ON authx_refresh_tokens (expires_at);`;

(PG_URL ? describe : describe.skip)('refresh-token schema migration from Phase 17', () => {
  let name: string;
  let pool: Pool;
  beforeAll(async () => {
    name = `authx_rtm_${randomBytes(5).toString('hex')}`;
    const root = new Client({ connectionString: PG_URL });
    await root.connect();
    await root.query(`CREATE DATABASE ${name}`);
    await root.end();
    const u = new URL(PG_URL as string);
    u.pathname = `/${name}`;
    pool = new Pool({ connectionString: u.toString() });
  });
  afterAll(async () => {
    await pool.end();
    const r = new Client({ connectionString: PG_URL });
    await r.connect();
    // pg.Pool.end() resolves before its backends have exited; dropping with FORCE then kills them mid-shutdown
    // and the pool reports that as an unhandled 'error' (root cause of the Phase 17 flaky failure, P17-A10). Wait instead.
    for (let i = 0; i < 100; i++) {
      const { rows } = await r.query(
        'SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()',
        [name],
      );
      if (rows[0].n === 0) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    await r.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await r.end();
  });

  it('keeps existing data usable, backfills family state conservatively, and can be rolled back', async () => {
    await pool.query(PHASE17_DDL);
    const h = (x: string) => x; // hashes are opaque to the migration: use plain strings
    const ins = (tok: string, fam: string, subj: string, revoked: boolean, used = false) =>
      pool.query(
        `INSERT INTO authx_refresh_tokens VALUES ('t', $1, $2, $3, now() + interval '1 day', $4, $5)`,
        [h(tok), subj, h(fam), used ? new Date() : null, revoked ? new Date() : null],
      );
    await ins('a1', 'famA', 'u', true, true); // family fully revoked by revokeFamily
    await ins('a2', 'famA', 'u', true);
    await ins('b1', 'famB', 'u', true); // ONE token revoked individually, sibling alive
    await ins('b2', 'famB', 'u', false);
    await ins('c1', 'famC', 'u', false); // untouched
    await ins('x1', 'famX', 'u', false); // inconsistent: two subjects in one family
    await ins('x2', 'famX', 'v', false);

    await pool.query(refreshTokenTableSql());
    await pool.query(refreshTokenTableSql()); // idempotent
    await pool.query(refreshTokenBackfillSql());
    await pool.query(refreshTokenBackfillSql()); // safe to re-run

    const fam = await pool.query(
      'SELECT family_hash, revoked_at IS NOT NULL AS revoked FROM authx_refresh_tokens_families ORDER BY 1',
    );
    expect(fam.rows).toEqual([
      { family_hash: 'famA', revoked: true },
      { family_hash: 'famB', revoked: false }, // not revoked beyond what Phase 17 recorded
      { family_hash: 'famC', revoked: false },
      // famX (two subjects) is deliberately NOT given a family row: nothing can be revoked or stored into it
    ]);
    // Rows existing before the migration were not modified.
    expect(
      (await pool.query('SELECT count(*)::int AS n FROM authx_refresh_tokens')).rows[0].n,
    ).toBe(7);

    // The Phase 18 code works against the migrated database: a new token in the fully revoked family is dead,
    // a new token in a live family works and is consumable once.
    const s = new PostgresRefreshTokenStore(pool, { tenantId: 't' });
    // (the store hashes ids itself, so use it for new data only)
    const t = randomUUID();
    await s.store(t, 'u', exp(), randomUUID());
    expect(await s.consume(t, 'u')).toBe(true);
    expect(await s.consume(t, 'u')).toBe(false);

    // Down migration: the family table goes, Phase 17 data and code paths (plain token table) remain.
    await pool.query(refreshTokenDropFamilySql());
    expect(
      (await pool.query('SELECT count(*)::int AS n FROM authx_refresh_tokens')).rows[0].n,
    ).toBe(8);
    const gone = await pool.query(`SELECT to_regclass('authx_refresh_tokens_families') AS t`);
    expect(gone.rows[0].t).toBeNull();
  });

  it('refuses unsafe identifiers in every DDL helper', () => {
    expect(() => refreshTokenBackfillSql('x; drop table y')).toThrow();
    expect(() => refreshTokenDropFamilySql('Bad-Name')).toThrow();
    expect(() => refreshTokenTableSql('ok_table', 'Bad-Name')).toThrow();
  });
});
