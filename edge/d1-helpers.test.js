import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeCursor, encodeCursor, getByTenant, ident, insertForTenant, listByTenant, migrate, QueryError } from './d1-helpers.js';

// A fake D1 that records SQL and serves canned results, enough to check what the helpers send.
function fakeDb(handler = () => ({ results: [] })) {
  const log = [];
  const stmt = (sql, params = []) => ({
    sql,
    params,
    bind: (...p) => stmt(sql, p),
    all: async () => { log.push({ sql, params }); return handler(sql, params); },
    first: async () => { log.push({ sql, params }); return handler(sql, params)?.results?.[0] ?? null; },
    run: async () => { log.push({ sql, params }); return { success: true }; },
  });
  return { log, prepare: (sql) => stmt(sql), batch: async (list) => { for (const s of list) log.push({ sql: s.sql, params: s.params }); } };
}

const schema = { leads: ['id', 'name', 'status', 'created_at'] };

test('identifiers must be well-formed and allow-listed', () => {
  assert.equal(ident('leads', ['leads']), 'leads');
  assert.throws(() => ident('leads; DROP TABLE x', ['leads']), QueryError);
  assert.throws(() => ident('users', ['leads']), QueryError);
});

test('list is tenant-scoped, parameterized and paginates by cursor', async () => {
  const rows = Array.from({ length: 3 }, (_, i) => ({ id: 10 - i, name: `n${i}`, created_at: `2026-01-0${9 - i}` }));
  const db = fakeDb(() => ({ results: rows }));
  const page = await listByTenant(db, { table: 'leads', columns: ['name'], sortKey: 'created_at', tenantId: 't1', limit: 2, schema });
  assert.equal(page.rows.length, 2);
  assert.ok(page.nextCursor);
  assert.match(db.log[0].sql, /WHERE tenant_id = \?1 ORDER BY created_at DESC, id DESC LIMIT \?2$/);
  assert.deepEqual(db.log[0].params, ['t1', 3]);

  await listByTenant(db, { table: 'leads', columns: ['name'], sortKey: 'created_at', tenantId: 't1', limit: 2, cursor: page.nextCursor, schema });
  assert.match(db.log[1].sql, /\(created_at < \?2 OR \(created_at = \?2 AND id < \?3\)\)/);
  assert.deepEqual(db.log[1].params, ['t1', '2026-01-08', 9, 3]);
});

test('no tenant, no query', async () => {
  const db = fakeDb();
  await assert.rejects(listByTenant(db, { table: 'leads', columns: ['name'], sortKey: 'created_at', tenantId: '', schema }), QueryError);
  await assert.rejects(getByTenant(db, { table: 'leads', id: 1, tenantId: undefined, schema }), QueryError);
  assert.equal(db.log.length, 0);
});

test('insert ignores a caller-supplied tenant_id and binds every value', async () => {
  const db = fakeDb();
  await insertForTenant(db, { table: 'leads', values: { name: "O'Brien", status: 'new', tenant_id: 'evil' }, tenantId: 't1', schema });
  assert.equal(db.log[0].sql, 'INSERT INTO leads (tenant_id, name, status) VALUES (?1, ?2, ?3)');
  assert.deepEqual(db.log[0].params, ['t1', "O'Brien", 'new']);
  await assert.rejects(insertForTenant(db, { table: 'leads', values: { role: 'admin' }, tenantId: 't1', schema }), QueryError);
});

test('cursor round-trips and rejects tampering', () => {
  const c = encodeCursor({ id: 7, created_at: '2026-02-01' }, 'created_at');
  assert.deepEqual(decodeCursor(c), { key: '2026-02-01', id: 7 });
  assert.equal(decodeCursor(null), null);
  assert.throws(() => decodeCursor('not-a-cursor'), QueryError);
  assert.throws(() => decodeCursor(btoa('{"a":1}')), QueryError);
});

test('migrations run once each, in name order', async () => {
  const db = fakeDb((sql) => (sql.startsWith('SELECT name FROM _migrations') ? { results: [{ name: '001_init' }] } : { results: [] }));
  const applied = await migrate(db, [
    { name: '003_index', sql: 'CREATE INDEX i ON leads(created_at)' },
    { name: '001_init', sql: 'CREATE TABLE leads (id INTEGER)' },
    { name: '002_status', sql: 'ALTER TABLE leads ADD COLUMN status TEXT' },
  ]);
  assert.deepEqual(applied, ['002_status', '003_index']);
});
