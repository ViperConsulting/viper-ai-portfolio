// Small helpers for Cloudflare D1 (SQLite at the edge) that keep queries safe and predictable.
//
// Rules this file enforces:
//   * Every value goes through a bound parameter (`?1`, `?2`, ...). Identifiers (table, column names) are
//     never taken from input; they must be on an allow-list.
//   * Every read and write is scoped to a tenant. A query without a tenant id is refused, not run.
//   * List endpoints use keyset (cursor) pagination, never OFFSET, so deep pages stay cheap and stable.
//   * Migrations run in order, once each, and are recorded in a `_migrations` table.
//
// `db` is the D1 binding (env.DB). Tests pass a small fake with the same prepare/bind/all/first/run surface.

const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;

export class QueryError extends Error {
  constructor(message) {
    super(message);
    this.name = 'QueryError';
  }
}

/** Accepts an identifier only if it is well-formed AND on the allow-list. */
export function ident(name, allowed) {
  if (typeof name !== 'string' || !IDENT.test(name) || !allowed.includes(name)) {
    throw new QueryError(`identifier not allowed: ${String(name).slice(0, 40)}`);
  }
  return name;
}

function requireTenant(tenantId) {
  if (typeof tenantId !== 'string' || tenantId.length === 0 || tenantId.length > 64) {
    throw new QueryError('tenant id is required');
  }
  return tenantId;
}

/** Cursor = base64url of the last row's sort key and id. Opaque to clients, validated on the way back in. */
export function encodeCursor(row, sortKey) {
  return btoa(JSON.stringify([row[sortKey], row.id])).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeCursor(cursor) {
  if (cursor == null || cursor === '') return null;
  try {
    const padded = cursor.replace(/-/g, '+').replace(/_/g, '/');
    const value = JSON.parse(atob(padded));
    if (!Array.isArray(value) || value.length !== 2) throw new Error('shape');
    const [key, id] = value;
    if (!['string', 'number'].includes(typeof key) || !['string', 'number'].includes(typeof id)) throw new Error('types');
    return { key, id };
  } catch {
    throw new QueryError('invalid cursor');
  }
}

/**
 * Lists one tenant's rows, newest first by `sortKey`, with keyset pagination.
 * Returns { rows, nextCursor }; nextCursor is null on the last page.
 */
export async function listByTenant(db, { table, columns, sortKey, tenantId, limit = 25, cursor = null, schema }) {
  const t = ident(table, Object.keys(schema));
  const cols = columns.map((c) => ident(c, schema[t]));
  const sort = ident(sortKey, schema[t]);
  if (!cols.includes('id')) cols.push('id');
  if (!cols.includes(sort)) cols.push(sort);
  const size = Math.min(Math.max(1, Number(limit) || 25), 100);

  const params = [requireTenant(tenantId)];
  let where = 'tenant_id = ?1';
  const after = decodeCursor(cursor);
  if (after) {
    params.push(after.key, after.id);
    where += ` AND (${sort} < ?2 OR (${sort} = ?2 AND id < ?3))`;
  }
  params.push(size + 1);
  const sql = `SELECT ${cols.join(', ')} FROM ${t} WHERE ${where} ORDER BY ${sort} DESC, id DESC LIMIT ?${params.length}`;

  const { results = [] } = await db.prepare(sql).bind(...params).all();
  const rows = results.slice(0, size);
  const nextCursor = results.length > size ? encodeCursor(rows[rows.length - 1], sort) : null;
  return { rows, nextCursor };
}

/** Reads one row by id inside the tenant. A row from another tenant is indistinguishable from "not found". */
export async function getByTenant(db, { table, id, tenantId, schema }) {
  const t = ident(table, Object.keys(schema));
  const cols = schema[t].join(', ');
  return (await db.prepare(`SELECT ${cols} FROM ${t} WHERE tenant_id = ?1 AND id = ?2`).bind(requireTenant(tenantId), id).first()) ?? null;
}

/** Inserts one row for a tenant. Only allow-listed columns are written; tenant_id always comes from the caller. */
export async function insertForTenant(db, { table, values, tenantId, schema }) {
  const t = ident(table, Object.keys(schema));
  const entries = Object.entries(values).filter(([k]) => k !== 'tenant_id');
  if (entries.length === 0) throw new QueryError('nothing to insert');
  const cols = ['tenant_id', ...entries.map(([k]) => ident(k, schema[t]))];
  const placeholders = cols.map((_, i) => `?${i + 1}`).join(', ');
  const sql = `INSERT INTO ${t} (${cols.join(', ')}) VALUES (${placeholders})`;
  return db.prepare(sql).bind(requireTenant(tenantId), ...entries.map(([, v]) => v)).run();
}

/**
 * Applies pending migrations in name order. Each migration is { name, sql }.
 * D1's batch() runs the statements in one transaction, so a migration and its record land together or not at all.
 */
export async function migrate(db, migrations) {
  await db.prepare('CREATE TABLE IF NOT EXISTS _migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)').run();
  const { results = [] } = await db.prepare('SELECT name FROM _migrations').all();
  const done = new Set(results.map((r) => r.name));
  const pending = [...migrations].sort((a, b) => a.name.localeCompare(b.name)).filter((m) => !done.has(m.name));
  for (const m of pending) {
    await db.batch([
      db.prepare(m.sql),
      db.prepare('INSERT INTO _migrations (name, applied_at) VALUES (?1, ?2)').bind(m.name, new Date().toISOString()),
    ]);
  }
  return pending.map((m) => m.name);
}
