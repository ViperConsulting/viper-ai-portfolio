// Tenant-scoped Postgres access that works WITH row-level security instead of around it.
//
// Pattern (matches database/rls-demo.sql): every request runs inside a transaction that first sets
// `app.tenant_id` with set_config(..., true), so the setting lives only for that transaction. RLS policies
// read current_setting('app.tenant_id') and the database itself filters rows. Application code never
// builds a WHERE tenant_id = ... clause by hand, so forgetting one cannot leak another tenant's data.
//
// `Queryable` is the small surface shared by node-postgres clients and most serverless drivers.

export interface QueryResult<Row> {
  rows: Row[];
  rowCount: number | null;
}

export interface Queryable {
  query<Row = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<QueryResult<Row>>;
}

export interface PoolLike {
  connect(): Promise<Queryable & { release(err?: Error): void }>;
}

export type TenantId = string & { readonly __brand: "TenantId" };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** The only way to get a TenantId: validated once at the edge (from the session, never from the body). */
export function toTenantId(value: unknown): TenantId {
  if (typeof value !== "string" || !UUID.test(value)) throw new TypeError("tenant id must be a UUID");
  return value.toLowerCase() as TenantId;
}

/** Tagged template that turns interpolations into $1..$n parameters. Values never touch the SQL text. */
export function sql(strings: TemplateStringsArray, ...values: unknown[]): { text: string; params: unknown[] } {
  let text = strings[0] ?? "";
  for (let i = 0; i < values.length; i++) text += `$${i + 1}${strings[i + 1] ?? ""}`;
  return { text, params: values };
}

export type IsolationLevel = "READ COMMITTED" | "REPEATABLE READ" | "SERIALIZABLE";

export interface TenantTxOptions {
  isolation?: IsolationLevel;
  /** Statement timeout for this transaction, in ms (default 5000). */
  statementTimeoutMs?: number;
  readOnly?: boolean;
}

/**
 * Runs `work` in a transaction bound to one tenant. Commits on success, rolls back on any error, always
 * releases the connection. The tenant setting is transaction-local, so a pooled connection cannot carry it
 * into the next request.
 */
export async function withTenant<T>(
  pool: PoolLike,
  tenantId: TenantId,
  work: (tx: Queryable) => Promise<T>,
  options: TenantTxOptions = {},
): Promise<T> {
  const client = await pool.connect();
  const timeout = Math.max(100, Math.min(options.statementTimeoutMs ?? 5000, 60_000));
  const mode = [`ISOLATION LEVEL ${options.isolation ?? "READ COMMITTED"}`, options.readOnly ? "READ ONLY" : "READ WRITE"].join(" ");
  let failed: Error | undefined;
  try {
    await client.query(`BEGIN ${mode}`);
    await client.query("SELECT set_config('app.tenant_id', $1, true), set_config('statement_timeout', $2, true)", [
      tenantId,
      String(timeout),
    ]);
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    failed = err instanceof Error ? err : new Error(String(err));
    try {
      await client.query("ROLLBACK");
    } catch {
      // The connection is broken; release(err) below tells the pool to discard it.
    }
    throw err;
  } finally {
    client.release(failed);
  }
}

/** Postgres error codes worth retrying for a whole transaction: serialization failure and deadlock. */
const RETRYABLE = new Set(["40001", "40P01"]);

export function isRetryable(err: unknown): boolean {
  return typeof err === "object" && err !== null && RETRYABLE.has(String((err as { code?: unknown }).code));
}

/** withTenant plus a bounded retry for serialization conflicts (use with SERIALIZABLE). */
export async function withTenantRetry<T>(
  pool: PoolLike,
  tenantId: TenantId,
  work: (tx: Queryable) => Promise<T>,
  options: TenantTxOptions & { attempts?: number } = {},
): Promise<T> {
  const attempts = Math.max(1, options.attempts ?? 3);
  for (let i = 1; ; i++) {
    try {
      return await withTenant(pool, tenantId, work, options);
    } catch (err) {
      if (i >= attempts || !isRetryable(err)) throw err;
    }
  }
}

// --- A typed repository built on the helpers above. ---

export interface Lead {
  id: string;
  name: string;
  status: "new" | "contacted" | "won" | "lost";
  createdAt: Date;
}

interface LeadRow {
  id: string;
  name: string;
  status: Lead["status"];
  created_at: Date;
}

const toLead = (r: LeadRow): Lead => ({ id: r.id, name: r.name, status: r.status, createdAt: r.created_at });

export function leadRepository(tx: Queryable) {
  return {
    async list(limit = 25): Promise<Lead[]> {
      const q = sql`SELECT id, name, status, created_at FROM leads ORDER BY created_at DESC LIMIT ${Math.min(limit, 100)}`;
      return (await tx.query<LeadRow>(q.text, q.params)).rows.map(toLead);
    },
    async setStatus(id: string, status: Lead["status"]): Promise<boolean> {
      const q = sql`UPDATE leads SET status = ${status} WHERE id = ${id}`;
      return ((await tx.query(q.text, q.params)).rowCount ?? 0) === 1;
    },
  };
}
