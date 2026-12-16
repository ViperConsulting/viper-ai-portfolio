import { test } from "node:test";
import assert from "node:assert/strict";
import { leadRepository, sql, toTenantId, withTenant, withTenantRetry, type PoolLike, type Queryable } from "../src/pg-tenant.ts";

const TENANT = toTenantId("00000000-0000-4000-8000-000000000001");

function fakePool(onQuery: (text: string, params?: readonly unknown[]) => unknown = () => ({ rows: [], rowCount: 0 })) {
  const log: Array<{ text: string; params?: readonly unknown[] | undefined }> = [];
  const released: Array<Error | undefined> = [];
  const client: Queryable & { release(err?: Error): void } = {
    async query(text, params) {
      log.push({ text, params });
      const out = onQuery(text, params);
      if (out instanceof Error) throw out;
      return out as never;
    },
    release(err) {
      released.push(err);
    },
  };
  const pool: PoolLike = { connect: async () => client };
  return { pool, log, released: () => released };
}

test("tenant ids must be UUIDs", () => {
  assert.throws(() => toTenantId("1 OR 1=1"), TypeError);
  assert.throws(() => toTenantId(undefined), TypeError);
});

test("sql tag parameterizes every value", () => {
  const evil = "x'; DROP TABLE leads; --";
  const q = sql`SELECT * FROM leads WHERE name = ${evil} AND status = ${"new"}`;
  assert.equal(q.text, "SELECT * FROM leads WHERE name = $1 AND status = $2");
  assert.deepEqual(q.params, [evil, "new"]);
});

test("transaction sets the tenant locally, commits and releases", async () => {
  const { pool, log, released } = fakePool();
  const out = await withTenant(pool, TENANT, async () => "done", { readOnly: true, statementTimeoutMs: 2000 });
  assert.equal(out, "done");
  assert.equal(log[0]?.text, "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
  assert.match(log[1]?.text ?? "", /set_config\('app.tenant_id', \$1, true\)/);
  assert.deepEqual(log[1]?.params, [TENANT, "2000"]);
  assert.equal(log.at(-1)?.text, "COMMIT");
  assert.deepEqual(released(), [undefined]);
});

test("errors roll back and release the connection with the error", async () => {
  const { pool, log, released } = fakePool();
  await assert.rejects(withTenant(pool, TENANT, async () => { throw new Error("boom"); }), /boom/);
  assert.equal(log.at(-1)?.text, "ROLLBACK");
  assert.equal(released()[0]?.message, "boom");
});

test("serialization failures are retried, other errors are not", async () => {
  let tries = 0;
  const { pool } = fakePool();
  const result = await withTenantRetry(pool, TENANT, async () => {
    tries++;
    if (tries < 3) throw Object.assign(new Error("conflict"), { code: "40001" });
    return tries;
  }, { isolation: "SERIALIZABLE" });
  assert.equal(result, 3);

  let other = 0;
  await assert.rejects(withTenantRetry(pool, TENANT, async () => { other++; throw Object.assign(new Error("bad"), { code: "23505" }); }));
  assert.equal(other, 1);
});

test("repository maps rows and caps the page size", async () => {
  const created = new Date("2026-01-02T00:00:00Z");
  const { pool, log } = fakePool((text) =>
    text.startsWith("SELECT id") ? { rows: [{ id: "l1", name: "Test Lead", status: "new", created_at: created }], rowCount: 1 }
    : text.startsWith("UPDATE") ? { rows: [], rowCount: 1 }
    : { rows: [], rowCount: 0 });
  const leads = await withTenant(pool, TENANT, (tx) => leadRepository(tx).list(500));
  assert.deepEqual(leads, [{ id: "l1", name: "Test Lead", status: "new", createdAt: created }]);
  assert.deepEqual(log.find((l) => l.text.startsWith("SELECT id"))?.params, [100]);
  assert.equal(await withTenant(pool, TENANT, (tx) => leadRepository(tx).setStatus("l1", "won")), true);
});
