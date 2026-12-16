# TypeScript samples

Small, typed building blocks in the same style as the TypeScript in my private builds (Next.js API routes and
Cloudflare Workers). No dependencies at runtime; Web Crypto and standard `Request`/`Response` only.

| File | What it shows |
|---|---|
| `src/worker-handler.ts` | Workers-style `fetch` handler: route and method allow-list, origin check, size cap, typed input validation, rate limit, security headers |
| `src/webhook-signature.ts` | HMAC-SHA256 webhook verification on the raw body, replay window, constant-time compare, secret rotation |
| `src/guardrail-pipeline.ts` | Typed guardrail verdicts (`allow` / `review` / `block`) and a composer that fails closed and keeps a text-free audit trace |
| `src/rate-limiter.ts` | Fixed-window limiter with bounded memory |
| `src/pg-tenant.ts` | Postgres access under row-level security: transaction-local tenant setting, parameterized `sql` tag, rollback and serialization retry, typed repository |

## Run

```bash
# type-check
npx tsc -p typescript --noEmit
# run the tests directly (Node 22.18+ strips types), or compile first and run the output
node --test "typescript/test/*.test.ts"
npx tsc -p typescript && node --test "typescript/dist/test/*.test.js"
```

Or from the repo root after `npm install`: `npm run typecheck` and `npm run test:ts`.

```text
25 tests, 25 pass (Node 22, TypeScript strict mode, noUncheckedIndexedAccess, exactOptionalPropertyTypes)
```
