# automation-workflows/

`lead-intake-demo.workflow.json` is a **sample written fresh for this portfolio** in n8n's export format. It is not a
copy of any production workflow.

```
Webhook (header auth) -> Validate and screen (allow-listed fields, length caps, injection flag)
   -> Valid? -- yes -> Log lead (Postgres, parameterized query, tenant id) -> Notify staff (no PII) -> 202
             -- no  -> 400 with field errors
```

Safe-by-default choices: the webhook requires a shared-secret header; every URL is an environment variable;
credentials are referenced by name and hold no values; successful executions are not stored (they can hold personal
data); an error workflow is attached; flagged leads go to a person before any AI step.

`workflow-lint.mjs` checks exported workflows before import: unknown or unreachable nodes, webhooks without
authentication, hard-coded URLs, embedded credential data, secret-shaped values and stored successful executions.

```bash
node automation-workflows/workflow-lint.mjs automation-workflows/lead-intake-demo.workflow.json
```
