# Reference architecture: a guarded, human-in-the-loop LLM feature

A generic design used as the starting point for AI features such as a website assistant, a voice receptionist, a
document checker or an internal agent. Names are generic; hosts are placeholders such as `api.example-internal.local`.

## Request path

```mermaid
sequenceDiagram
  autonumber
  participant C as Client (browser, phone, upload)
  participant E as Edge function
  participant G as Guardrails (guardrails/)
  participant K as Knowledge index (tenant-filtered)
  participant L as LLM provider
  participant Q as Human review queue
  participant A as Audit log (hash-chained)
  C->>E: request (size, type and origin checked)
  E->>G: screenInjection + cleanField
  alt instruction-like text
    G-->>E: fixed, safe reply (model not called)
    G->>A: event: rule names only
  else clean
    E->>K: search(tenant, query)
    K-->>E: chunks with source ids (quarantined ones excluded)
    E->>G: makeBudget(): within the cap?
    E->>L: system rules + <data> context + user text
    L-->>E: draft
    E->>G: validateOutput (links, secrets, prompt leak, length)
    alt risky action (money, rights, health, outbound message)
      E->>Q: draft waits for a named reviewer
      Q->>A: approve / edit / reject (who, when, payload hash)
    else low-risk answer
      E-->>C: answer with sources
    end
  end
```

## Deployment view

```mermaid
flowchart TB
  subgraph Edge[Edge / serverless]
    W[Edge function: routes, origin + size checks, guardrails]
    EV[(Security events: rule, severity, salted client hash)]
  end
  subgraph Data[Data]
    PG[(Postgres with row-level security)]
    IDX[(Vector or keyword index, tenant column)]
  end
  subgraph Ops[Automation and operations]
    N8N[Workflow engine: webhook to validate to log to notify]
    CI[CI: unit tests, red-team suite, secret scan]
    HUNT[Weekly threat hunt + purple-team report]
  end
  subgraph Ext[External]
    LLM[LLM provider: zero-data-retention option where offered]
    NOTE[Staff notification channel]
  end
  W --> PG
  W --> IDX
  W --> LLM
  W --> EV
  N8N --> PG
  N8N --> NOTE
  EV --> HUNT
  CI --> W
  ADMIN[Staff and admin pages] -. behind an identity-aware proxy (Zero Trust) .-> W
```

## Design rules

1. **Instructions come only from the system prompt.** Retrieved text, uploads, emails and tool results are data.
2. **Least agency.** The model gets the smallest set of tools; anything that sends, pays, deletes or publishes waits
   for a named person.
3. **Fail closed.** No tenant set means no rows (see `database/schema.sql`); no budget left means no model call.
4. **Log decisions, not content.** Event names, rule ids, hashes and counts; never message bodies or secrets.
5. **Measure.** Every guardrail has labelled cases and a gate in CI; blind-holdout results are reported next to
   development results.
6. **Secrets live in a secret manager.** Code and workflow files reference environment variables only
   (`.env.example`), and a scan gates every publish (`tools/scan_secrets.py`).
