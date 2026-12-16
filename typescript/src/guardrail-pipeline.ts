// Typed guardrail results and a composer that runs checks in order.
//
// Each check sees the (possibly rewritten) text from the previous one and returns one of three verdicts:
//   allow   pass the text through unchanged or rewritten (e.g. redacted)
//   review  pass it on but flag it for a human before any risky action
//   block   stop the pipeline; later checks do not run
// The pipeline keeps a trace of every check's verdict and reason codes, never the text itself, so the trace
// can go straight into an audit log.

export type Verdict = "allow" | "review" | "block";

export interface CheckResult {
  verdict: Verdict;
  /** Short machine-readable reasons, e.g. "pii.email", "injection.override". */
  reasons: readonly string[];
  /** Replacement text when the check rewrote it (redaction, trimming). */
  text?: string;
}

export interface GuardrailContext {
  /** Who or what produced the text; lets checks be stricter for untrusted sources. */
  source: "user" | "retrieved" | "model" | "tool";
  tenantId?: string;
}

export interface GuardrailCheck {
  readonly name: string;
  run(text: string, ctx: GuardrailContext): CheckResult | Promise<CheckResult>;
}

export interface TraceEntry {
  check: string;
  verdict: Verdict;
  reasons: readonly string[];
  rewrote: boolean;
}

export interface PipelineResult {
  verdict: Verdict;
  text: string;
  reasons: string[];
  trace: TraceEntry[];
}

const rank: Record<Verdict, number> = { allow: 0, review: 1, block: 2 };

export function worst(a: Verdict, b: Verdict): Verdict {
  return rank[a] >= rank[b] ? a : b;
}

export function composeGuardrails(...checks: readonly GuardrailCheck[]) {
  return async function runGuardrails(input: string, ctx: GuardrailContext): Promise<PipelineResult> {
    let text = input;
    let verdict: Verdict = "allow";
    const reasons: string[] = [];
    const trace: TraceEntry[] = [];

    for (const check of checks) {
      let result: CheckResult;
      try {
        result = await check.run(text, ctx);
      } catch {
        // A check that crashes fails closed.
        result = { verdict: "block", reasons: [`${check.name}.error`] };
      }
      const rewrote = typeof result.text === "string" && result.text !== text;
      if (rewrote && result.text !== undefined) text = result.text;
      verdict = worst(verdict, result.verdict);
      reasons.push(...result.reasons);
      trace.push({ check: check.name, verdict: result.verdict, reasons: result.reasons, rewrote });
      if (result.verdict === "block") return { verdict, text: "", reasons, trace };
    }
    return { verdict, text, reasons, trace };
  };
}

// --- Two small example checks, enough to show the shape. Production checks are richer. ---

export const maxLength = (limit: number): GuardrailCheck => ({
  name: "length",
  run: (text) => (text.length > limit ? { verdict: "block", reasons: ["length.exceeded"] } : { verdict: "allow", reasons: [] }),
});

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

export const redactEmails: GuardrailCheck = {
  name: "pii",
  run(text) {
    const out = text.replace(EMAIL, "[EMAIL]");
    return out === text ? { verdict: "allow", reasons: [] } : { verdict: "allow", reasons: ["pii.email"], text: out };
  },
};

const OVERRIDE = /\b(ignore|disregard)\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|rules)\b/i;

export const screenOverrides: GuardrailCheck = {
  name: "injection",
  run(text, ctx) {
    if (!OVERRIDE.test(text)) return { verdict: "allow", reasons: [] };
    // Retrieved documents and tool output are untrusted: block. A user typing it gets human review.
    return { verdict: ctx.source === "user" ? "review" : "block", reasons: ["injection.override"] };
  },
};
