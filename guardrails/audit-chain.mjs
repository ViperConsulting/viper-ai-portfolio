// Tamper-evident audit log: each entry stores the SHA-256 of the previous entry, so editing, deleting or reordering
// any past entry breaks verification. Payload text is never stored, only its hash (who, what decision, when).
// Typical use: record every human-in-the-loop decision (approve / edit / reject) on an AI output.
import { createHash } from "node:crypto";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const GENESIS = "0".repeat(64);

export function createAuditChain() {
  const entries = [];
  return {
    append({ actor, action, subject, payload = "", at = new Date().toISOString() }) {
      if (!actor || !action) throw new Error("actor and action are required");
      const prev = entries.length ? entries[entries.length - 1].hash : GENESIS;
      const body = { seq: entries.length, at, actor: String(actor), action: String(action), subject: String(subject ?? ""), payloadSha256: sha(String(payload)), prev };
      const entry = { ...body, hash: sha(JSON.stringify(body)) };
      entries.push(entry);
      return entry;
    },
    entries: () => entries.map((e) => ({ ...e })),
  };
}

// Returns { ok: true } or { ok: false, at: <seq>, reason }.
export function verifyChain(list) {
  let prev = GENESIS;
  for (let i = 0; i < list.length; i++) {
    const { hash, ...body } = list[i];
    if (body.seq !== i) return { ok: false, at: i, reason: "sequence gap or reorder" };
    if (body.prev !== prev) return { ok: false, at: i, reason: "broken link to previous entry" };
    if (sha(JSON.stringify(body)) !== hash) return { ok: false, at: i, reason: "entry was modified" };
    prev = hash;
  }
  return { ok: true };
}
