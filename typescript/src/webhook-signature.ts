// HMAC-SHA256 webhook signature check with a replay window, using only Web Crypto
// (works the same in Node 20+, Cloudflare Workers and browsers).
//
// Expected header format (a common provider pattern):  t=<unix seconds>,v1=<hex hmac>[,v1=<hex hmac>...]
// Signed payload:                                       `${t}.${rawBody}`
//
// Rules: verify the RAW body before parsing it, reject stale timestamps, compare in constant time, and never
// log the secret or the body.

export type SignatureFailure = "missing_header" | "malformed_header" | "stale_timestamp" | "bad_signature";

export type SignatureResult = { ok: true; timestamp: number } | { ok: false; reason: SignatureFailure };

export interface VerifyOptions {
  /** Shared secret, read from the environment by the caller. */
  secret: string;
  /** Largest allowed clock difference in seconds (default 300). */
  toleranceSec?: number;
  /** Current time in seconds; injectable for tests. */
  nowSec?: number;
}

const encoder = new TextEncoder();

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time comparison of two hex strings of any length. */
export function timingSafeEqualHex(a: string, b: string): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

export function parseSignatureHeader(header: string): { timestamp: number; signatures: string[] } | null {
  let timestamp: number | null = null;
  const signatures: string[] = [];
  for (const part of header.split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (!k || !v) return null;
    if (k === "t") {
      if (!/^\d{1,12}$/.test(v)) return null;
      timestamp = Number(v);
    } else if (k === "v1") {
      if (!/^[0-9a-f]{64}$/i.test(v)) return null;
      signatures.push(v.toLowerCase());
    }
  }
  return timestamp === null || signatures.length === 0 ? null : { timestamp, signatures };
}

export async function verifyWebhookSignature(
  rawBody: string,
  header: string | null | undefined,
  options: VerifyOptions,
): Promise<SignatureResult> {
  if (!header) return { ok: false, reason: "missing_header" };
  const parsed = parseSignatureHeader(header);
  if (!parsed) return { ok: false, reason: "malformed_header" };

  const now = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - parsed.timestamp) > (options.toleranceSec ?? 300)) return { ok: false, reason: "stale_timestamp" };

  const expected = await hmacSha256Hex(options.secret, `${parsed.timestamp}.${rawBody}`);
  // Check every candidate (providers send two during secret rotation) without stopping early.
  let match = false;
  for (const sig of parsed.signatures) match = timingSafeEqualHex(sig, expected) || match;
  return match ? { ok: true, timestamp: parsed.timestamp } : { ok: false, reason: "bad_signature" };
}

/** Builds a header in the format above. Used by tests and by senders you control. */
export async function signWebhook(rawBody: string, secret: string, timestampSec: number): Promise<string> {
  return `t=${timestampSec},v1=${await hmacSha256Hex(secret, `${timestampSec}.${rawBody}`)}`;
}
