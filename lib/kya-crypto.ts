/**
 * KYA Cryptographic Engine (Zero-Trust)
 *
 * Security reasoning:
 * - Fingerprints are derived via SHA-256 with domain separation to prevent cross-protocol collisions.
 * - Intent signing uses ECDSA (P-256 + SHA-256) over a canonical JSON encoding to prevent
 *   signature bypasses due to key ordering / whitespace differences.
 * - All functions are strictly typed and operate on Uint8Array to avoid implicit string/Buffer pitfalls.
 */

export type Sha256Hex = string & { readonly __brand: "sha256-hex" };
export type Base64UrlString = string & { readonly __brand: "base64url" };

export interface GenerateAgentFingerprintInput {
  ownerId: string;
  codeHash: Sha256Hex;
  systemPrompt: string;
}

/**
 * A minimal JSON payload type for signing/verifying.
 * - No `any`.
 * - Allows nested JSON values.
 */
export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface SignIntentResult {
  signatureB64Url: Base64UrlString;
}

const textEncoder = new TextEncoder();

function assertWebCryptoAvailable(): Crypto {
  // Next.js runs in both Node and Edge. WebCrypto is available in modern Node (globalThis.crypto)
  // and in the Edge runtime. This guard keeps failures explicit and early.
  const c = globalThis.crypto;
  if (!c?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is not available in this runtime.");
  }
  return c;
}

function bytesToHex(bytes: Uint8Array): Sha256Hex {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out as Sha256Hex;
}

function base64UrlEncode(bytes: Uint8Array): Base64UrlString {
  // Avoid Buffer to keep this portable across Edge/Browser.
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  const b64 = globalThis.btoa(binary);
  const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  return b64url as Base64UrlString;
}

function base64UrlDecode(b64url: Base64UrlString): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (b64.length % 4)) % 4;
  const padded = b64 + "=".repeat(padLen);
  const binary = globalThis.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Import an EC P-256 public key from JWK for ECDSA verification.
 *
 * Security reasoning:
 * - Import is explicit about algorithm + namedCurve.
 * - Key usage is restricted to `verify` (principle of least privilege).
 */
export async function importP256PublicKeyFromJwk(
  jwk: JsonWebKey,
): Promise<CryptoKey> {
  try {
    const cryptoObj = assertWebCryptoAvailable();
    return await cryptoObj.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    throw new Error(`importP256PublicKeyFromJwk failed: ${message}`);
  }
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const cryptoObj = assertWebCryptoAvailable();
  // TypeScript's DOM lib types treat Uint8Array buffers as ArrayBufferLike (can be SharedArrayBuffer),
  // while SubtleCrypto.digest expects an ArrayBuffer-backed BufferSource. Copying here ensures the
  // input is an ArrayBuffer and also freezes the bytes against mutation during hashing.
  const digest = await cryptoObj.subtle.digest("SHA-256", new Uint8Array(data).buffer);
  return new Uint8Array(digest);
}

function stableStringify(value: JsonValue): string {
  // Canonical JSON to prevent signature mismatch across runtimes:
  // - Sort object keys recursively
  // - Preserve arrays in order
  // - No extra whitespace
  if (value === null) return "null";
  const t = typeof value;
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value)) {
      // Refuse NaN/Infinity as they are non-JSON and can cause inconsistent serialization.
      throw new Error("Non-finite numbers are not allowed in signed payloads.");
    }
    return String(value);
  }
  if (t === "boolean") return value ? "true" : "false";
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableStringify(v)).join(",")}]`;
  }
  // object
  const obj = value as { [key: string]: JsonValue };
  const keys = Object.keys(obj).sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k]!)}`);
  return `{${entries.join(",")}}`;
}

/**
 * Derives a registry fingerprint for an agent.
 *
 * Security reasoning:
 * - Uses domain separation prefix `kya:fingerprint:v1` to avoid accidental reuse with other digests.
 * - Serializes input as canonical JSON to eliminate ambiguity and separator collisions.
 * - Includes the full systemPrompt (not only its hash) before hashing to ensure the fingerprint changes
 *   if the prompt changes by even 1 character.
 */
export async function generateAgentFingerprint(
  ownerId: string,
  codeHash: Sha256Hex,
  systemPrompt: string,
): Promise<Sha256Hex> {
  try {
    const domainSeparated: JsonValue = {
      domain: "kya:fingerprint:v1",
      ownerId,
      codeHash,
      systemPrompt,
    };
    const canonical = stableStringify(domainSeparated);
    const bytes = textEncoder.encode(canonical);
    const digestBytes = await sha256Bytes(bytes);
    return bytesToHex(digestBytes);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    throw new Error(`generateAgentFingerprint failed: ${message}`);
  }
}

/**
 * Signs a transaction intent using ECDSA (P-256) over canonical JSON bytes.
 *
 * Security reasoning:
 * - ECDSA signatures are computed over bytes; canonical JSON ensures deterministic bytes for the same payload.
 * - Domain separation (`kya:intent:v1`) prevents cross-context replay of signatures.
 */
export async function signIntent<TPayload extends JsonValue>(
  privateKey: CryptoKey,
  transactionPayload: TPayload,
): Promise<SignIntentResult> {
  try {
    const cryptoObj = assertWebCryptoAvailable();
    const toSign: JsonValue = {
      domain: "kya:intent:v1",
      payload: transactionPayload,
    };
    const canonical = stableStringify(toSign);
    const bytes = textEncoder.encode(canonical);

    const sig = await cryptoObj.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      new Uint8Array(bytes).buffer,
    );

    return { signatureB64Url: base64UrlEncode(new Uint8Array(sig)) };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    throw new Error(`signIntent failed: ${message}`);
  }
}

/**
 * Verifies a signed intent using ECDSA (P-256) over canonical JSON bytes.
 *
 * Security reasoning:
 * - Verification recomputes the canonical JSON bytes in the same domain-separated envelope.
 * - Returns boolean only; callers should still apply policy checks (replay window, status, limits).
 */
export async function verifyIntent<TPayload extends JsonValue>(
  publicKey: CryptoKey,
  signatureB64Url: Base64UrlString,
  payload: TPayload,
): Promise<boolean> {
  try {
    const cryptoObj = assertWebCryptoAvailable();
    const toVerify: JsonValue = {
      domain: "kya:intent:v1",
      payload,
    };
    const canonical = stableStringify(toVerify);
    const bytes = textEncoder.encode(canonical);
    const sigBytes = base64UrlDecode(signatureB64Url);

    return await cryptoObj.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      new Uint8Array(sigBytes).buffer,
      new Uint8Array(bytes).buffer,
    );
  } catch (_err) {
    // Verification should fail closed.
    return false;
  }
}

/**
 * Optional helper: hash an arbitrary JSON payload to SHA-256 hex.
 * Useful for audit logs without storing raw sensitive payloads.
 */
export async function sha256Json(value: JsonValue): Promise<Sha256Hex> {
  try {
    const canonical = stableStringify(value);
    const bytes = textEncoder.encode(canonical);
    const digestBytes = await sha256Bytes(bytes);
    return bytesToHex(digestBytes);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    throw new Error(`sha256Json failed: ${message}`);
  }
}

