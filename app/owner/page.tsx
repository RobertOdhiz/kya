"use client";

import * as React from "react";
import { motion } from "framer-motion";
import { z } from "zod";
import { cn } from "@/lib/cn";

const HexSha256Schema = z.string().regex(/^[a-f0-9]{64}$/i);

type StepState =
  | { kind: "idle" }
  | { kind: "hashing" }
  | { kind: "registered"; fingerprint: string }
  | { kind: "certIssued"; certificate: string; fingerprint: string }
  | { kind: "error"; message: string };

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(bytes).buffer);
  return bytesToHex(new Uint8Array(digest));
}

async function readFileBytes(file: File): Promise<Uint8Array> {
  const buf = await file.arrayBuffer();
  return new Uint8Array(buf);
}

async function postJson(url: string, body: unknown, headers?: Record<string, string>) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(headers ?? {}) },
    body: JSON.stringify(body),
  });
  return { res, json: (await res.json()) as unknown };
}

export default function OwnerPortalPage(): React.ReactElement {
  const [adminApiKey, setAdminApiKey] = React.useState<string>("");

  const [ownerName, setOwnerName] = React.useState("Agent Owner");
  const [ownerEmail, setOwnerEmail] = React.useState("owner@kya.local");
  const [systemPrompt, setSystemPrompt] = React.useState(
    "You are a verified payments agent. Follow merchant policies.",
  );
  const [versionTag, setVersionTag] = React.useState("agent:v1");

  const [bundleFile, setBundleFile] = React.useState<File | null>(null);
  const [codeHash, setCodeHash] = React.useState<string>("");
  const [systemPromptHash, setSystemPromptHash] = React.useState<string>("");
  const [versionHash, setVersionHash] = React.useState<string>("");
  const [fingerprint, setFingerprint] = React.useState<string>("");

  const [keyPair, setKeyPair] = React.useState<CryptoKeyPair | null>(null);
  const [publicJwk, setPublicJwk] = React.useState<JsonWebKey | null>(null);

  const [state, setState] = React.useState<StepState>({ kind: "idle" });

  async function generateKeys(): Promise<void> {
    setState({ kind: "idle" });
    try {
      const kp = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      setKeyPair(kp);
      const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
      setPublicJwk(jwk);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setState({ kind: "error", message });
    }
  }

  async function computeHashesAndFingerprint(): Promise<void> {
    setState({ kind: "hashing" });
    try {
      if (!bundleFile) throw new Error("Upload the agent bundle to hash.");
      const bytes = await readFileBytes(bundleFile);
      const nextCodeHash = await sha256HexBytes(bytes);
      const nextSystemPromptHash = await sha256HexBytes(new TextEncoder().encode(systemPrompt));
      const nextVersionHash = await sha256HexBytes(new TextEncoder().encode(versionTag));

      HexSha256Schema.parse(nextCodeHash);
      HexSha256Schema.parse(nextSystemPromptHash);
      HexSha256Schema.parse(nextVersionHash);

      setCodeHash(nextCodeHash.toLowerCase());
      setSystemPromptHash(nextSystemPromptHash.toLowerCase());
      setVersionHash(nextVersionHash.toLowerCase());

      // Fingerprint is derived server-side from the real ownerId. Until registration returns the
      // canonical fingerprint, show a placeholder.
      setFingerprint("");
      setState({ kind: "idle" });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setState({ kind: "error", message });
    }
  }

  async function register(): Promise<void> {
    setState({ kind: "idle" });
    try {
      if (!publicJwk) throw new Error("Generate keys first.");
      if (!codeHash || !systemPromptHash || !versionHash) {
        throw new Error("Compute code/system/version hashes first.");
      }

      const { res, json } = await postJson(
        "/api/agents/register",
        {
          owner: { fullName: ownerName, email: ownerEmail },
          codeHash,
          systemPrompt,
          systemPromptHash,
          versionHash,
          publicKeyJwk: publicJwk,
          limits: { maxAmount: 5000, currency: "USD", perMinute: 10 },
        },
        adminApiKey ? { "x-kya-admin-key": adminApiKey } : undefined,
      );

      const respSchema = z
        .object({ ok: z.boolean(), fingerprint: z.string().optional() })
        .strict();
      const parsed = respSchema.safeParse(json);
      if (!parsed.success || !parsed.data.ok || !parsed.data.fingerprint) {
        throw new Error(`Register failed (status ${res.status}).`);
      }

      setFingerprint(parsed.data.fingerprint);
      setState({ kind: "registered", fingerprint: parsed.data.fingerprint });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setState({ kind: "error", message });
    }
  }

  async function issueCertificate(): Promise<void> {
    try {
      if (!fingerprint) throw new Error("Register first (need fingerprint).");
      const { res, json } = await postJson(
        "/api/cert/issue",
        { fingerprint, ttlSeconds: 900 },
        adminApiKey ? { "x-kya-admin-key": adminApiKey } : undefined,
      );
      const respSchema = z
        .object({ ok: z.boolean(), certificate: z.string().optional() })
        .strict();
      const parsed = respSchema.safeParse(json);
      if (!parsed.success || !parsed.data.ok || !parsed.data.certificate) {
        throw new Error(`Issue failed (status ${res.status}).`);
      }
      setState({ kind: "certIssued", certificate: parsed.data.certificate, fingerprint });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setState({ kind: "error", message });
    }
  }

  const metadataSnippet = React.useMemo(() => {
    if (!fingerprint || !publicJwk || !codeHash) return null;
    return {
      kya: {
        fingerprint,
        codeHash,
        systemPromptHash,
        versionHash,
        publicKeyJwk: publicJwk,
        // certificate is minted separately (short-lived)
      },
    };
  }, [fingerprint, publicJwk, codeHash, systemPromptHash, versionHash]);

  return (
    <div className="flex-1 bg-[#050505]">
      <div className="kya-grid">
        <div className="mx-auto w-full max-w-5xl px-4 sm:px-6 py-10 sm:py-14">
          <header>
            <p className="text-xs uppercase tracking-[0.22em] text-[#00F0FF]/80">
              Agent Owner Portal
            </p>
            <h1 className="mt-2 text-2xl sm:text-4xl font-semibold tracking-tight text-zinc-50">
              Fingerprint & Certificate Issuance
            </h1>
            <p className="mt-3 max-w-3xl text-sm sm:text-base text-zinc-400">
              Upload the agent bundle to compute <span className="text-zinc-200">codeHash</span>, bind it to your
              <span className="text-zinc-200"> system prompt</span>, register the agent, then mint a short-lived
              <span className="text-zinc-200"> certificate</span> for merchant verification.
            </p>
          </header>

          <main className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="kya-glass rounded-2xl px-5 py-5">
              <p className="text-xs uppercase tracking-wider text-zinc-400">Inputs</p>

              <div className="mt-4 grid grid-cols-1 gap-4">
                <div>
                  <label className="text-xs text-zinc-400">Admin API Key (required)</label>
                  <input
                    value={adminApiKey}
                    onChange={(e) => setAdminApiKey(e.target.value)}
                    className="mt-2 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-[#00F0FF]/40"
                    placeholder="KYA_ADMIN_API_KEY"
                  />
                </div>
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label className="text-xs text-zinc-400">Owner Name</label>
                    <input
                      value={ownerName}
                      onChange={(e) => setOwnerName(e.target.value)}
                      className="mt-2 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-[#2D5BFF]/40"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-zinc-400">Owner Email</label>
                    <input
                      value={ownerEmail}
                      onChange={(e) => setOwnerEmail(e.target.value)}
                      className="mt-2 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-[#2D5BFF]/40"
                    />
                  </div>
                </div>

                <div>
                  <label className="text-xs text-zinc-400">Agent Bundle (file to hash)</label>
                  <input
                    type="file"
                    onChange={(e) => setBundleFile(e.target.files?.[0] ?? null)}
                    className="mt-2 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none file:mr-3 file:rounded-lg file:border-0 file:bg-white/10 file:px-3 file:py-2 file:text-xs file:font-semibold file:text-zinc-100"
                  />
                  <p className="mt-2 text-xs text-zinc-500">
                    This hash is what you’ll embed into your agent’s metadata as <span className="font-mono">codeHash</span>.
                  </p>
                </div>

                <div>
                  <label className="text-xs text-zinc-400">System Prompt</label>
                  <textarea
                    value={systemPrompt}
                    onChange={(e) => setSystemPrompt(e.target.value)}
                    className="mt-2 w-full min-h-[92px] rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-[#2D5BFF]/40"
                  />
                </div>

                <div>
                  <label className="text-xs text-zinc-400">Version Tag</label>
                  <input
                    value={versionTag}
                    onChange={(e) => setVersionTag(e.target.value)}
                    className="mt-2 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-[#2D5BFF]/40"
                  />
                </div>

                <div className="flex flex-col sm:flex-row gap-3">
                  <button
                    onClick={() => void generateKeys()}
                    className="h-11 rounded-xl bg-[#00F0FF]/15 text-[#B8FDFF] border border-[#00F0FF]/30 hover:bg-[#00F0FF]/20 transition px-4 text-sm font-semibold"
                  >
                    1) Generate Keys
                  </button>
                  <button
                    onClick={() => void computeHashesAndFingerprint()}
                    className={cn(
                      "h-11 rounded-xl border transition px-4 text-sm font-semibold",
                      bundleFile
                        ? "bg-white/5 text-zinc-100 border-white/10 hover:bg-white/8"
                        : "bg-white/5 text-zinc-400 border-white/10 cursor-not-allowed",
                    )}
                    disabled={!bundleFile}
                  >
                    2) Compute Hashes
                  </button>
                  <button
                    onClick={() => void register()}
                    className={cn(
                      "h-11 rounded-xl border transition px-4 text-sm font-semibold",
                      publicJwk && codeHash
                        ? "bg-[#2D5BFF] text-white border-[#2D5BFF]/40 hover:bg-[#2D5BFF]/90"
                        : "bg-white/5 text-zinc-400 border-white/10 cursor-not-allowed",
                    )}
                    disabled={!publicJwk || !codeHash}
                  >
                    3) Register
                  </button>
                  <button
                    onClick={() => void issueCertificate()}
                    className={cn(
                      "h-11 rounded-xl border transition px-4 text-sm font-semibold",
                      fingerprint
                        ? "bg-[#2D5BFF]/15 text-[#AFC0FF] border-[#2D5BFF]/30 hover:bg-[#2D5BFF]/20"
                        : "bg-white/5 text-zinc-400 border-white/10 cursor-not-allowed",
                    )}
                    disabled={!fingerprint}
                  >
                    4) Issue Certificate
                  </button>
                </div>
              </div>
            </div>

            <div className="kya-glass rounded-2xl px-5 py-5">
              <p className="text-xs uppercase tracking-wider text-zinc-400">Outputs</p>

              <motion.div
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                className="mt-4 rounded-2xl border border-white/10 bg-black/30 p-4"
              >
                <p className="text-xs text-zinc-400">Status</p>
                <div className="mt-2 text-sm text-zinc-200">
                  {state.kind === "hashing" ? (
                    <span>Hashing…</span>
                  ) : state.kind === "registered" ? (
                    <span>Registered fingerprint: <span className="font-mono text-xs">{state.fingerprint}</span></span>
                  ) : state.kind === "certIssued" ? (
                    <span>Certificate issued for <span className="font-mono text-xs">{state.fingerprint}</span></span>
                  ) : state.kind === "error" ? (
                    <span className="text-[#FFB0B0]">{state.message}</span>
                  ) : (
                    <span>Ready.</span>
                  )}
                </div>
              </motion.div>

              <div className="mt-4 grid grid-cols-1 gap-3">
                <div className="rounded-2xl border border-white/10 bg-black/30 p-4">
                  <p className="text-xs text-zinc-400">codeHash</p>
                  <p className="mt-2 font-mono text-xs text-zinc-200 break-all">{codeHash || "—"}</p>
                </div>
                <div className="rounded-2xl border border-white/10 bg-black/30 p-4">
                  <p className="text-xs text-zinc-400">systemPromptHash</p>
                  <p className="mt-2 font-mono text-xs text-zinc-200 break-all">{systemPromptHash || "—"}</p>
                </div>
                <div className="rounded-2xl border border-white/10 bg-black/30 p-4">
                  <p className="text-xs text-zinc-400">versionHash</p>
                  <p className="mt-2 font-mono text-xs text-zinc-200 break-all">{versionHash || "—"}</p>
                </div>
                <div className="rounded-2xl border border-white/10 bg-black/30 p-4">
                  <p className="text-xs text-zinc-400">fingerprint</p>
                  <p className="mt-2 font-mono text-xs text-zinc-200 break-all">{fingerprint || "—"}</p>
                </div>
              </div>

              {metadataSnippet ? (
                <div className="mt-4 rounded-2xl border border-white/10 bg-black/30 p-4">
                  <p className="text-xs text-zinc-400">Agent metadata snippet</p>
                  <pre className="mt-3 whitespace-pre-wrap break-words text-xs text-zinc-200">
                    {JSON.stringify(metadataSnippet, null, 2)}
                  </pre>
                </div>
              ) : null}

              {state.kind === "certIssued" ? (
                <div className="mt-4 rounded-2xl border border-[#2D5BFF]/25 bg-[#2D5BFF]/5 p-4">
                  <p className="text-xs text-[#AFC0FF]">Agent Certificate (JWT)</p>
                  <pre className="mt-3 whitespace-pre-wrap break-words text-xs text-zinc-100">
                    {state.certificate}
                  </pre>
                  <p className="mt-3 text-xs text-zinc-400">
                    Embed this as runtime-presented credential (short-lived). Merchants verify it via <span className="font-mono">/api/cert/verify</span>.
                  </p>
                </div>
              ) : null}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}

