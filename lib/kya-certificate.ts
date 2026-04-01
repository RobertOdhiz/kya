import { z } from "zod";
import {
  SignJWT,
  jwtVerify,
  importJWK,
  type JWTPayload,
  errors as JoseErrors,
} from "jose";

type JoseKey = CryptoKey;
/**
 * KYA Agent Certificate (JWT)
 *
 * Security reasoning:
 * - Certificate is signed by KYA (issuer) so merchants can verify authenticity offline.
 * - Certificate is still checked against the live registry at verification time to enforce revocation
 *   (zero-trust: possession ≠ authorization).
 * - Short lifetimes reduce blast radius if a certificate leaks.
 */

export const AgentCertificateClaimsSchema = z
  .object({
    // Registry binding
    fingerprint: z.string().regex(/^[a-f0-9]{64}$/i),

    // Public key material the merchant will use to verify intents (JWK)
    publicKeyJwk: z.object({ kty: z.string() }).passthrough(),

    // Optional policy snapshot (advisory; enforce policy server-side too)
    limits: z.record(z.string(), z.unknown()).optional(),

    // Versioning / provenance
    versionHash: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
  })
  .strict();

export type AgentCertificateClaims = z.infer<typeof AgentCertificateClaimsSchema>;

export const AgentCertificateVerifyResultSchema = z
  .object({
    isValid: z.boolean(),
    fingerprint: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
    reason: z
      .enum([
        "OK",
        "INVALID_TOKEN",
        "INVALID_SIGNATURE",
        "EXPIRED",
        "NOT_YET_VALID",
        "INVALID_CLAIMS",
        "WRONG_ISSUER",
        "WRONG_AUDIENCE",
      ])
      .optional(),
  })
  .strict();

export type AgentCertificateVerifyResult = z.infer<
  typeof AgentCertificateVerifyResultSchema
>;

export interface IssueAgentCertificateParams {
  issuer: string;
  audience: string;
  subject: string; // e.g., agentPassportId
  ttlSeconds: number; // keep short, e.g. 300-3600
  claims: AgentCertificateClaims;
  signingKey: JoseKey;
  keyId: string; // for rotation
}

export async function issueAgentCertificate(
  params: IssueAgentCertificateParams,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const parsedClaims = AgentCertificateClaimsSchema.parse(params.claims);

  const jwt = await new SignJWT(parsedClaims satisfies JWTPayload)
    .setProtectedHeader({ alg: "ES256", kid: params.keyId, typ: "JWT" })
    .setIssuer(params.issuer)
    .setAudience(params.audience)
    .setSubject(params.subject)
    .setIssuedAt(now)
    .setNotBefore(now - 5) // small clock skew tolerance
    .setExpirationTime(now + params.ttlSeconds)
    .setJti(crypto.randomUUID())
    .sign(params.signingKey);

  return jwt;
}

export interface VerifyAgentCertificateParams {
  token: string;
  issuer: string;
  audience: string;
  verificationKey: JoseKey;
}

export async function verifyAgentCertificate(
  params: VerifyAgentCertificateParams,
): Promise<{ claims: AgentCertificateClaims; protectedHeader: { kid?: string } }> {
  const { payload, protectedHeader } = await jwtVerify(params.token, params.verificationKey, {
    issuer: params.issuer,
    audience: params.audience,
  });
  const claims = AgentCertificateClaimsSchema.parse(payload);
  return { claims, protectedHeader: { kid: protectedHeader.kid } };
}

/**
 * Env-based helper (recommended for KYA server endpoints).
 * Expects:
 * - `KYA_CERT_ISSUER`
 * - `KYA_CERT_AUDIENCE`
 * - `KYA_CERT_PRIVATE_JWK` (ES256)
 * - `KYA_CERT_PUBLIC_JWK` (ES256)
 * - `KYA_CERT_KID`
 */
export async function getCertificateKeysFromEnv(): Promise<{
  issuer: string;
  audience: string;
  kid: string;
  signingKey: JoseKey;
  verificationKey: JoseKey;
}> {
  const issuer = process.env.KYA_CERT_ISSUER;
  const audience = process.env.KYA_CERT_AUDIENCE;
  const kid = process.env.KYA_CERT_KID;
  const priv = process.env.KYA_CERT_PRIVATE_JWK;
  const pub = process.env.KYA_CERT_PUBLIC_JWK;

  if (!issuer || !audience || !kid || !priv || !pub) {
    throw new Error("Missing certificate env vars (KYA_CERT_*).");
  }

  const privJwk = JSON.parse(priv) as JsonWebKey;
  const pubJwk = JSON.parse(pub) as JsonWebKey;

  const signingKey = (await importJWK(privJwk, "ES256")) as CryptoKey;
  const verificationKey = (await importJWK(pubJwk, "ES256")) as CryptoKey;
  return { issuer, audience, kid, signingKey, verificationKey };
}

export function mapJoseErrorToReason(err: unknown): AgentCertificateVerifyResult["reason"] {
  if (err instanceof JoseErrors.JWTExpired) return "EXPIRED";
  // jose v6 uses JWTClaimValidationFailed for nbf/iat/aud/iss validation failures.
  if (err instanceof JoseErrors.JWTClaimValidationFailed) return "INVALID_CLAIMS";
  if (err instanceof JoseErrors.JOSEError) return "INVALID_SIGNATURE";
  return "INVALID_TOKEN";
}

