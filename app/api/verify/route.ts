import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";
import {
  importP256PublicKeyFromJwk,
  sha256Json,
  verifyIntent,
  type Base64UrlString,
} from "@/lib/kya-crypto";
import { VerifyRequestSchema, type VerifyResponse } from "@/lib/kya-types";

export const runtime = "nodejs";

const MAX_SKEW_MS = 60_000;

function json<T>(data: T, init?: ResponseInit): NextResponse {
  return NextResponse.json(data, init);
}

function withCors(res: NextResponse, origin: string | null): NextResponse {
  const allowed = process.env.KYA_ALLOWED_ORIGIN;
  if (allowed && origin === allowed) {
    res.headers.set("access-control-allow-origin", allowed);
    res.headers.set("vary", "origin");
  }
  return res;
}

export async function OPTIONS(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");
  const res = new NextResponse(null, { status: 204 });
  res.headers.set("access-control-allow-methods", "POST,OPTIONS");
  res.headers.set("access-control-allow-headers", "content-type");
  return withCors(res, origin);
}

function nowMs(): number {
  return Date.now();
}

function normalizeFingerprint(f: string): string {
  return f.toLowerCase();
}

function trustScoreFromChecks(params: {
  withinWindow: boolean;
  passportFound: boolean;
  statusOk: boolean;
  signatureOk: boolean;
}): number {
  // Conservative scoring: only full score when every check passes.
  if (
    params.withinWindow &&
    params.passportFound &&
    params.statusOk &&
    params.signatureOk
  ) {
    return 100;
  }
  // Partial signal is still useful for observability dashboards.
  let score = 0;
  if (params.withinWindow) score += 25;
  if (params.passportFound) score += 25;
  if (params.statusOk) score += 25;
  if (params.signatureOk) score += 25;
  return score;
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");
  const requestStartedAt = new Date();
  let parsed:
    | { ok: true; data: z.infer<typeof VerifyRequestSchema> }
    | { ok: false; error: string } = { ok: false, error: "invalid_request" };

  try {
    const body = (await req.json()) as unknown;
    const result = VerifyRequestSchema.safeParse(body);
    if (!result.success) {
      parsed = { ok: false, error: "invalid_request" };
    } else {
      parsed = { ok: true, data: result.data };
    }
  } catch {
    parsed = { ok: false, error: "invalid_json" };
  }

  // Fail closed with minimal response surface.
  if (!parsed.ok) {
    const response: VerifyResponse = { isVerified: false, trustScore: 0 };
    return withCors(json(response, { status: 400 }), origin);
  }

  const { fingerprint, signedIntent, payload, timestamp } = parsed.data;
  const fingerprintNorm = normalizeFingerprint(fingerprint);

  const ageMs = Math.abs(nowMs() - timestamp);
  const withinWindow = ageMs <= MAX_SKEW_MS;

  let passport:
    | {
        id: string;
        status: "ACTIVE" | "SUSPENDED" | "REVOKED";
        publicKeyJwk: unknown;
      }
    | null = null;

  try {
    passport = await prisma.agentPassport.findUnique({
      where: { fingerprint: fingerprintNorm },
      select: { id: true, status: true, publicKeyJwk: true },
    });
  } catch {
    // DB failure -> fail closed
    const response: VerifyResponse = { isVerified: false, trustScore: 0 };
    return withCors(json(response, { status: 503 }), origin);
  }

  const passportFound = passport !== null;
  const statusOk = passport?.status === "ACTIVE";

  let signatureOk = false;
  if (withinWindow && passportFound && statusOk && passport) {
    try {
      // Validate JWK shape loosely at runtime; SubtleCrypto will enforce constraints.
      const jwkSchema = z
        .object({
          kty: z.string(),
          crv: z.string().optional(),
          x: z.string().optional(),
          y: z.string().optional(),
        })
        .passthrough();

      const jwk = jwkSchema.parse(passport.publicKeyJwk) as JsonWebKey;
      const publicKey = await importP256PublicKeyFromJwk(jwk);
      signatureOk = await verifyIntent(
        publicKey,
        signedIntent as Base64UrlString,
        payload,
      );
    } catch {
      signatureOk = false;
    }
  }

  const isVerified = withinWindow && passportFound && statusOk && signatureOk;
  const trustScore = trustScoreFromChecks({
    withinWindow,
    passportFound,
    statusOk,
    signatureOk,
  });

  // Audit log (best-effort; never block response).
  try {
    const payloadHash = await sha256Json(payload);
    await prisma.verificationLog.create({
      data: {
        createdAt: requestStartedAt,
        agentPassportId: passport?.id ?? null,
        fingerprint: fingerprintNorm,
        eventType: payload.eventType,
        requestTimestamp: new Date(timestamp),
        payloadHash,
        isVerified,
        trustScore,
        failureReason: isVerified
          ? null
          : !withinWindow
            ? "REPLAY_WINDOW"
            : !passportFound
              ? "UNKNOWN_FINGERPRINT"
              : !statusOk
                ? "PASSPORT_NOT_ACTIVE"
                : "INVALID_SIGNATURE",
        requestIp: req.headers.get("x-forwarded-for") ?? null,
        userAgent: req.headers.get("user-agent") ?? null,
      },
    });
  } catch {
    // ignore
  }

  const response: VerifyResponse = { isVerified, trustScore };
  return withCors(json(response, { status: isVerified ? 200 : 401 }), origin);
}

