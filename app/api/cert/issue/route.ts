import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";
import { issueAgentCertificate, getCertificateKeysFromEnv } from "@/lib/kya-certificate";

export const runtime = "nodejs";

const IssueRequestSchema = z
  .object({
    fingerprint: z.string().regex(/^[a-f0-9]{64}$/i),
    // Optional: override TTL for demos; capped server-side.
    ttlSeconds: z.number().int().positive().max(3600).optional(),
  })
  .strict();

function json(data: unknown, init?: ResponseInit): NextResponse {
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
  res.headers.set("access-control-allow-headers", "content-type,x-kya-admin-key");
  return withCors(res, origin);
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");
  const apiKey = req.headers.get("x-kya-admin-key");
  if (!process.env.KYA_ADMIN_API_KEY || apiKey !== process.env.KYA_ADMIN_API_KEY) {
    return withCors(json({ ok: false }, { status: 401 }), origin);
  }

  let bodyUnknown: unknown;
  try {
    bodyUnknown = (await req.json()) as unknown;
  } catch {
    return withCors(json({ ok: false }, { status: 400 }), origin);
  }

  const parsed = IssueRequestSchema.safeParse(bodyUnknown);
  if (!parsed.success) {
    return withCors(json({ ok: false }, { status: 400 }), origin);
  }

  const fingerprint = parsed.data.fingerprint.toLowerCase();
  const ttlSeconds = parsed.data.ttlSeconds ?? 900;

  const passport = await prisma.agentPassport.findUnique({
    where: { fingerprint },
    select: {
      id: true,
      status: true,
      fingerprint: true,
      publicKeyJwk: true,
      limits: true,
      versionHash: true,
    },
  });

  if (!passport || passport.status !== "ACTIVE") {
    return withCors(json({ ok: false }, { status: 403 }), origin);
  }

  try {
    const { issuer, audience, kid, signingKey } = await getCertificateKeysFromEnv();
    const cert = await issueAgentCertificate({
      issuer,
      audience,
      subject: passport.id,
      ttlSeconds,
      keyId: kid,
      signingKey,
      claims: {
        fingerprint: passport.fingerprint,
        publicKeyJwk: passport.publicKeyJwk as unknown as { kty: string },
        limits: passport.limits as Record<string, unknown>,
        versionHash: passport.versionHash,
      },
    });

    return withCors(json({ ok: true, certificate: cert }, { status: 200 }), origin);
  } catch {
    return withCors(json({ ok: false }, { status: 500 }), origin);
  }
}

