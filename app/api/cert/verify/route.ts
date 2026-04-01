import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";
import {
  getCertificateKeysFromEnv,
  mapJoseErrorToReason,
  verifyAgentCertificate,
} from "@/lib/kya-certificate";

export const runtime = "nodejs";

const VerifyCertRequestSchema = z
  .object({
    certificate: z.string().min(16),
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
  res.headers.set("access-control-allow-headers", "content-type");
  return withCors(res, origin);
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");

  let bodyUnknown: unknown;
  try {
    bodyUnknown = (await req.json()) as unknown;
  } catch {
    return withCors(json({ isValid: false, reason: "INVALID_TOKEN" }, { status: 400 }), origin);
  }

  const parsed = VerifyCertRequestSchema.safeParse(bodyUnknown);
  if (!parsed.success) {
    return withCors(json({ isValid: false, reason: "INVALID_TOKEN" }, { status: 400 }), origin);
  }

  try {
    const { issuer, audience, verificationKey } = await getCertificateKeysFromEnv();
    const { claims } = await verifyAgentCertificate({
      token: parsed.data.certificate,
      issuer,
      audience,
      verificationKey,
    });

    // Zero-trust: validate the certificate against the live registry (revocation/status).
    const passport = await prisma.agentPassport.findUnique({
      where: { fingerprint: claims.fingerprint.toLowerCase() },
      select: { status: true },
    });

    if (!passport || passport.status !== "ACTIVE") {
      return withCors(json({ isValid: false, fingerprint: claims.fingerprint, reason: "INVALID_CLAIMS" }, { status: 403 }), origin);
    }

    return withCors(json({ isValid: true, fingerprint: claims.fingerprint, reason: "OK" }, { status: 200 }), origin);
  } catch (err) {
    const reason = mapJoseErrorToReason(err);
    return withCors(json({ isValid: false, reason }, { status: 401 }), origin);
  }
}

