import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";
import type { Prisma } from "@prisma/client";
import { generateAgentFingerprint, type Sha256Hex } from "@/lib/kya-crypto";

export const runtime = "nodejs";

const RegisterRequestSchema = z
  .object({
    owner: z.object({
      fullName: z.string().min(2).max(200),
      email: z.string().email().max(320),
    }),
    codeHash: z.string().regex(/^[a-f0-9]{64}$/i),
    systemPrompt: z.string().min(1).max(20_000),
    systemPromptHash: z.string().regex(/^[a-f0-9]{64}$/i),
    versionHash: z.string().regex(/^[a-f0-9]{64}$/i),
    publicKeyJwk: z.object({ kty: z.string() }).passthrough(),
    limits: z.record(z.string(), z.unknown()).optional(),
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

function requireAdmin(req: NextRequest): boolean {
  const key = req.headers.get("x-kya-admin-key");
  return Boolean(process.env.KYA_ADMIN_API_KEY) && key === process.env.KYA_ADMIN_API_KEY;
}

export async function OPTIONS(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");
  const res = new NextResponse(null, { status: 204 });
  res.headers.set("access-control-allow-methods", "POST,OPTIONS");
  res.headers.set(
    "access-control-allow-headers",
    "content-type,x-kya-admin-key",
  );
  return withCors(res, origin);
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const origin = req.headers.get("origin");
  if (!requireAdmin(req)) {
    return withCors(json({ ok: false }, { status: 401 }), origin);
  }

  let bodyUnknown: unknown;
  try {
    bodyUnknown = (await req.json()) as unknown;
  } catch {
    return withCors(json({ ok: false }, { status: 400 }), origin);
  }

  const parsed = RegisterRequestSchema.safeParse(bodyUnknown);
  if (!parsed.success) {
    return withCors(json({ ok: false }, { status: 400 }), origin);
  }

  const { owner, codeHash, systemPrompt, systemPromptHash, versionHash, publicKeyJwk, limits } =
    parsed.data;

  try {
    const ownerRow = await prisma.humanOwner.upsert({
      where: { email: owner.email },
      update: { fullName: owner.fullName },
      create: { fullName: owner.fullName, email: owner.email, kycLevel: 1 },
      select: { id: true },
    });

    const fingerprint = await generateAgentFingerprint(
      ownerRow.id,
      codeHash.toLowerCase() as Sha256Hex,
      systemPrompt,
    );

    const publicKeyJwkJson = publicKeyJwk as unknown as Prisma.InputJsonValue;
    const limitsJson = (limits ?? {
      maxAmount: 5000,
      currency: "USD",
      perMinute: 10,
    }) as unknown as Prisma.InputJsonValue;

    await prisma.agentPassport.upsert({
      where: { fingerprint },
      update: {
        status: "ACTIVE",
        versionHash: versionHash.toLowerCase(),
        codeHash: codeHash.toLowerCase(),
        systemPromptHash: systemPromptHash.toLowerCase(),
        publicKeyJwk: publicKeyJwkJson,
        limits: limitsJson,
      },
      create: {
        ownerId: ownerRow.id,
        fingerprint,
        status: "ACTIVE",
        versionHash: versionHash.toLowerCase(),
        codeHash: codeHash.toLowerCase(),
        systemPromptHash: systemPromptHash.toLowerCase(),
        publicKeyJwk: publicKeyJwkJson,
        limits: limitsJson,
      },
    });

    return withCors(json({ ok: true, fingerprint }, { status: 200 }), origin);
  } catch {
    return withCors(json({ ok: false }, { status: 500 }), origin);
  }
}

