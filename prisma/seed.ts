import { PrismaClient, type Prisma } from "@prisma/client";
import { generateAgentFingerprint, type Sha256Hex } from "../lib/kya-crypto";

const prisma = new PrismaClient();

function asSha256Hex(v: string): Sha256Hex {
  if (!/^[a-f0-9]{64}$/i.test(v)) {
    throw new Error("Expected 64-char hex string.");
  }
  return v.toLowerCase() as Sha256Hex;
}

async function generateP256KeyPairJwk(): Promise<{
  publicJwk: Prisma.InputJsonValue;
}> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto not available for seed generation.");
  }
  const { publicKey } = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    // For keypair generation, usages apply to the private key. ECDSA private keys must include `sign`,
    // and public keys are implicitly usable for `verify`.
    ["sign"],
  );
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", publicKey);
  return { publicJwk: jwk as unknown as Prisma.InputJsonValue };
}

async function main(): Promise<void> {
  const owner = await prisma.humanOwner.upsert({
    where: { email: "owner@kya.local" },
    update: {},
    create: {
      fullName: "Robert AgentOwner",
      email: "owner@kya.local",
      phoneE164: "+15555550100",
      countryCode: "US",
      kycLevel: 2,
      kycVerifiedAt: new Date(),
    },
  });

  const codeHash = asSha256Hex("a".repeat(64));
  const systemPrompt = "You are a verified payments agent. Follow merchant policies.";
  const systemPromptHash = asSha256Hex("b".repeat(64));
  const versionHash = asSha256Hex("c".repeat(64));

  const fingerprint = await generateAgentFingerprint(owner.id, codeHash, systemPrompt);
  const { publicJwk } = await generateP256KeyPairJwk();

  await prisma.agentPassport.upsert({
    where: { fingerprint },
    update: {
      status: "ACTIVE",
      versionHash,
      codeHash,
      systemPromptHash,
      publicKeyJwk: publicJwk,
      limits: { maxAmount: 5000, currency: "USD", perMinute: 10 },
    },
    create: {
      ownerId: owner.id,
      fingerprint,
      status: "ACTIVE",
      versionHash,
      codeHash,
      systemPromptHash,
      publicKeyJwk: publicJwk,
      limits: { maxAmount: 5000, currency: "USD", perMinute: 10 },
    },
  });

  // eslint-disable-next-line no-console
  console.log("Seeded demo HumanOwner + AgentPassport.");
}

main()
  .catch(async (err) => {
    // eslint-disable-next-line no-console
    console.error(err);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });

