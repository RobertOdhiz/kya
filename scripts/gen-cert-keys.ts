/**
 * Generates an ES256 (P-256) JWK keypair for KYA certificate signing.
 *
 * Usage:
 *   node --loader tsx scripts/gen-cert-keys.ts
 *
 * Output: prints env var lines for `kya/.env`.
 */

async function main(): Promise<void> {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable.");

  const { publicKey, privateKey } = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );

  const publicJwk = await globalThis.crypto.subtle.exportKey("jwk", publicKey);
  const privateJwk = await globalThis.crypto.subtle.exportKey("jwk", privateKey);

  const issuer = "kya";
  const audience = "merchant";
  const kid = `kya-es256-${Date.now()}`;

  // eslint-disable-next-line no-console
  console.log(`KYA_CERT_ISSUER="${issuer}"`);
  // eslint-disable-next-line no-console
  console.log(`KYA_CERT_AUDIENCE="${audience}"`);
  // eslint-disable-next-line no-console
  console.log(`KYA_CERT_KID="${kid}"`);
  // eslint-disable-next-line no-console
  console.log(`KYA_CERT_PUBLIC_JWK='${JSON.stringify(publicJwk)}'`);
  // eslint-disable-next-line no-console
  console.log(`KYA_CERT_PRIVATE_JWK='${JSON.stringify(privateJwk)}'`);
}

main().catch((err) => {
  // eslint-disable-next-line no-console
  console.error(err);
  process.exitCode = 1;
});

