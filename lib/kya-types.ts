import { z } from "zod";

export const AgentStatusSchema = z.enum(["ACTIVE", "SUSPENDED", "REVOKED"]);
export type AgentStatus = z.infer<typeof AgentStatusSchema>;

export const VerificationEventTypeSchema = z.enum([
  "API_HANDSHAKE",
  "STK_PUSH_REQUEST",
]);
export type VerificationEventType = z.infer<typeof VerificationEventTypeSchema>;

export const Base64UrlSchema = z
  .string()
  .min(1)
  .regex(/^[A-Za-z0-9_-]+$/, "Expected base64url string.");
export type Base64UrlString = z.infer<typeof Base64UrlSchema>;

export const HexSha256Schema = z
  .string()
  .regex(/^[a-f0-9]{64}$/i, "Expected 64-char hex SHA-256.");
export type HexSha256 = z.infer<typeof HexSha256Schema>;

export const VerifyPayloadSchema = z
  .object({
    eventType: VerificationEventTypeSchema,
    requestId: z.string().min(8).max(128),
    merchantId: z.string().min(2).max(128),
    // For demos / future policy: include amount and currency for STK push flows.
    amount: z.number().int().positive().max(1_000_000).optional(),
    currency: z.string().length(3).optional(),
    metadata: z.record(z.string(), z.string()).optional(),
  })
  .strict();
export type VerifyPayload = z.infer<typeof VerifyPayloadSchema>;

export const VerifyRequestSchema = z
  .object({
    fingerprint: z.string().regex(/^[a-f0-9]{64}$/i),
    signedIntent: Base64UrlSchema,
    payload: VerifyPayloadSchema,
    timestamp: z.number().int().positive(),
  })
  .strict();
export type VerifyRequest = z.infer<typeof VerifyRequestSchema>;

export const VerifyResponseSchema = z
  .object({
    isVerified: z.boolean(),
    trustScore: z.number().int().min(0).max(100),
  })
  .strict();
export type VerifyResponse = z.infer<typeof VerifyResponseSchema>;

