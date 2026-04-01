-- CreateEnum
CREATE TYPE "AgentStatus" AS ENUM ('ACTIVE', 'SUSPENDED', 'REVOKED');

-- CreateEnum
CREATE TYPE "VerificationEventType" AS ENUM ('API_HANDSHAKE', 'STK_PUSH_REQUEST');

-- CreateTable
CREATE TABLE "HumanOwner" (
    "id" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "fullName" VARCHAR(200) NOT NULL,
    "email" VARCHAR(320) NOT NULL,
    "phoneE164" VARCHAR(32),
    "countryCode" VARCHAR(2),
    "governmentId" VARCHAR(64),
    "kycLevel" INTEGER NOT NULL DEFAULT 0,
    "kycVerifiedAt" TIMESTAMP(3),

    CONSTRAINT "HumanOwner_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AgentPassport" (
    "id" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "ownerId" TEXT NOT NULL,
    "fingerprint" VARCHAR(64) NOT NULL,
    "status" "AgentStatus" NOT NULL DEFAULT 'ACTIVE',
    "versionHash" VARCHAR(64) NOT NULL,
    "codeHash" VARCHAR(64) NOT NULL,
    "systemPromptHash" VARCHAR(64) NOT NULL,
    "publicKeyJwk" JSONB NOT NULL,
    "limits" JSONB NOT NULL,

    CONSTRAINT "AgentPassport_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "VerificationLog" (
    "id" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "agentPassportId" TEXT,
    "fingerprint" VARCHAR(64),
    "eventType" "VerificationEventType" NOT NULL,
    "requestTimestamp" TIMESTAMP(3) NOT NULL,
    "payloadHash" VARCHAR(64) NOT NULL,
    "isVerified" BOOLEAN NOT NULL,
    "trustScore" INTEGER NOT NULL,
    "failureReason" VARCHAR(200),
    "requestIp" VARCHAR(64),
    "userAgent" VARCHAR(256),

    CONSTRAINT "VerificationLog_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "HumanOwner_email_key" ON "HumanOwner"("email");

-- CreateIndex
CREATE INDEX "HumanOwner_email_idx" ON "HumanOwner"("email");

-- CreateIndex
CREATE UNIQUE INDEX "AgentPassport_fingerprint_key" ON "AgentPassport"("fingerprint");

-- CreateIndex
CREATE INDEX "AgentPassport_fingerprint_idx" ON "AgentPassport"("fingerprint");

-- CreateIndex
CREATE INDEX "AgentPassport_ownerId_idx" ON "AgentPassport"("ownerId");

-- CreateIndex
CREATE INDEX "AgentPassport_status_idx" ON "AgentPassport"("status");

-- CreateIndex
CREATE INDEX "VerificationLog_fingerprint_createdAt_idx" ON "VerificationLog"("fingerprint", "createdAt");

-- CreateIndex
CREATE INDEX "VerificationLog_agentPassportId_createdAt_idx" ON "VerificationLog"("agentPassportId", "createdAt");

-- CreateIndex
CREATE INDEX "VerificationLog_eventType_createdAt_idx" ON "VerificationLog"("eventType", "createdAt");

-- AddForeignKey
ALTER TABLE "AgentPassport" ADD CONSTRAINT "AgentPassport_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "HumanOwner"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VerificationLog" ADD CONSTRAINT "VerificationLog_agentPassportId_fkey" FOREIGN KEY ("agentPassportId") REFERENCES "AgentPassport"("id") ON DELETE SET NULL ON UPDATE CASCADE;
