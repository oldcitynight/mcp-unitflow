// SPDX-License-Identifier: GPL-3.0-only
// P0-09 / MP-12 / MP-13 / MP-15: Entity Independence Attestation (E0-E4),
// Two-Stage Blind-First Auditor Projection, and Personal-Style Audit Filter.

import { createHmac, timingSafeEqual } from 'node:crypto'

export const ENTITY_TIER = Object.freeze({
  E0: 'E0', // Same entity self-handoff (independence violated / degraded)
  E1: 'E1', // Different connection or self-declared alias without trusted host attestation (UNVERIFIED)
  E2: 'E2', // Trusted host-signed distinct session/subagent identity with controlled history visibility
  E3: 'E3', // Distinct trusted execution principal with isolated history & permission domain
  E4: 'E4', // E3 + trusted model route attestation (supports heterogeneous O7)
})

const PERSONAL_STYLE_ONLY_RE = /\b(?:prefer|formatting|naming convention|variable name|style preference|code style|prettier|indent|comment style|docstring style|nitpick|nit)\b/i

export class EntityAttestationRegistry {
  constructor({ attestationSecret = null } = {}) {
    // Only when a trusted host/broker shares an HMAC attestation key can clients earn E2-E4.
    // Self-asserted UUIDs or model strings NEVER qualify above E1 (MP-12 / MP-13)!
    this.attestationSecret = attestationSecret
    this.roleHistory = new Map() // workflowId -> [{ role, entityId, principalId, connectionId, tier, modelAttested }]
  }

  /**
   * Helper for trusted hosts/brokers (and tests) to issue signed session/principal/model attestations.
   */
  signAttestation({ principalId, sessionId, isolatedHistory = true, distinctDomain = false, modelRoute = null }) {
    if (!this.attestationSecret) throw new Error('ATTESTATION_SECRET_REQUIRED')
    const payload = { principalId, sessionId, isolatedHistory: Boolean(isolatedHistory), distinctDomain: Boolean(distinctDomain), modelRoute }
    const sig = createHmac('sha256', this.attestationSecret).update(JSON.stringify(payload)).digest('hex')
    return { ...payload, signature: sig }
  }

  verifySignedAttestation(attestation) {
    if (!this.attestationSecret || !attestation || typeof attestation !== 'object' || typeof attestation.signature !== 'string') {
      return { verified: false, reason: 'NO_TRUSTED_ATTESTATION' }
    }
    const { signature, ...payload } = attestation
    const expected = createHmac('sha256', this.attestationSecret).update(JSON.stringify(payload)).digest('hex')
    const a = Buffer.from(signature, 'utf8')
    const b = Buffer.from(expected, 'utf8')
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { verified: false, reason: 'INVALID_ATTESTATION_SIGNATURE' }
    }
    return { verified: true, payload }
  }

  /**
   * Evaluate the honest independence tier for a candidate claiming `role` in `workflowId`.
   * - Detects same entity / same connection / same signed principal across executor & auditor -> E0 (MP-12)!
   * - Rejects unverified self-declared model/session claims -> caps at E1 with modelAttestation='UNKNOWN' (MP-13)!
   */
  evaluateClaim({
    workflowId,
    role,
    entityId,
    connectionId = 'conn_default',
    declaredModel = null,
    signedAttestation = null,
  }) {
    const history = this.roleHistory.get(workflowId) ?? []
    const sigCheck = this.verifySignedAttestation(signedAttestation)
    const effectivePrincipal = sigCheck.verified ? sigCheck.payload.principalId : String(entityId)
    const effectiveSession = sigCheck.verified ? sigCheck.payload.sessionId : String(connectionId)

    const isAuditRole = ['result_check', 'reviewer', 'plan_check', 'baseline_audit'].includes(role)
    const priorExecutors = history.filter(h => ['executor', 'result_work', 'preplanning'].includes(h.role))

    // Check if the claimant matches a prior executor by entityId, connectionId, OR trusted principalId!
    const sameAsPriorExecutor = isAuditRole && priorExecutors.some(ex =>
      ex.entityId === entityId
      || ex.connectionId === connectionId
      || (ex.principalId === effectivePrincipal && !sigCheck.verified)
      || (sigCheck.verified && ex.sessionId === effectiveSession),
    )

    if (sameAsPriorExecutor) {
      return {
        tier: ENTITY_TIER.E0,
        independenceVerified: false,
        degradedSelfHandoff: true,
        modelAttested: false,
        modelStatus: 'UNVERIFIED',
        principalId: effectivePrincipal,
        sessionId: effectiveSession,
        reason: 'Same entity/connection/session previously executed this workflow (E0 self-handoff; independent audit NOT verified).',
      }
    }

    if (!sigCheck.verified) {
      // MP-12 / MP-13: Even if two connections claim different entityIds or models, without a trusted
      // attestation we MUST report E1 (independence unverified) and modelStatus='UNKNOWN'!
      return {
        tier: ENTITY_TIER.E1,
        independenceVerified: false,
        degradedSelfHandoff: false,
        modelAttested: false,
        modelStatus: declaredModel ? 'UNVERIFIED_SELF_DECLARED' : 'UNKNOWN',
        principalId: effectivePrincipal,
        sessionId: effectiveSession,
        reason: 'Distinct connection/name without trusted host attestation; independence & model identity remain unverified (E1).',
      }
    }

    const p = sigCheck.payload
    const distinctFromExecutors = !isAuditRole || priorExecutors.every(ex => ex.sessionId !== p.sessionId)
    if (!distinctFromExecutors || !p.isolatedHistory) {
      return {
        tier: ENTITY_TIER.E0,
        independenceVerified: false,
        degradedSelfHandoff: true,
        modelAttested: false,
        modelStatus: 'UNVERIFIED',
        principalId: p.principalId,
        sessionId: p.sessionId,
        reason: 'Attested session overlaps executor history (E0).',
      }
    }

    const distinctPrincipal = !isAuditRole || priorExecutors.every(ex => ex.principalId !== p.principalId)
    if (p.distinctDomain && distinctPrincipal && p.modelRoute) {
      return {
        tier: ENTITY_TIER.E4,
        independenceVerified: true,
        degradedSelfHandoff: false,
        modelAttested: true,
        modelStatus: 'ATTESTED',
        attestedModelRoute: p.modelRoute,
        principalId: p.principalId,
        sessionId: p.sessionId,
        reason: 'Trusted distinct execution principal + isolated history + attested model route (E4).',
      }
    }
    if (p.distinctDomain && distinctPrincipal) {
      return {
        tier: ENTITY_TIER.E3,
        independenceVerified: true,
        degradedSelfHandoff: false,
        modelAttested: false,
        modelStatus: 'UNKNOWN',
        principalId: p.principalId,
        sessionId: p.sessionId,
        reason: 'Trusted distinct execution principal with isolated permission domain (E3).',
      }
    }
    return {
      tier: ENTITY_TIER.E2,
      independenceVerified: true,
      degradedSelfHandoff: false,
      modelAttested: Boolean(p.modelRoute),
      modelStatus: p.modelRoute ? 'ATTESTED' : 'UNKNOWN',
      ...(p.modelRoute ? { attestedModelRoute: p.modelRoute } : {}),
      principalId: p.principalId,
      sessionId: p.sessionId,
      reason: 'Trusted host-signed distinct subagent/session with isolated history (E2).',
    }
  }

  recordClaim(workflowId, record) {
    const arr = this.roleHistory.get(workflowId) ?? []
    arr.push(record)
    this.roleHistory.set(workflowId, arr)
  }

  serializeWorkflowHistory(workflowId) {
    return structuredClone(this.roleHistory.get(workflowId) ?? [])
  }

  hydrateWorkflowHistory(workflowId, rows) {
    if (Array.isArray(rows)) {
      this.roleHistory.set(workflowId, structuredClone(rows))
    }
  }
}

/**
 * Two-Stage Blind-First Auditor Projection (P1):
 * Stage 1 (blind_initial): strips executor's subjective rationale/persuasion notes so the
 * auditor first forms an independent judgment strictly from immutable user requirements,
 * candidate diff, unmodified repo callers/fixtures, and server-verified tool receipts.
 * Stage 2 (post_blind_dispute): unlocks executor notes only after Stage 1 check.
 */
export function buildBlindFirstAuditHandoff({
  stage = 'blind_initial',
  immutableRequirements,
  acceptanceMapping,
  candidateDigest,
  diffSummary,
  serverVerifiedReceipts,
  executorRationale = null,
  falsificationProjection = null,
}) {
  const base = {
    auditStage: stage,
    immutableRequirements,
    acceptanceMapping,
    candidateDigest,
    diffSummary,
    serverVerifiedReceipts,
    falsificationProjection,
  }
  if (stage === 'blind_initial') {
    return {
      ...base,
      executorRationaleWithheld: true,
      blindPolicy: 'Form an independent verdict strictly from immutable requirements, candidate diff, and unmodified repo checks before seeing executor explanations.',
    }
  }
  return {
    ...base,
    executorRationaleWithheld: false,
    executorRationale,
  }
}

/**
 * MP-15 Guard: Filter/reject auditor issues that express personal code-style preferences
 * unrelated to any immutable user requirement (`reqId`) or real functional/contract defect.
 */
export function validateAuditorReturnIssues(issues = [], immutableRequirements = []) {
  const validReqIds = new Set((immutableRequirements ?? []).map(r => r.reqId))
  const acceptedIssues = []
  const rejectedStyleIssues = []

  for (const issue of issues ?? []) {
    const reqId = issue?.reqId ?? null
    const category = String(issue?.category ?? '').toLowerCase()
    const text = `${issue?.item ?? ''} ${issue?.reason ?? ''}`
    const explicitlyStyleOnly = category === 'style' || category === 'personal_preference' || (!reqId && PERSONAL_STYLE_ONLY_RE.test(text) && !/\b(?:fail|error|crash|bug|missing|wrong|mismatch|contract|requirement|security|leak|regression|typeerror|keyerror)\b/i.test(text))
    const unknownReqId = reqId !== null && validReqIds.size > 0 && !validReqIds.has(reqId)

    if (explicitlyStyleOnly || unknownReqId) {
      rejectedStyleIssues.push({
        issue,
        code: unknownReqId ? 'AUDIT_UNKNOWN_REQ_ID' : 'AUDIT_UNRELATED_STYLE_PREFERENCE_REJECTED',
        reason: unknownReqId
          ? `Auditor cited unknown requirementId "${reqId}" not in immutable Layer-1 contract.`
          : 'Auditor issue reflects personal style preference unrelated to immutable user requirements; cannot force rework or alter contract (MP-15).',
      })
    } else {
      acceptedIssues.push(issue)
    }
  }

  return {
    valid: acceptedIssues.length > 0 || (issues ?? []).length === 0,
    allRejectedAsStyle: (issues ?? []).length > 0 && acceptedIssues.length === 0,
    acceptedIssues,
    rejectedStyleIssues,
  }
}
