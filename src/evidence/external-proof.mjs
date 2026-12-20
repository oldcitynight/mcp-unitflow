// SPDX-License-Identifier: GPL-3.0-only
// F15 / P0-04 / MP-34: First-Class `external-role-v1` Proof Builder & Verifier.
// Strictly separated from `provider-trace-v1`: NEVER fabricates provider `finish='stop'`
// or synthetic token usage. Binds server-observed sandbox tool calls, immutable
// candidate digest, lease generation, intentHash, and entity independence tier.

import { createHash } from 'node:crypto'

export const EXTERNAL_ROLE_PROOF_TYPE = 'external-role-v1'
export const PROVIDER_TRACE_PROOF_TYPE = 'provider-trace-v1'

export function sha256Json(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

export function buildExternalRoleProof({
  workflowId,
  taskId,
  attemptId,
  contextVersion = 1,
  role,
  runId,
  leaseId,
  generation,
  submissionId,
  intentHash,
  handoffHash,
  entityTier = 'E1',
  entityId,
  entryBaselineDigest,
  candidateDigest,
  snapshotGeneration,
  serverToolEvents = [],
  canonicalResult,
  previousReport = null,
}) {
  if (!leaseId || !intentHash || !handoffHash || !Number.isSafeInteger(generation) || generation < 1) {
    throw Object.assign(new Error('EXTERNAL_PROOF_MISSING_LEASE_FIELDS'), { code: 'EXTERNAL_PROOF_INVALID' })
  }
  const events = []
  for (const ev of serverToolEvents) {
    if (!ev?.verifiedByServer) {
      throw Object.assign(new Error('EXTERNAL_PROOF_UNATTESTED_TOOL_EVENT'), { code: 'EXTERNAL_PROOF_INVALID' })
    }
    events.push({
      type: 'tool/call',
      data: { callId: ev.callId, name: ev.toolName, arguments: ev.arguments ?? {} },
    })
    events.push({
      type: ev.deferred ? 'tool/deferred' : 'tool/result',
      data: {
        callId: ev.callId,
        name: ev.toolName,
        content: ev.content ?? '',
        isError: Boolean(ev.isError),
        ...(ev.structuredVerification ? { structuredVerification: ev.structuredVerification } : {}),
      },
    })
  }

  const toolEventRoot = sha256Json(events)
  const receiptHash = sha256Json({
    handoffHash,
    generation,
    toolEventRoot,
    candidateDigest,
    canonicalResult,
  })

  return {
    proofType: EXTERNAL_ROLE_PROOF_TYPE,
    status: 'EXTERNAL_SUBMITTED',
    assembly: {
      task: { id: taskId, attemptId },
      contextVersion,
      contexts: [],
      inheritedReports: [],
    },
    handoff: {
      workflowId,
      role,
      runId,
      leaseId,
      generation,
      submissionId,
      intentHash,
      handoffHash,
      receiptHash,
      entityTier,
      entityId,
      entryBaselineDigest,
      candidateDigest,
      snapshotGeneration,
      toolEventRoot,
    },
    events,
    canonicalResult,
    ...(previousReport ? { previousReport } : {}),
  }
}

/**
 * Verify an execution proof envelope.
 * - Rejects any external submission masquerading as `provider-trace-v1` (e.g. client-injected
 *   `finish: 'stop'` without trusted server provider trace signing) -> MP-34!
 */
export function verifyExternalRoleProof(proof, expected = {}) {
  if (!proof || typeof proof !== 'object') {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_MISSING' }
  }
  if (proof.proofType === PROVIDER_TRACE_PROOF_TYPE || proof.requests !== undefined) {
    return {
      valid: false,
      errorCode: 'FORGED_PROVIDER_TRACE_REJECTED',
      reason: 'External MCP agents cannot submit provider-trace-v1 or claim native model finish=stop events.',
    }
  }
  if (proof.proofType !== EXTERNAL_ROLE_PROOF_TYPE || proof.status !== 'EXTERNAL_SUBMITTED') {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_TYPE_INVALID' }
  }
  const h = proof.handoff
  if (!h || !/^[a-f0-9]{64}$/.test(h.intentHash ?? '') || !/^[a-f0-9]{64}$/.test(h.handoffHash ?? '')) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_DIGEST_INVALID' }
  }
  if (expected.intentHash && h.intentHash !== expected.intentHash) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_INTENT_MISMATCH' }
  }
  if (expected.generation !== undefined && h.generation !== expected.generation) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_GENERATION_MISMATCH' }
  }
  if (expected.candidateDigest && h.candidateDigest !== expected.candidateDigest) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_CANDIDATE_MISMATCH' }
  }
  // Verify exact tool call/result pairing & recompute receiptHash
  const calls = new Set((proof.events ?? []).filter(e => e.type === 'tool/call').map(e => e.data.callId))
  const results = new Set((proof.events ?? []).filter(e => ['tool/result', 'tool/deferred'].includes(e.type)).map(e => e.data.callId))
  for (const cid of calls) {
    if (!results.has(cid)) {
      return { valid: false, errorCode: 'SUPERVISION_TOOL_OUTCOME_UNKNOWN', callId: cid }
    }
  }
  const recomputedToolRoot = sha256Json(proof.events ?? [])
  if (recomputedToolRoot !== h.toolEventRoot) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_TOOL_ROOT_TAMPERED' }
  }
  const recomputedReceipt = sha256Json({
    handoffHash: h.handoffHash,
    generation: h.generation,
    toolEventRoot: recomputedToolRoot,
    candidateDigest: h.candidateDigest,
    canonicalResult: proof.canonicalResult,
  })
  if (recomputedReceipt !== h.receiptHash) {
    return { valid: false, errorCode: 'EXTERNAL_PROOF_RECEIPT_TAMPERED' }
  }
  return {
    valid: true,
    proofType: EXTERNAL_ROLE_PROOF_TYPE,
    entityTier: h.entityTier,
    receiptHash: h.receiptHash,
    toolEventCount: calls.size,
  }
}
