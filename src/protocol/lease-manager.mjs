// SPDX-License-Identifier: GPL-3.0-only
// F13 / F14 / P0-03 / MP-16..MP-25: Monotonic-Generation Fencing-Token Role Lease Manager.
// Implements the full Role Lease State Machine:
//   PREPARED -> OFFERED -> CLAIMED (renew) -> SUBMITTED -> VALIDATING -> COMMITTED | REJECTED
//   Side exits: EXPIRED | REVOKED | CANCELLED | STALE | RECONCILE_REQUIRED
// Enforces:
//   - Three-layer immutable digest: H_intent, H_handoff, H_receipt
//   - Exactly one active holder per handoff (MP-17 atomic SQLite tx)
//   - Monotonic generation fencing rejecting stale/disconnected entities (MP-18)
//   - Idempotent submission key (workflowId, invocationId, stepId, runId, generation, submissionId) (MP-21)
//   - Separate mutable heartbeat table never mutating sealed_role_records (MP-25)
//   - Pending mutating tool crash detection -> RECONCILE_REQUIRED (MP-19)

import { randomUUID } from 'node:crypto'
import { sha256Json } from '../evidence/external-proof.mjs'

export const ROLE_TOOLS = Object.freeze({
  preplanning: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_workspace_diff', 'unitflow_role_submit']),
  reviewer: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_workspace_diff', 'unitflow_evidence_get', 'unitflow_role_submit']),
  unit_router: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_role_submit']),
  executor: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_workspace_diff', 'unitflow_write', 'unitflow_edit', 'unitflow_apply_patch', 'unitflow_bash', 'unitflow_probe', 'unitflow_evidence_get', 'unitflow_role_submit']),
  result_work: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_workspace_diff', 'unitflow_write', 'unitflow_edit', 'unitflow_apply_patch', 'unitflow_bash', 'unitflow_probe', 'unitflow_evidence_get', 'unitflow_role_submit']),
  result_check: Object.freeze(['unitflow_read', 'unitflow_grep', 'unitflow_glob', 'unitflow_workspace_status', 'unitflow_workspace_diff', 'unitflow_bash', 'unitflow_probe', 'unitflow_evidence_get', 'unitflow_role_submit']),
  result_repair: Object.freeze(['unitflow_evidence_get', 'unitflow_workspace_status', 'unitflow_role_submit']),
  task_reporter: Object.freeze(['unitflow_evidence_get', 'unitflow_workspace_status', 'unitflow_role_submit']),
})

export const ROLE_AUTHORITY = Object.freeze({
  preplanning: 'read-only',
  reviewer: 'read-only',
  unit_router: 'read-only',
  executor: 'workspace-write',
  result_work: 'workspace-write',
  result_check: 'read-only',
  result_repair: 'read-only',
  task_reporter: 'read-only',
})

export class RoleLeaseManager {
  constructor({ store, entityRegistry, defaultLeaseTtlMs = 120000 }) {
    this.store = store
    this.entityRegistry = entityRegistry
    this.defaultLeaseTtlMs = defaultLeaseTtlMs
  }

  /**
   * Offer a frozen immutable role handoff (idempotent on `runId` so restarts NEVER duplicate dispatches -> MP-16!).
   */
  offerRole({
    workflowId,
    invocationId = 'inv_1',
    stepId,
    role,
    runId,
    contractRev,
    accRev,
    entryBaselineDigest,
    immutableIntent,
    handoffMaterial,
    allowedPaths = null,
    explicitHandoffId = null,
    explicitIntentHash = null,
    allowedToolsOverride = null,
  }) {
    return this.store.tx(() => {
      const staleReusable = existing => existing && (existing.state === 'STALE' || existing.state === 'REVOKED')
      const byId = explicitHandoffId ? this.store.getHandoff(explicitHandoffId) : null
      if (byId && !staleReusable(byId)) return { created: false, handoff: byId }
      const existingByRun = this.store.getHandoffByRunId(runId)
      if (existingByRun && !staleReusable(existingByRun)) {
        return { created: false, handoff: existingByRun }
      }
      const reused = byId ?? existingByRun
      const authority = ROLE_AUTHORITY[role] ?? 'read-only'
      const allowedTools = Array.isArray(allowedToolsOverride) && allowedToolsOverride.length
        ? [...new Set([...allowedToolsOverride, 'unitflow_role_submit'])]
        : [...(ROLE_TOOLS[role] ?? ['unitflow_role_submit'])]
      const intentPayload = {
        workflowId,
        invocationId,
        stepId,
        role,
        runId,
        contractRev,
        accRev,
        entryBaselineDigest,
        authority,
        allowedPaths,
        ...immutableIntent,
      }
      const intentHash = (typeof explicitIntentHash === 'string' && /^[a-f0-9]{64}$/.test(explicitIntentHash))
        ? explicitIntentHash
        : sha256Json(intentPayload)
      const handoffPayload = {
        protocol: 'unitflow.role-handoff.v1',
        intentHash,
        role,
        authority,
        allowedTools,
        allowedPaths,
        contractRev,
        accRev,
        entryBaselineDigest,
        material: handoffMaterial,
        submitTool: 'unitflow_role_submit',
      }
      const handoffHash = sha256Json(handoffPayload)
      if (reused) {
        this.store.db.prepare(`
          UPDATE handoffs
          SET contract_rev = ?, acc_rev = ?, intent_hash = ?, handoff_hash = ?,
              intent_json = ?, handoff_json = ?, state = 'OFFERED', updated_at = ?
          WHERE handoff_id = ?
        `).run(
          contractRev,
          accRev,
          intentHash,
          handoffHash,
          JSON.stringify(intentPayload),
          JSON.stringify(handoffPayload),
          Date.now(),
          reused.handoffId,
        )
        return { created: true, reofferedFromStale: true, handoff: this.store.getHandoff(reused.handoffId) }
      }
      const now = Date.now()
      const handoffId = explicitHandoffId || `ho_${randomUUID().slice(0, 12)}`
      const row = {
        handoffId,
        workflowId,
        invocationId,
        stepId,
        role,
        runId,
        generation: 0,
        state: 'OFFERED',
        authority,
        contractRev,
        accRev,
        intentHash,
        handoffHash,
        entryBaselineDigest,
        intent: intentPayload,
        handoff: handoffPayload,
        createdAt: now,
        updatedAt: now,
      }
      this.store.insertHandoff(row)
      return { created: true, handoff: this.store.getHandoff(handoffId) }
    })
  }

  /**
   * Atomically claim an OFFERED (or EXPIRED) role handoff with monotonic `generation` fencing token (MP-17, MP-18).
   */
  claimRole({
    handoffId,
    entityId,
    connectionId = 'conn_default',
    declaredModel = null,
    signedAttestation = null,
    principalSub = null,
    ttlMs = this.defaultLeaseTtlMs,
    now = Date.now(),
  }) {
    return this.store.tx(() => {
      const ho = this.store.getHandoff(handoffId)
      if (!ho) return { claimed: false, errorCode: 'HANDOFF_NOT_FOUND' }

      // Check for unresolved mutating tool crash before allowing any new claim (MP-19!)
      const pendingMutating = this.store.listPendingMutatingTools(handoffId)
      if (pendingMutating.length > 0) {
        this.store.markPendingToolsReconcileRequired(handoffId)
        this.store.updateHandoffState(handoffId, 'RECONCILE_REQUIRED')
        return {
          claimed: false,
          errorCode: 'RECONCILE_REQUIRED',
          pendingMutatingTools: pendingMutating,
          reason: 'Unpersisted mutating tool side effects detected; blind replay forbidden until reconciliation.',
        }
      }

      if (['COMMITTED', 'REVOKED', 'CANCELLED', 'STALE', 'RECONCILE_REQUIRED'].includes(ho.state)) {
        return { claimed: false, errorCode: 'HANDOFF_NOT_CLAIMABLE', state: ho.state }
      }

      const active = this.store.getActiveLeaseForHandoff(handoffId)
      if (active) {
        if (active.expiresAt > now) {
          // Exactly one active holder (MP-17)!
          return {
            claimed: false,
            errorCode: 'HANDOFF_ALREADY_CLAIMED',
            activeGeneration: active.generation,
            expiresAt: active.expiresAt,
          }
        }
        // Expired -> fence off old generation cleanly (MP-18)
        this.store.updateLeaseStatus(active.leaseId, 'EXPIRED')
      }

      const attestation = this.entityRegistry.evaluateClaim({
        workflowId: ho.workflowId,
        role: ho.role,
        entityId,
        connectionId,
        declaredModel,
        signedAttestation,
      })

      const nextGen = ho.generation + 1
      const leaseId = `lease_${randomUUID().slice(0, 12)}`
      const lease = {
        leaseId,
        handoffId,
        workflowId: ho.workflowId,
        role: ho.role,
        generation: nextGen,
        entityId: String(entityId),
        entityTier: attestation.tier,
        connectionId: String(connectionId),
        principalSub: principalSub ? String(principalSub) : '',
        status: 'ACTIVE',
        renewCount: 0,
        claimedAt: now,
        lastHeartbeatAt: now,
        expiresAt: now + Math.min(3600_000, Math.max(1000, Number(ttlMs) || this.defaultLeaseTtlMs)),
      }
      this.store.insertLease(lease)
      this.store.updateHandoffState(handoffId, 'CLAIMED', nextGen)
      this.entityRegistry.recordClaim(ho.workflowId, {
        role: ho.role,
        entityId: String(entityId),
        principalId: attestation.principalId,
        sessionId: attestation.sessionId,
        connectionId: String(connectionId),
        tier: attestation.tier,
        modelAttested: attestation.modelAttested,
      })

      return {
        claimed: true,
        lease,
        attestation,
        handoff: this.store.getHandoff(handoffId),
      }
    })
  }

  /**
   * Verify that a lease + generation fencing token is currently active, non-expired,
   * and authorized for `toolName` (MP-07 / MP-18 / MP-22).
   */
  authorizeLeaseTool({ leaseId, generation, toolName, currentContractRev, currentAccRev, principalSub = null, now = Date.now() }) {
    const lease = this.store.getLease(leaseId)
    if (!lease) return { authorized: false, errorCode: 'LEASE_NOT_FOUND' }
    // S-P0-4: End-to-end verified token principal (`sub`) <-> lease ownership enforcement!
    if (lease.principalSub && principalSub !== null && lease.principalSub !== String(principalSub)) {
      return {
        authorized: false,
        errorCode: 'LEASE_PRINCIPAL_MISMATCH',
        reason: 'Verified token principal does not own this active lease.',
      }
    }
    const ho = this.store.getHandoff(lease.handoffId)
    if (!ho) return { authorized: false, errorCode: 'HANDOFF_NOT_FOUND' }

    if (ho.state !== 'CLAIMED') {
      return { authorized: false, errorCode: 'HANDOFF_NOT_ACTIVE', state: ho.state }
    }
    if (lease.status !== 'ACTIVE') {
      return { authorized: false, errorCode: 'LEASE_NOT_ACTIVE', status: lease.status }
    }
    if (generation !== lease.generation || lease.generation !== ho.generation) {
      return {
        authorized: false,
        errorCode: 'LEASE_GENERATION_STALE',
        suppliedGeneration: generation,
        currentGeneration: ho.generation,
      }
    }
    if (lease.expiresAt <= now) {
      this.store.updateLeaseStatus(leaseId, 'EXPIRED')
      this.store.updateHandoffState(ho.handoffId, 'EXPIRED')
      return { authorized: false, errorCode: 'LEASE_EXPIRED' }
    }
    if (currentContractRev !== undefined && (ho.contractRev !== currentContractRev || ho.accRev !== currentAccRev)) {
      this.store.updateLeaseStatus(leaseId, 'STALE')
      this.store.updateHandoffState(ho.handoffId, 'STALE')
      return {
        authorized: false,
        errorCode: 'CONTRACT_REVISION_STALE',
        handoffRev: `${ho.contractRev}.${ho.accRev}`,
        currentRev: `${currentContractRev}.${currentAccRev}`,
      }
    }
    if (toolName && !ho.handoff.allowedTools.includes(toolName)) {
      return {
        authorized: false,
        errorCode: 'ROLE_TOOL_UNAUTHORIZED',
        role: ho.role,
        toolName,
        allowedTools: ho.handoff.allowedTools,
      }
    }
    return { authorized: true, lease, handoff: ho }
  }

  /**
   * Renew lease TTL in the mutable `active_leases` table ONLY.
   * If handoff is already COMMITTED/sealed, returns cleanly without touching `sealed_role_records` (MP-25!).
   */
  renewLease({ leaseId, generation, ttlMs = this.defaultLeaseTtlMs, principalSub = null, now = Date.now() }) {
    return this.store.tx(() => {
      const lease = this.store.getLease(leaseId)
      if (!lease) return { renewed: false, errorCode: 'LEASE_NOT_FOUND' }
      if (lease.principalSub && principalSub !== null && lease.principalSub !== String(principalSub)) {
        return { renewed: false, errorCode: 'LEASE_PRINCIPAL_MISMATCH' }
      }
      const ho = this.store.getHandoff(lease.handoffId)
      if (!ho) return { renewed: false, errorCode: 'HANDOFF_NOT_FOUND' }
      if (ho.state === 'COMMITTED') {
        // Sealed record is strictly immutable — late heartbeat does NOT mutate sealed record (MP-25!)
        return { renewed: false, errorCode: 'HANDOFF_ALREADY_COMMITTED', sealedUnchanged: true }
      }
      if (lease.status !== 'ACTIVE' || lease.generation !== generation || ho.generation !== generation) {
        return { renewed: false, errorCode: 'LEASE_GENERATION_STALE' }
      }
      if (lease.expiresAt <= now) {
        this.store.updateLeaseStatus(leaseId, 'EXPIRED')
        this.store.updateHandoffState(ho.handoffId, 'EXPIRED')
        return { renewed: false, errorCode: 'LEASE_EXPIRED' }
      }
      const clampedTtl = Math.min(3600_000, Math.max(1000, Number(ttlMs) || this.defaultLeaseTtlMs))
      const updated = this.store.renewLeaseHeartbeat(leaseId, now + clampedTtl)
      return { renewed: true, lease: updated }
    })
  }

  releaseLease({ leaseId, generation, principalSub = null }) {
    return this.store.tx(() => {
      const lease = this.store.getLease(leaseId)
      if (!lease) return { released: false, errorCode: 'LEASE_NOT_FOUND' }
      if (lease.principalSub && principalSub !== null && lease.principalSub !== String(principalSub)) {
        return { released: false, errorCode: 'LEASE_PRINCIPAL_MISMATCH' }
      }
      const ho = this.store.getHandoff(lease.handoffId)
      if (!ho || lease.status !== 'ACTIVE' || lease.generation !== generation || ho.generation !== generation) {
        return { released: false, errorCode: 'LEASE_GENERATION_STALE' }
      }
      this.store.updateLeaseStatus(leaseId, 'RELEASED')
      if (ho.state === 'CLAIMED') this.store.updateHandoffState(ho.handoffId, 'OFFERED')
      return { released: true, handoffId: ho.handoffId, state: 'OFFERED' }
    })
  }

  /**
   * Sweep naturally timed-out CLAIMED handoffs to EXPIRED so fresh agents can discover and claim them (P1-4).
   */
  expireTimedOutHandoffs(workflowId, now = Date.now()) {
    return this.store.tx(() => {
      const claimed = this.store.listHandoffs(workflowId, ['CLAIMED'])
      let expiredCount = 0
      for (const ho of claimed) {
        const active = this.store.getActiveLeaseForHandoff(ho.handoffId)
        if (!active || active.expiresAt <= now) {
          if (active) this.store.updateLeaseStatus(active.leaseId, 'EXPIRED')
          this.store.updateHandoffState(ho.handoffId, 'EXPIRED')
          expiredCount++
        }
      }
      return expiredCount
    })
  }

  /**
   * Force-expire or revoke an active handoff (e.g. on disconnect, O3 contract revision, or cancellation).
   */
  revokeHandoff(handoffId, reason = 'REVOKED') {
    return this.store.tx(() => {
      const ho = this.store.getHandoff(handoffId)
      if (!ho) return { revoked: false }
      if (ho.state === 'COMMITTED') return { revoked: false, reason: 'ALREADY_COMMITTED' }
      this.store.revokeActiveLeasesForHandoff(handoffId, reason)
      this.store.updateHandoffState(handoffId, reason)
      return { revoked: true, handoffId, state: reason }
    })
  }

  revokeAllPendingForWorkflow(workflowId, reason = 'STALE') {
    const active = this.store.listHandoffs(workflowId, ['OFFERED', 'CLAIMED', 'EXPIRED'])
    let count = 0
    for (const ho of active) {
      const r = this.revokeHandoff(ho.handoffId, reason)
      if (r.revoked) count++
    }
    return count
  }

  /**
   * Compute canonical idempotency key for role delivery (MP-21).
   */
  idempotencyKey(ho, generation, submissionId) {
    return `${ho.workflowId}::${ho.invocationId}::${ho.stepId}::${ho.runId}::${generation}::${submissionId}`
  }
}
