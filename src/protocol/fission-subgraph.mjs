// SPDX-License-Identifier: GPL-3.0-only
// F16 / O2: Versioned Successor Repair Subgraph preserving UnitFlowCore's `STARTED_TASK_IMMUTABLE`.
// Never mutates an already-started leaf in-place! Instead:
//   1. Freezes the original started leaf's execution facts & pre-split root candidate digest.
//   2. Evaluates O2 bounded adaptive fission (maxSplits <= 2, spectral coupling / regression check).
//   3. Opens a versioned successor repair scope containing disjoint-path child units inheriting
//      immutable Layer-1 Req-IDs and unmodified repository caller/fixture anchors.
//   4. Requires full root-level acceptance re-verification after child merge (O2 x O6).

import { AdaptiveFissionController } from 'unitflow-core'

export class VersionedFissionCoordinator {
  constructor({ maxSplits = 2, maxChildrenPerSplit = 4 } = {}) {
    this.maxSplits = maxSplits
    this.maxChildrenPerSplit = Math.max(2, Number(maxChildrenPerSplit) || 4)
    this.controller = new AdaptiveFissionController({ maxWorkflowSplits: maxSplits })
    this.subgraphs = [] // versioned successor repair subgraphs
    this.frozenLeaves = new Map() // leafId -> frozen snapshot of original leaf
  }

  recordSubsystemIteration(entry) {
    if (typeof this.controller.recordObservation === 'function') {
      return this.controller.recordObservation(entry)
    }
    return this.controller.recordIteration?.(entry)
  }

  detectRegression() {
    return this.controller.detectCrossBoundaryRegression()
  }

  /**
   * Open a versioned successor repair subgraph without violating STARTED_TASK_IMMUTABLE (F16).
   */
  proposeSuccessorSubgraph({
    startedLeafId,
    frozenLeafFacts,
    preSplitCandidateDigest,
    contractRev,
    accRev,
    inheritedReqIds = [],
    inheritedRepoAnchors = [],
    childrenSpecs = [], // [{ unitId, subsystem, allowedPaths, reqIds }]
    expectedPassGain = 0.25,
    expectedCostDeltaUsd = 0.01,
    lambdaUsdPerPass = 0.05533361,
  }) {
    if (!startedLeafId || !preSplitCandidateDigest) {
      return { created: false, errorCode: 'FISSION_PRE_SPLIT_SNAPSHOT_REQUIRED' }
    }
    if (!Array.isArray(childrenSpecs) || childrenSpecs.length < 2) {
      return { created: false, errorCode: 'FISSION_MIN_TWO_CHILDREN_REQUIRED' }
    }
    if (childrenSpecs.length > this.maxChildrenPerSplit) {
      return { created: false, errorCode: 'FISSION_MAX_CHILDREN_EXCEEDED', maxChildrenPerSplit: this.maxChildrenPerSplit }
    }
    // Verify pairwise disjoint write scopes (allowedPaths) to prevent residual coupling L leakage!
    const seenPaths = new Set()
    for (const child of childrenSpecs) {
      if (!Array.isArray(child.allowedPaths) || child.allowedPaths.length === 0) {
        return { created: false, errorCode: 'FISSION_CHILD_WRITE_SCOPE_REQUIRED', unitId: child.unitId }
      }
      for (const p of child.allowedPaths) {
        const norm = String(p).replace(/^\/+/, '').replace(/\/+$/, '')
        if (seenPaths.has(norm)) {
          return { created: false, errorCode: 'FISSION_OVERLAPPING_WRITE_SCOPES', path: norm }
        }
        seenPaths.add(norm)
      }
    }
    // Check O2 split budget & utility
    const splitCap = this.controller.maxWorkflowSplits ?? this.controller.maxSplits ?? this.maxSplits ?? 2
    if (this.subgraphs.length >= splitCap) {
      return { created: false, errorCode: 'FISSION_SPLIT_CAP_REACHED', maxSplits: splitCap }
    }
    const netUtility = expectedPassGain - (expectedCostDeltaUsd / Math.max(1e-6, lambdaUsdPerPass))
    if (netUtility <= 0) {
      return { created: false, errorCode: 'FISSION_NEGATIVE_UTILITY', netUtility }
    }

    // Freeze original started leaf — NEVER mutate it in-place (preserves STARTED_TASK_IMMUTABLE!)
    const frozenOriginal = Object.freeze({
      leafId: startedLeafId,
      immutable: true,
      preSplitCandidateDigest,
      contractRev,
      accRev,
      facts: structuredClone(frozenLeafFacts ?? {}),
      frozenAt: Date.now(),
    })
    this.frozenLeaves.set(startedLeafId, frozenOriginal)

    const version = this.subgraphs.length + 1
    const subgraph = {
      subgraphId: `fission_v${version}_${startedLeafId}`,
      version,
      parentFrozenLeafId: startedLeafId,
      preSplitCandidateDigest,
      contractRev,
      accRev,
      inheritedReqIds: [...inheritedReqIds],
      inheritedRepoAnchors: [...inheritedRepoAnchors],
      autoEscalateChildren: false, // O2 x O7: never auto-escalate split children!
      status: 'ACTIVE',
      children: childrenSpecs.map(c => ({
        unitId: c.unitId,
        subsystem: c.subsystem,
        allowedPaths: [...c.allowedPaths],
        reqIds: [...(c.reqIds ?? inheritedReqIds)],
        status: 'PENDING',
        completedDigest: null,
      })),
      rootPostMergeVerified: false,
      createdAt: Date.now(),
    }
    this.subgraphs.push(subgraph)
    return {
      created: true,
      preservedStartedLeafImmutable: true,
      subgraph,
    }
  }

  markChildCompleted(subgraphId, unitId, candidateDigest) {
    const sg = this.subgraphs.find(s => s.subgraphId === subgraphId)
    if (!sg) return { ok: false, errorCode: 'FISSION_SUBGRAPH_NOT_FOUND' }
    if (sg.status !== 'ACTIVE') return { ok: false, errorCode: 'FISSION_SUBGRAPH_NOT_ACTIVE', status: sg.status }
    const child = sg.children.find(c => c.unitId === unitId)
    if (!child) return { ok: false, errorCode: 'FISSION_CHILD_NOT_FOUND' }
    child.status = 'COMPLETED'
    child.completedDigest = candidateDigest
    const allDone = sg.children.every(c => c.status === 'COMPLETED')
    if (allDone) sg.status = 'AWAITING_ROOT_REVALIDATION'
    return { ok: true, allChildrenCompleted: allDone, subgraphStatus: sg.status }
  }

  completeRootMergeVerification(subgraphId, { passed, mergedDigest }) {
    const sg = this.subgraphs.find(s => s.subgraphId === subgraphId)
    if (!sg) return { ok: false, errorCode: 'FISSION_SUBGRAPH_NOT_FOUND' }
    sg.rootPostMergeVerified = Boolean(passed)
    sg.mergedDigest = mergedDigest
    sg.status = passed ? 'MERGED_VERIFIED' : 'MERGE_FAILED_ROLLBACK_REQUIRED'
    return { ok: passed, status: sg.status, preSplitCandidateDigest: sg.preSplitCandidateDigest }
  }

  /**
   * O2 x O3: Rebaseline barrier invalidates any active fission subgraphs cleanly.
   * Accepts BOTH positional `(contractRev, accRev)` (from Core ContractRebaselineHub) AND `{ contractRev, accRev }`!
   */
  onRebaseline(firstArg, secondArg) {
    const contractRev = (firstArg && typeof firstArg === 'object') ? firstArg.contractRev : firstArg
    const accRev = (firstArg && typeof firstArg === 'object') ? firstArg.accRev : secondArg
    let invalidated = 0
    for (const sg of this.subgraphs) {
      if (sg.status === 'ACTIVE' || sg.status === 'AWAITING_ROOT_REVALIDATION') {
        sg.status = 'REVOKED_BY_REBASELINE'
        invalidated++
      }
    }
    this.controller.onContractRebaseline?.(contractRev, accRev)
    return { invalidated, contractRev, accRev }
  }

  // Alias matching UnitFlowCore ContractRebaselineHub hook name!
  onContractRebaseline(firstArg, secondArg) {
    return this.onRebaseline(firstArg, secondArg)
  }

  serializeState() {
    return {
      maxSplits: this.maxSplits,
      maxChildrenPerSplit: this.maxChildrenPerSplit,
      subgraphs: structuredClone(this.subgraphs),
      frozenLeaves: [...this.frozenLeaves.entries()],
      controller: {
        contractRev: this.controller.contractRev,
        accRev: this.controller.accRev,
        maxWorkflowSplits: this.controller.maxWorkflowSplits ?? this.maxSplits,
        splitsPerformed: this.controller.splitsPerformed,
        rebaselineBarrierActive: Boolean(this.controller.rebaselineBarrierActive),
        activeSplits: this.controller.activeSplits instanceof Map ? [...this.controller.activeSplits.entries()] : [],
        ledger: structuredClone(this.controller.ledger ?? []),
      },
    }
  }

  hydrateState(saved) {
    if (!saved || typeof saved !== 'object') return
    if (Number.isSafeInteger(saved.maxSplits)) {
      this.maxSplits = saved.maxSplits
      this.controller.maxWorkflowSplits = saved.maxSplits
    }
    if (Number.isSafeInteger(saved.maxChildrenPerSplit)) this.maxChildrenPerSplit = saved.maxChildrenPerSplit
    if (Array.isArray(saved.subgraphs)) this.subgraphs = structuredClone(saved.subgraphs)
    if (Array.isArray(saved.frozenLeaves)) this.frozenLeaves = new Map(saved.frozenLeaves)
    if (saved.controller && typeof saved.controller === 'object') {
      if (Number.isSafeInteger(saved.controller.contractRev)) this.controller.contractRev = saved.controller.contractRev
      if (Number.isSafeInteger(saved.controller.accRev)) this.controller.accRev = saved.controller.accRev
      if (Number.isSafeInteger(saved.controller.maxWorkflowSplits)) this.controller.maxWorkflowSplits = saved.controller.maxWorkflowSplits
      if (Number.isSafeInteger(saved.controller.splitsPerformed)) this.controller.splitsPerformed = saved.controller.splitsPerformed
      if (typeof saved.controller.rebaselineBarrierActive === 'boolean') this.controller.rebaselineBarrierActive = saved.controller.rebaselineBarrierActive
      if (Array.isArray(saved.controller.activeSplits) && this.controller.activeSplits instanceof Map) {
        this.controller.activeSplits = new Map(structuredClone(saved.controller.activeSplits))
      }
      if (Array.isArray(saved.controller.ledger)) this.controller.ledger = structuredClone(saved.controller.ledger)
    }
  }
}
