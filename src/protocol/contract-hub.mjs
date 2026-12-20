// SPDX-License-Identifier: GPL-3.0-only
// F7 / O3 / MP-22: Three-Layer Non-Weakening Contract Hub with Layer-1 SHA-256 Text Lock
// and Transitive Invalidation across Active Role Leases, Evidence, Falsifications, Candidates & Fission.

import {
  ContractRebaselineHub,
  createThreeLayerContract,
  requirementTextSha256,
  validateNonWeakeningRebaseline,
} from 'unitflow-core'

export class ProtocolContractHub {
  constructor(initialContract, subscribers = {}) {
    this.hub = new ContractRebaselineHub(initialContract, subscribers)
    this.onInvalidateListeners = []
  }

  get current() {
    return this.hub.current
  }

  get contractRev() {
    return this.hub.current.contractRev
  }

  get accRev() {
    return this.hub.current.accRev
  }

  onInvalidate(fn) {
    this.onInvalidateListeners.push(fn)
  }

  attach(name, subscriber) {
    this.hub.attach(name, subscriber)
  }

  /**
   * Apply a non-weakening contract revision (Layer-2 hypotheses or Layer-3 acceptance mapping).
   * Enforces:
   *  - 100% Layer-1 reqId preservation
   *  - 100% Layer-1 requirement text SHA-256 immutability (F7)
   *  - Zero silent mandatory downgrade or predicate weakening
   *  - Full downstream transitive invalidation (O1/O2/O4/O5/O6 + active MCP role leases -> MP-22!)
   */
  applyRevision(nextContract, { modelId = 'external-agent', reason = 'contract_revision' } = {}) {
    const res = this.hub.applyRebaseline(nextContract, { modelId, reason })
    if (!res.committed) {
      return res
    }
    const listenerResults = []
    for (const fn of this.onInvalidateListeners) {
      listenerResults.push(fn({
        contractRev: this.hub.current.contractRev,
        accRev: this.hub.current.accRev,
        reason,
      }))
    }
    return {
      ...res,
      listenerInvalidations: listenerResults,
    }
  }

  /**
   * Handle authoritative external user guidance updates that advance contractRev
   * without dropping existing Layer-1 invariants, immediately invalidating stale active leases (MP-22).
   */
  applyUserGuidanceUpdate({ note, additionalRequirement = null }) {
    const cur = structuredClone(this.hub.current)
    cur.contractRev += 1
    cur.revisableHypotheses = [
      ...(cur.revisableHypotheses ?? []),
      { id: `guidance_${cur.contractRev}`, text: String(note ?? ''), source: 'user_guidance' },
    ]
    if (additionalRequirement) {
      const req = {
        ...additionalRequirement,
        textSha256: requirementTextSha256(additionalRequirement),
      }
      cur.immutableRequirements.push(req)
      cur.acceptanceMapping.push({
        reqId: req.reqId,
        predicateStrength: req.predicateStrength ?? 'STRICT',
        check: req.check ?? 'verified_by_test_or_probe',
      })
    }
    return this.applyRevision(cur, { modelId: 'user-guidance', reason: 'user_guidance_update' })
  }
}

export { createThreeLayerContract, requirementTextSha256, validateNonWeakeningRebaseline }
