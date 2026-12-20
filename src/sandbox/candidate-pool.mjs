// SPDX-License-Identifier: GPL-3.0-only
// F5 / F6 / P0-06 / U-P0-4 / U-P0-6: Disk-Persisted Immutable Candidate Pool (S_best) + Fail-Closed Restore Driver.
// - Materializes every admitted candidate as an immutable on-disk snapshot directory keyed by SHA-256 treeDigest.
// - Persists candidate rankings, defect disqualifications, and audit caveats in `control/candidate-pool.json`
//   so S_best survives cold process restarts cleanly!
// - Disqualifies candidates confirmed defective by independent audit so failed candidates can NEVER re-certify as VERIFIED.
// - Re-runs behavioral verification command (when captured) upon fallback restore rather than digest-only checking!

import fs from 'node:fs'
import path from 'node:path'
import { CandidateSnapshotStore, TERMINAL_STATES } from 'unitflow-core'
import { computeFullTreeManifest } from './snapshot.mjs'
import { materializeTreeWithStrategy } from './cow-materializer.mjs'
import { runIsolatedProbe } from './probe-runner.mjs'

export class PersistentCandidatePool {
  constructor({ workspace, contractRev = 1, accRev = 1 }) {
    this.workspace = workspace
    this.store = new CandidateSnapshotStore({ contractRev, accRev })
    this.snapshotPaths = new Map() // candidateId -> absDir
    this.indexPath = path.join(this.workspace.controlDir, 'candidate-pool.json')
    this.store.captureBaseline(this.createDriver())
    this.#hydrateFromDisk()
  }

  #persistIndex() {
    fs.mkdirSync(this.workspace.controlDir, { recursive: true })
    const tmp = `${this.indexPath}.${process.pid}.tmp`
    const payload = {
      store: this.store.serializeState(),
      snapshotPaths: [...this.snapshotPaths.entries()],
    }
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2))
    fs.renameSync(tmp, this.indexPath)
  }

  #hydrateFromDisk() {
    if (!fs.existsSync(this.indexPath)) return
    try {
      const parsed = JSON.parse(fs.readFileSync(this.indexPath, 'utf8'))
      if (parsed?.store) this.store.hydrateState(parsed.store)
      if (Array.isArray(parsed?.snapshotPaths)) {
        for (const [cid, dir] of parsed.snapshotPaths) {
          this.snapshotPaths.set(cid, dir)
        }
      }
    } catch {}
  }

  get bestCandidate() {
    return this.store.bestCandidate
  }

  get candidates() {
    return this.store.candidates
  }

  markCandidateDefective(digestOrId, reason = 'AUDITED_CONFIRMED_DEFECT') {
    const out = this.store.markCandidateDefective(digestOrId, reason)
    this.#persistIndex()
    return out
  }

  markCandidateAuditCaveat(digestOrId, reason = 'UNRESOLVED_AUDIT_RETURN') {
    const out = this.store.markCandidateAuditCaveat(digestOrId, reason)
    this.#persistIndex()
    return out
  }

  /**
   * Capture & admit a candidate ONLY from real server-verified mechanical evidence!
   */
  async captureAndAdmit({
    contractRev = this.store.contractRev,
    accRev = this.store.accRev,
    provenanceTier = 'UNVERIFIED',
    verifiedUntaintedCount = 0,
    limitedCount = 0,
    untaintedRepoTestsPassed = 0,
    untaintedRepoTestsFailed = 0,
    untaintedAnchoredProbesPassed = 0,
    taintedSelfTestsPassed = 0,
    hasConfirmedDefect = false,
    productionChurnLines = 0,
    revalidationCommand = null,
    label = 'candidate',
  }) {
    let manifest
    let snapDir
    let candidateId
    const readToken = await this.workspace.barrier.acquireRead()
    try {
      manifest = await this.workspace.currentManifestAsync()
      if (!manifest.provenanceValid) {
        return { admitted: false, reason: 'PROVENANCE_FAILED', errorCode: manifest.errorCode }
      }
      candidateId = `cand_${manifest.treeDigest.slice(0, 16)}_g${readToken.generation}`
      snapDir = path.join(this.workspace.candidatesDir, candidateId)
      if (!fs.existsSync(snapDir)) {
        materializeTreeWithStrategy(this.workspace.workDir, snapDir, {
          strategy: 'auto',
          maxDepth: this.workspace.treeLimits?.maxDepth,
          cowProbe: this.workspace.cowProbe,
        })
      }
      const verifyCopy = await this.workspace.currentManifestAsync(snapDir)
      if (!verifyCopy.provenanceValid || verifyCopy.treeDigest !== manifest.treeDigest) {
        fs.rmSync(snapDir, { recursive: true, force: true })
        return { admitted: false, reason: 'SNAPSHOT_COPY_DIGEST_MISMATCH', errorCode: 'PROVENANCE_FAILED' }
      }
    } finally {
      readToken.release()
    }

    const snapshot = {
      ok: true,
      id: candidateId,
      label,
      integrityDigest: manifest.treeDigest,
      fileCount: manifest.fileCount,
      provenanceValid: true,
      snapDir,
      revalidationCommand: revalidationCommand ?? null,
    }
    this.snapshotPaths.set(candidateId, snapDir)

    const rec = this.store.recordCandidate({
      snapshot,
      contractRev,
      accRev,
      provenanceTier,
      verifiedUntaintedCount,
      limitedCount,
      untaintedRepoTestsPassed,
      untaintedRepoTestsFailed,
      untaintedAnchoredProbesPassed,
      taintedSelfTestsPassed,
      hasConfirmedDefect,
      productionChurnLines,
      meta: { revalidationCommand: revalidationCommand ?? null },
    })
    this.#persistIndex()
    return {
      ...rec,
      candidateId,
      integrityDigest: manifest.treeDigest,
      snapDir: rec.admitted ? snapDir : null,
    }
  }

  invalidateOnRevision(nextContractRev, nextAccRev, reason = 'O3_CONTRACT_REBASELINE') {
    const out = this.store.invalidateOnRevision(nextContractRev, nextAccRev, reason)
    this.#persistIndex()
    return out
  }

  onRebaseline(firstArg, secondArg) {
    const contractRev = (firstArg && typeof firstArg === 'object') ? firstArg.contractRev : firstArg
    const accRev = (firstArg && typeof firstArg === 'object') ? firstArg.accRev : secondArg
    return this.invalidateOnRevision(contractRev, accRev)
  }

  /**
   * Build the real, fail-closed restore & behavioral revalidation driver bound to this workspace.
   */
  createDriver() {
    return {
      captureBaseline: (meta = {}) => ({
        ok: true,
        id: 'baseline_w0',
        integrityDigest: this.workspace.baselineManifest.treeDigest,
        provenanceValid: Boolean(this.workspace.baselineManifest.provenanceValid),
        fileCount: this.workspace.baselineManifest.fileCount,
        ...meta,
      }),
      restoreCandidate: async snapshot => {
        const snapDir = snapshot?.snapDir ?? this.snapshotPaths.get(snapshot?.id)
        if (!snapDir || !fs.existsSync(snapDir)) {
          return { ok: false, provenanceValid: false, code: 'CANDIDATE_SNAPSHOT_MISSING' }
        }
        const diskManifest = computeFullTreeManifest(snapDir, this.workspace.treeLimits)
        if (!diskManifest.provenanceValid || diskManifest.treeDigest !== snapshot.integrityDigest) {
          return { ok: false, provenanceValid: false, code: 'CANDIDATE_SNAPSHOT_CORRUPTED' }
        }
        return this.workspace.replaceWorkingTreeFrom(snapDir)
      },
      revalidateCandidate: async snapshot => {
        const current = await this.workspace.currentManifestAsync()
        if (!current.provenanceValid || current.treeDigest !== snapshot.integrityDigest) {
          return {
            ok: false,
            provenanceValid: false,
            code: 'CANDIDATE_REVALIDATION_DIGEST_MISMATCH',
            expected: snapshot.integrityDigest,
            actual: current.treeDigest,
          }
        }
        // Behavioral re-verification when a real repo test command was bound to this candidate!
        const revalCmd = snapshot?.revalidationCommand ?? snapshot?.meta?.revalidationCommand ?? null
        if (revalCmd) {
          const probe = await runIsolatedProbe({
            workspace: this.workspace,
            command: revalCmd,
            timeoutMs: 30000,
          })
          if (!probe.ok || probe.exitCode !== 0 || probe.structuredVerification?.passed === false) {
            return {
              ok: false,
              provenanceValid: false,
              code: 'CANDIDATE_REVALIDATION_TEST_FAILED',
              exitCode: probe.exitCode,
            }
          }
        }
        return { ok: true, provenanceValid: true, treeDigest: current.treeDigest, behaviorallyRevalidated: Boolean(revalCmd) }
      },
      restoreBaseline: async () => {
        if (this.workspace.isolationMode === 'direct-remote') {
          return this.workspace.replaceWorkingTreeFrom(null, { restoreLazyBaseline: true })
        }
        if (!fs.existsSync(this.workspace.baselineDir)) {
          return { ok: false, provenanceValid: false, code: 'BASELINE_SNAPSHOT_MISSING' }
        }
        return this.workspace.replaceWorkingTreeFrom(this.workspace.baselineDir)
      },
    }
  }

  async finalizeDelivery(options = {}) {
    const driver = options.omitDriver ? null : (options.driver ?? this.createDriver())
    // Verify integrity of activeBest on disk BEFORE finalizing (MP-30: corrupted S_best -> PROVENANCE_FAILED > BUDGET_EXHAUSTED)
    let provenanceValid = options.provenanceValid !== false
    const best = this.store.bestCandidate
    if (provenanceValid && best?.snapshot?.snapDir) {
      if (!fs.existsSync(best.snapshot.snapDir)) {
        provenanceValid = false
      } else {
        const diskManifest = computeFullTreeManifest(best.snapshot.snapDir, this.workspace.treeLimits)
        if (!diskManifest.provenanceValid || diskManifest.treeDigest !== best.snapshot.integrityDigest) {
          provenanceValid = false
        }
      }
    }
    return this.store.finalizeDelivery({
      ...options,
      provenanceValid,
      driver,
    })
  }
}

export { TERMINAL_STATES }
