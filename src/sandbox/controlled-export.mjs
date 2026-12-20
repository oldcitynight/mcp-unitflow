// SPDX-License-Identifier: GPL-3.0-only
// P0-08 / MP-05 / MP-10: Controller-Only Atomic Export with Target Baseline Conflict Check.
// - Executors and Auditors CANNOT invoke export (controller authority required).
// - Only certified terminal states with `canDeliver === true` may export.
// - Compares live target directory full streaming SHA-256 against entry baseline w0:
//   if the user's live directory changed externally, refuses overwrite with
//   `EXPORT_TARGET_BASELINE_CONFLICT` and requires explicit rebase & revalidation!

import fs from 'node:fs'
import path from 'node:path'
import { computeFullTreeManifest, diffTreeManifests } from './snapshot.mjs'

export function exportCertifiedCandidate({
  workspace,
  targetDir = workspace.sourceRepoDir,
  candidateDir,
  expectedCandidateDigest,
  terminalGate,
  callerRole = 'controller',
}) {
  if (callerRole !== 'controller') {
    return {
      exported: false,
      errorCode: 'EXPORT_CONTROLLER_ONLY',
      reason: `Role "${callerRole}" is forbidden from exporting; only controller may export certified deliverables.`,
    }
  }
  if (!terminalGate || terminalGate.canDeliver !== true) {
    return {
      exported: false,
      errorCode: 'EXPORT_TERMINAL_GATE_DENIED',
      terminalState: terminalGate?.terminalState ?? 'UNVERIFIED',
      reason: 'Cannot export candidate because terminal gate has not certified delivery.',
    }
  }
  if (!candidateDir || !fs.existsSync(candidateDir)) {
    return {
      exported: false,
      errorCode: 'EXPORT_CANDIDATE_MISSING',
      reason: 'Certified candidate snapshot directory does not exist on disk.',
    }
  }

  const limits = workspace.treeLimits ?? {}
  // 1. Revalidate immutable candidate snapshot digest before touching targetDir
  const candManifest = computeFullTreeManifest(candidateDir, limits)
  if (!candManifest.provenanceValid || candManifest.treeDigest !== expectedCandidateDigest) {
    return {
      exported: false,
      errorCode: 'PROVENANCE_FAILED',
      reason: 'Certified candidate snapshot digest failed revalidation before export.',
      expectedCandidateDigest,
      actualCandidateDigest: candManifest.treeDigest,
    }
  }

  // 2. For `direct-remote` mode, the remote authoritative repo IS already the delivery surface:
  //    verify its full streaming SHA-256 equals the certified candidate digest (zero copy export).
  if (workspace.isolationMode === 'direct-remote' && path.resolve(targetDir) === path.resolve(workspace.sourceRepoDir)) {
    const liveRemote = computeFullTreeManifest(targetDir, limits)
    if (!liveRemote.provenanceValid || liveRemote.treeDigest !== expectedCandidateDigest) {
      return {
        exported: false,
        errorCode: 'REMOTE_TARGET_DIGEST_MISMATCH',
        expectedCandidateDigest,
        actualTargetDigest: liveRemote.treeDigest,
      }
    }
    return {
      exported: true,
      remoteInPlaceCertified: true,
      terminalState: terminalGate.terminalState,
      exportedDigest: liveRemote.treeDigest,
      appliedFileCount: diffTreeManifests(workspace.baselineManifest, liveRemote).changedFileCount,
      appliedFiles: diffTreeManifests(workspace.baselineManifest, liveRemote).changedFiles,
    }
  }

  // 3. Compare current target directory against immutable entry baseline w0 (MP-05)
  const targetManifest = computeFullTreeManifest(targetDir, limits)
  if (!targetManifest.provenanceValid) {
    return {
      exported: false,
      errorCode: 'EXPORT_TARGET_PROVENANCE_FAILED',
      reason: targetManifest.errorMessage,
    }
  }
  if (targetManifest.treeDigest !== workspace.baselineManifest.treeDigest) {
    const conflictDiff = diffTreeManifests(workspace.baselineManifest, targetManifest)
    return {
      exported: false,
      errorCode: 'EXPORT_TARGET_BASELINE_CONFLICT',
      reason: 'Target directory changed since workflow entry baseline w0; automatic overwrite refused. Rebase and re-verify required.',
      baselineDigest: workspace.baselineManifest.treeDigest,
      currentTargetDigest: targetManifest.treeDigest,
      externallyChangedFiles: conflictDiff.changedFiles.map(f => f.path),
    }
  }

  // 3. Apply exact diff (baseline w0 -> certified candidate) onto targetDir
  const diff = diffTreeManifests(workspace.baselineManifest, candManifest)
  const appliedFiles = []
  for (const ch of diff.changedFiles) {
    const dst = path.join(targetDir, ch.path)
    if (ch.status === 'D') {
      if (fs.existsSync(dst)) fs.unlinkSync(dst)
      appliedFiles.push({ path: ch.path, status: 'D' })
    } else {
      const src = path.join(candidateDir, ch.path)
      fs.mkdirSync(path.dirname(dst), { recursive: true })
      fs.copyFileSync(src, dst)
      const st = fs.statSync(src)
      fs.chmodSync(dst, st.mode & 0o777)
      appliedFiles.push({ path: ch.path, status: ch.status, sha256: ch.sha256 })
    }
  }

  // 4. Post-export digest verification
  const afterTarget = computeFullTreeManifest(targetDir, limits)
  if (!afterTarget.provenanceValid || afterTarget.treeDigest !== expectedCandidateDigest) {
    return {
      exported: false,
      errorCode: 'EXPORT_POST_VERIFY_MISMATCH',
      expectedCandidateDigest,
      actualTargetDigest: afterTarget.treeDigest,
    }
  }

  return {
    exported: true,
    terminalState: terminalGate.terminalState,
    exportedDigest: afterTarget.treeDigest,
    appliedFileCount: appliedFiles.length,
    appliedFiles,
  }
}
