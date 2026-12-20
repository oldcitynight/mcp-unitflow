// SPDX-License-Identifier: GPL-3.0-only
// F4 / O6a / MP-27 / U-P0-3: Adapter-Side Mechanical Evidence & Report Compiler.
// Binds ONLY server-recorded sandbox tool receipts that match the FINAL candidateDigest
// (excluding stale pre-edit test passes!) and full streaming SHA-256 artifact manifests
// to an external agent's compact semantic claim.
// Strictly blocks pure read-only receipts (`unitflow_read`/`grep`/`glob`), counts BOTH
// passing and failing tests honestly, and prevents single passing tests from cross-generalizing.

import { compileHostExecutionReport } from 'unitflow-core'
import { PROVENANCE_TIER, aggregateDigestReceipts } from './provenance.mjs'

export function compileAdapterExecutionReport({
  claim,
  serverToolReceipts = [],
  diffManifest,
  acceptancePlan = null,
  targetCandidateDigest = null,
}) {
  const effectiveTargetDigest = targetCandidateDigest ?? diffManifest?.currentDigest ?? null
  const verifiedReceipts = serverToolReceipts.filter(r => r && r.verifiedByServer === true)

  // U-P0-3: Strictly filter behavioral verification receipts to those executed against the FINAL candidateDigest!
  const currentReceipts = []
  let staleReceiptsExcluded = 0
  for (const r of verifiedReceipts) {
    const receiptDigest = r.structuredVerification?.candidateDigest ?? r.candidateDigest ?? null
    if (effectiveTargetDigest && receiptDigest && receiptDigest !== effectiveTargetDigest) {
      // Stale pre-edit verification receipt CANNOT certify a later modified tree!
      if (r.structuredVerification) {
        staleReceiptsExcluded++
        continue
      }
    }
    currentReceipts.push(r)
  }

  const agg = aggregateDigestReceipts(currentReceipts, { candidateDigest: effectiveTargetDigest })
  const syntheticOrSelfOnly = currentReceipts.length > 0
    && agg.nativePassed === 0
    && agg.anchoredPassed === 0

  const facts = {
    tools: currentReceipts.map(r => ({
      callId: r.callId,
      name: r.toolName,
      arguments: r.arguments ?? {},
      content: `${r.stdout ?? ''}\n${r.stderr ?? ''}`.trim() || r.summary || '',
      outcome: r.exitCode === 0 && !r.isError ? 'RETURNED' : 'FAILED',
      structuredVerification: r.structuredVerification ?? null,
    })),
  }

  const workspaceSnapshot = {
    provenanceValid: Boolean(diffManifest?.provenanceValid),
    errorCode: diffManifest?.errorCode,
    changedFiles: (diffManifest?.changedFiles ?? []).map(f => ({
      path: f.path,
      status: f.status,
      sha256: f.sha256,
      bytes: f.bytes,
    })),
  }

  const compiled = compileHostExecutionReport({
    claim,
    facts,
    workspaceSnapshot,
    acceptancePlan,
    provenanceSummary: {
      syntheticOnly: syntheticOrSelfOnly,
      environment: 'mcp-unitflow private authoritative sandbox',
    },
  })

  return {
    ...compiled,
    mechanicalSummary: {
      candidateDigest: effectiveTargetDigest,
      repoNativeTestsPassed: agg.nativePassed,
      repoNativeTestsFailed: agg.nativeFailed,
      repoAnchoredProbesPassed: agg.anchoredPassed,
      repoAnchoredProbesFailed: agg.anchoredFailed,
      staleReceiptsExcluded,
      syntheticOrSelfOnly,
      totalServerReceipts: currentReceipts.length,
      highestProvenanceTier: agg.nativePassed > 0
        ? PROVENANCE_TIER.REPO_NATIVE_TEST
        : agg.anchoredPassed > 0
          ? PROVENANCE_TIER.REPO_ANCHORED_PROBE
          : syntheticOrSelfOnly
            ? PROVENANCE_TIER.SYNTHETIC_PROBE
            : PROVENANCE_TIER.UNVERIFIED,
    },
  }
}
