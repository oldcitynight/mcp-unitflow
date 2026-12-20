// SPDX-License-Identifier: GPL-3.0-only
// Red Card 1: Decoupling Role-Definition Completeness from Model Activation Density.
// - `classic` (M-Proto Classic): runs full classic role chain (preplanning -> reviewer -> unit_router -> executor -> result_check -> task_reporter)
// - `sparse`  (M-Proto Sparse, recommended): keeps ALL role definitions & mandatory hard gates intact,
//   uses deterministic fast single-leaf entry for unambiguous local tasks, wakes independent `result_check`
//   on ambiguity/missing-tests/contract-required-audit, and gates optional roles with utility G_j(h).

import { evaluateFastSingleLeafEntry } from 'unitflow-core'

export const ACTIVATION_MODE = Object.freeze({
  SPARSE: 'sparse',
  CLASSIC: 'classic',
})

export function evaluateOptionalRoleUtility({
  expectedDeltaPass = 0,
  expectedDeltaCostUsd = 0,
  lambdaUsdPerPass = 0.05533361, // R27-A ACER baseline
  mandatoryByContract = false,
}) {
  if (mandatoryByContract) {
    return { activate: true, utility: Infinity, reason: 'Mandatory by contract/acceptance policy (cannot be cost-pruned).' }
  }
  const lambda = Math.max(1e-6, Number(lambdaUsdPerPass) || 0.05533361)
  const utility = Number((expectedDeltaPass - (expectedDeltaCostUsd / lambda)).toFixed(6))
  return {
    activate: utility > 0,
    utility,
    expectedDeltaPass,
    expectedDeltaCostUsd,
    lambdaUsdPerPass: lambda,
    reason: utility > 0
      ? `Positive net utility G_j(h) = ${utility} > 0; activating optional role.`
      : `Non-positive net utility G_j(h) = ${utility} <= 0; skipping optional role.`,
  }
}

export function determineInitialRolePlan({
  mode = ACTIVATION_MODE.SPARSE,
  requiresExplicitPlanning = false,
  ambiguousRequirements = false,
  multiModuleHandoff = false,
  requirementCount = 1,
  requiresIndependentAudit = true,
}) {
  if (mode === ACTIVATION_MODE.CLASSIC || requiresExplicitPlanning || ambiguousRequirements || multiModuleHandoff) {
    return {
      mode,
      entryRole: 'preplanning',
      fastSingleLeaf: false,
      requiresIndependentAudit: true,
      plannedSequence: ['preplanning', 'reviewer', 'unit_router', 'executor', 'result_check'],
      reason: mode === ACTIVATION_MODE.CLASSIC
        ? 'M-Proto Classic mode activates full role chain.'
        : 'Task exhibits ambiguity, multi-module handoff, or explicit planning requirement; entering preplanning.',
    }
  }

  const fastCheck = evaluateFastSingleLeafEntry({
    enabled: true,
    hasMultiUnitHandoff: Boolean(multiModuleHandoff),
    needsClarification: Boolean(ambiguousRequirements),
    hasConflictingClauses: false,
    estimatedFileSpread: Math.max(1, Number(requirementCount) || 1),
  })
  const useFastLeaf = Boolean(fastCheck.fastEntry)
  return {
    mode: ACTIVATION_MODE.SPARSE,
    entryRole: useFastLeaf ? 'executor' : 'unit_router',
    fastSingleLeaf: useFastLeaf,
    requiresIndependentAudit: Boolean(requiresIndependentAudit),
    plannedSequence: useFastLeaf
      ? (requiresIndependentAudit ? ['executor', 'result_check'] : ['executor'])
      : ['unit_router', 'executor', 'result_check'],
    reason: useFastLeaf
      ? 'M-Proto Sparse fast single-leaf entry: immutable contract delivered directly to executor; mechanical O6a report compilation enabled.'
      : `M-Proto Sparse retained router (${fastCheck.reason}).`,
  }
}
