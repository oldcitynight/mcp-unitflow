// SPDX-License-Identifier: GPL-3.0-only
// F8 / F10 / P0-09 / MP-31 / MP-32 / MP-33: Durable Budget & O7 Escalation Guard.
// - Atomic concurrent reservation guarding global budget ceiling & O6 finalRevalidationReserveUsd (MP-31)
// - Hard overshoot detection + automatic freeze on settlement > ceiling (MP-33)
// - Honest external billing attestation: if external host cannot provide trusted USD pricing,
//   NEVER claims hard USD budget verified (MP-32!)
// - Uses v2.2 cognitive escalation role set (6.76x at 20x repricing, strictly <= 15x cap -> F10!)

import {
  TaskBudgetEscalationGuard,
  V22_COGNITIVE_ESCALATION_ROLES,
} from 'unitflow-core'

export const BILLING_ATTESTATION = Object.freeze({
  TRUSTED_PROVIDER_METERING: 'TRUSTED_PROVIDER_METERING',
  OPAQUE_EXTERNAL_SUBSCRIPTION: 'OPAQUE_EXTERNAL_SUBSCRIPTION',
  UNATTESTED_SELF_REPORT: 'UNATTESTED_SELF_REPORT',
})

export class ProtocolBudgetLedger {
  constructor({
    taskBudgetUsd = 2.0,
    finalRevalidationReserveUsd = 0.05,
    billingAttestation = BILLING_ATTESTATION.TRUSTED_PROVIDER_METERING,
    initialSpentUsd = 0,
    maxEscalationMultiplier = 15,
  } = {}) {
    this.guard = new TaskBudgetEscalationGuard({
      taskBudgetUsd,
      finalRevalidationReserveUsd,
      initialSpentUsd,
    })
    this.billingAttestation = billingAttestation
    this.maxEscalationMultiplier = maxEscalationMultiplier
    this.events = []
  }

  get spentUsd() {
    return this.guard.spentUsd
  }

  get taskBudgetUsd() {
    return this.guard.taskBudgetUsd
  }

  get frozenByOvershoot() {
    return this.guard.frozenByOvershoot
  }

  get overshootViolations() {
    return this.guard.overshootViolations
  }

  /**
   * Atomically reserve budget before issuing or claiming a role lease (MP-31).
   */
  reserve({ callId, maxCostUsd, purpose = 'work' }) {
    const res = this.guard.reserve({ callId, maxCostUsd, purpose })
    this.events.push({ kind: 'reserve', callId, maxCostUsd, purpose, admitted: res.admitted, errorCode: res.errorCode ?? null, at: Date.now() })
    return res
  }

  /**
   * Settle actual spend. If actual exceeds reservation or ceiling, records violation and
   * freezes subsequent unauthorized work dispatches (MP-33 / F8).
   */
  settle(reservationId, actualCostUsd, { billingSource = this.billingAttestation } = {}) {
    const res = this.guard.settle(reservationId, actualCostUsd)
    this.events.push({
      kind: 'settle',
      reservationId,
      actualCostUsd,
      billingSource,
      overshoot: res.overshoot,
      frozenByOvershoot: res.frozenByOvershoot,
      at: Date.now(),
    })
    return res
  }

  release(reservationId) {
    return this.guard.release(reservationId)
  }

  /**
   * Evaluate O7 heterogeneous escalation strictly against the v2.2 cognitive role set
   * (`preplanning, reviewer, unit_router, result_check` -> 6.76x, NEVER full-executor 17.59x!).
   */
  evaluateEscalation(params = {}) {
    return this.guard.evaluateFourGateEscalation({
      ...params,
      targetRoles: params.targetRoles ?? [...V22_COGNITIVE_ESCALATION_ROLES],
      maxCostMultiplier: params.maxCostMultiplier ?? this.maxEscalationMultiplier,
    })
  }

  /**
   * Honest USD budget certification report (MP-32):
   * When external host billing is opaque or self-reported, explicitly marks
   * `hardUsdBudgetCertified: false` instead of falsely claiming USD budget compliance!
   */
  budgetCertification() {
    const trusted = this.billingAttestation === BILLING_ATTESTATION.TRUSTED_PROVIDER_METERING
    const withinBudget = this.guard.spentUsd <= this.guard.taskBudgetUsd + 1e-9 && !this.guard.frozenByOvershoot
    return {
      billingAttestation: this.billingAttestation,
      hardUsdBudgetCertified: trusted && withinBudget,
      status: !trusted
        ? 'OPAQUE_EXTERNAL_BILLING_UNVERIFIABLE'
        : withinBudget
          ? 'USD_BUDGET_CERTIFIED'
          : 'USD_BUDGET_VIOLATED',
      taskBudgetUsd: this.guard.taskBudgetUsd,
      finalRevalidationReserveUsd: this.guard.finalRevalidationReserveUsd,
      spentUsd: this.guard.spentUsd,
      reservedUsd: this.guard.reservedUsd(),
      remainingWorkBudgetUsd: this.guard.remainingWorkBudgetUsd(),
      frozenByOvershoot: this.guard.frozenByOvershoot,
      overshootViolations: structuredClone(this.guard.overshootViolations),
    }
  }

  serializeState() {
    return {
      spentUsd: this.guard.spentUsd,
      frozenByOvershoot: Boolean(this.guard.frozenByOvershoot),
      overshootViolations: structuredClone(this.guard.overshootViolations ?? []),
      reservations: typeof this.guard.exportReservations === 'function' ? this.guard.exportReservations() : [],
      billingAttestation: this.billingAttestation,
    }
  }

  hydrateState(saved) {
    if (!saved || typeof saved !== 'object') return
    if (Number.isFinite(saved.spentUsd)) this.guard.spentUsd = saved.spentUsd
    if (typeof saved.frozenByOvershoot === 'boolean') this.guard.frozenByOvershoot = saved.frozenByOvershoot
    if (Array.isArray(saved.overshootViolations)) this.guard.overshootViolations = structuredClone(saved.overshootViolations)
    if (Array.isArray(saved.reservations) && typeof this.guard.importReservations === 'function') {
      this.guard.importReservations(saved.reservations)
    }
    if (saved.billingAttestation) this.billingAttestation = saved.billingAttestation
  }
}
