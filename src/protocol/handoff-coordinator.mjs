// SPDX-License-Identifier: GPL-3.0-only
// P0-02 / F13 / F14 / F15 / MP-01..MP-35: M-Proto Workflow & Protocol Handoff Coordinator.
// Bridges UnitFlowCore's role/contract/evidence/fission/budget invariants with standard MCP
// external Agent entities while keeping the workflow lock strictly scoped to short transitions
// (NEVER held across external agent execution -> MP-24!).

import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import {
  EvidenceLattice,
  FalsificationLedger,
  shouldUseWarmPrefixRework,
} from 'unitflow-core'
import { parseModelJSON } from 'unitflow-core/graph/validation.mjs'
import { proposalSchema } from 'unitflow-core/engine/core.mjs'
import { checkPlanningAcceptance } from 'unitflow-core/engine/acceptance-protocol.mjs'
import { unitRouteSchema } from 'unitflow-core/engine/unit-roles.mjs'
import { blueprintDecision } from 'unitflow-core/engine/rules/rule-audit.mjs'
import { revisionCheckSchema, validateReview } from 'unitflow-core/engine/runtime/review-feedback.mjs'
import { PrivateAuthoritativeWorkspace } from '../sandbox/private-workspace.mjs'
import { runIsolatedProbe } from '../sandbox/probe-runner.mjs'
import { PersistentCandidatePool, TERMINAL_STATES } from '../sandbox/candidate-pool.mjs'
import { exportCertifiedCandidate } from '../sandbox/controlled-export.mjs'
import { exportCertifiedCandidateConfined } from '../sandbox/confined-exporter.mjs'
import { cleanupSandboxDirectories } from '../sandbox/sandbox-gc.mjs'
import { PROVENANCE_TIER, parseRealTestRunnerCommand, classifyProbeProvenance, aggregateDigestReceipts } from '../evidence/provenance.mjs'
import { compileAdapterExecutionReport } from '../evidence/compiler.mjs'
import { buildExternalRoleProof, verifyExternalRoleProof, sha256Json } from '../evidence/external-proof.mjs'
import { DurableProtocolStore } from './store-sqlite.mjs'
import {
  EntityAttestationRegistry,
  buildBlindFirstAuditHandoff,
  validateAuditorReturnIssues,
} from './entity-attestation.mjs'
import { ProtocolContractHub, createThreeLayerContract } from './contract-hub.mjs'
import { ProtocolBudgetLedger, BILLING_ATTESTATION } from './budget-ledger.mjs'
import { ACTIVATION_MODE, determineInitialRolePlan } from './activation-policy.mjs'
import { VersionedFissionCoordinator } from './fission-subgraph.mjs'
import { RoleLeaseManager, ROLE_AUTHORITY } from './lease-manager.mjs'
import { ProtocolEventBus } from '../bridge/event-bus.mjs'
import { GuardedServerConfigManager } from '../bridge/config-manager.mjs'

export class MProtoWorkflowCoordinator {
  constructor({
    sandboxBaseDir,
    attestationSecret = null,
    requireOsSandbox = false,
    strictSandboxFileOps = false,
    remoteStrictMode = false,
    repoRegistry = null,
    initialConfig = {},
    eventBus = null,
    configManager = null,
  }) {
    this.sandboxBaseDir = sandboxBaseDir
    this.remoteStrictMode = Boolean(remoteStrictMode)
    this.requireOsSandbox = Boolean(requireOsSandbox || this.remoteStrictMode)
    this.strictSandboxFileOps = Boolean(strictSandboxFileOps || this.remoteStrictMode)
    this.repoRegistry = repoRegistry
    this.eventBus = eventBus ?? new ProtocolEventBus({ maxBufferSize: initialConfig.uiEventBufferSize ?? 1000 })
    this.configManager = configManager ?? new GuardedServerConfigManager(
      { requireOsSandbox: this.requireOsSandbox, ...initialConfig },
      { eventBus: this.eventBus, remoteStrictMode: this.remoteStrictMode },
    )
    this.entityRegistry = new EntityAttestationRegistry({ attestationSecret })
    this.workflows = new Map() // workflowId -> runtime bundle
    this.workflowLocks = new Set() // strictly short transition locks — NEVER held across SUSPENDED_AWAITING_ROLE!
    this.directRemoteRepoLocks = new Map() // realRepoDir -> workflowId (U-P0-7 exclusive write guard)
  }

  /**
   * Short transition lock helper (MP-24: workflow lock NEVER spans external role waiting!).
   */
  #withShortTransitionLock(workflowId, fn) {
    if (this.workflowLocks.has(workflowId)) {
      throw Object.assign(new Error('WORKFLOW_TRANSITION_BUSY'), { code: 'WORKFLOW_TRANSITION_BUSY' })
    }
    this.workflowLocks.add(workflowId)
    try {
      return fn()
    } finally {
      this.workflowLocks.delete(workflowId)
    }
  }

  isWorkflowLockHeld(workflowId) {
    return this.workflowLocks.has(workflowId)
  }

  /**
   * Start (or recover after crash) a workflow over a source repository directory.
   */
  startWorkflow({
    workflowId = `wf_${randomUUID().slice(0, 10)}`,
    repoId = null,
    sourceRepoDir = null,
    objective,
    immutableRequirements = [],
    acceptanceMapping = [],
    activationMode = undefined,
    isolationMode = undefined,
    requireCow = undefined,
    remoteHostIsolated = undefined,
    roMountDeps = undefined,
    requiresExplicitPlanning = false,
    ambiguousRequirements = false,
    multiModuleHandoff = false,
    requiresIndependentAudit = undefined,
    taskBudgetUsd = undefined,
    finalRevalidationReserveUsd = undefined,
    billingAttestation = undefined,
    maxWorkReturns = undefined,
    defaultLeaseTtlMs = undefined,
    coreDriven = false,
  }) {
    const cfg = this.configManager.config
    // Peek in-memory or persisted workflow_state BEFORE resolving isolationMode/roMountDeps/remoteHostIsolated
    // or acquiring directRemoteRepoLocks, so BOTH in-process repeated startWorkflow calls AND cold restarts
    // via unitflow_start inherit persisted workspace settings and NEVER re-lock already-terminal direct-remote workflows!
    const existingMem = this.workflows.get(workflowId) ?? null
    let peekedSaved = null
    if (existingMem) {
      peekedSaved = {
        phase: existingMem.phase,
        requestedIsolationMode: existingMem.workspace?.requestedIsolationMode,
        isolationMode: existingMem.workspace?.isolationMode,
        remoteHostIsolated: existingMem.workspace?.remoteHostIsolated,
        roMountDeps: existingMem.workspace?.roMountDeps,
      }
      if (existingMem.workspace?.isolationMode === 'direct-remote' && this.directRemoteRepoLocks.get(existingMem.workspace.sourceRepoDir) === workflowId) {
        this.directRemoteRepoLocks.delete(existingMem.workspace.sourceRepoDir)
      }
      try { existingMem.store.close() } catch {}
      this.workflows.delete(workflowId)
    } else {
      const peekDbPath = path.join(this.sandboxBaseDir, workflowId, 'control', 'protocol.sqlite')
      if (fs.existsSync(peekDbPath)) {
        let peekStore = null
        try {
          peekStore = new DurableProtocolStore(peekDbPath)
          peekedSaved = peekStore.loadWorkflowState(workflowId)
        } catch {} finally {
          try { peekStore?.close() } catch {}
        }
      }
    }
    const resolvedActivationMode = activationMode ?? cfg.activationMode
    const resolvedIsolationMode = isolationMode ?? peekedSaved?.requestedIsolationMode ?? peekedSaved?.isolationMode ?? cfg.defaultIsolationMode
    const resolvedRequireCow = requireCow ?? cfg.requireCow
    const resolvedRemoteIsolated = remoteHostIsolated ?? peekedSaved?.remoteHostIsolated ?? cfg.remoteHostIsolated
    let resolvedRoMountDeps = roMountDeps ?? peekedSaved?.roMountDeps ?? cfg.roMountDeps
    const resolvedRequiresAudit = requiresIndependentAudit ?? cfg.requiresIndependentAudit
    const resolvedTaskBudgetUsd = taskBudgetUsd ?? cfg.defaultTaskBudgetUsd
    const resolvedReserveUsd = finalRevalidationReserveUsd ?? cfg.defaultFinalRevalidationReserveUsd
    const resolvedBilling = billingAttestation ?? cfg.defaultBillingAttestation
    const resolvedMaxWorkReturns = maxWorkReturns ?? cfg.maxWorkReturns
    if (!Number.isSafeInteger(resolvedMaxWorkReturns) || resolvedMaxWorkReturns < 0 || resolvedMaxWorkReturns > 20) {
      throw Object.assign(
        new Error(`INVALID_MAX_WORK_RETURNS: maxWorkReturns must be an integer in [0, 20] (got ${resolvedMaxWorkReturns}).`),
        { code: 'INVALID_MAX_WORK_RETURNS' },
      )
    }
    const resolvedLeaseTtlMs = defaultLeaseTtlMs ?? cfg.defaultLeaseTtlMs

    // Remote strict security boundary: NEVER accept raw host paths or weak/disallowed isolation modes!
    let effectiveRepoDir = sourceRepoDir
    let repoPolicy = null
    if (this.remoteStrictMode) {
      if (sourceRepoDir) {
        throw Object.assign(new Error('RAW_HOST_PATH_FORBIDDEN_IN_REMOTE_MODE'), { code: 'RAW_HOST_PATH_FORBIDDEN_IN_REMOTE_MODE' })
      }
      if (!repoId || !this.repoRegistry) {
        throw Object.assign(new Error('REPO_ID_REQUIRED_IN_REMOTE_MODE'), { code: 'REPO_ID_REQUIRED_IN_REMOTE_MODE' })
      }
      if (resolvedIsolationMode === 'shared-compat') {
        throw Object.assign(new Error('SHARED_COMPAT_FORBIDDEN_IN_REMOTE_MODE'), { code: 'SHARED_COMPAT_FORBIDDEN_IN_REMOTE_MODE' })
      }
      repoPolicy = typeof this.repoRegistry.resolvePolicy === 'function'
        ? this.repoRegistry.resolvePolicy(repoId)
        : { rootPath: this.repoRegistry.resolve(repoId), allowedIsolationModes: ['auto', 'private-authoritative', 'private-cow', 'private-precopy'], allowedRoMountDeps: null, allowDirectRemote: false }
      effectiveRepoDir = repoPolicy.rootPath
      if (resolvedIsolationMode === 'direct-remote' && !repoPolicy.allowDirectRemote) {
        throw Object.assign(new Error('DIRECT_REMOTE_FORBIDDEN_BY_REPO_POLICY'), { code: 'DIRECT_REMOTE_FORBIDDEN_BY_REPO_POLICY' })
      }
      if (Array.isArray(repoPolicy.allowedIsolationModes) && !repoPolicy.allowedIsolationModes.includes(resolvedIsolationMode)) {
        throw Object.assign(new Error('ISOLATION_MODE_FORBIDDEN_BY_REPO_POLICY'), { code: 'ISOLATION_MODE_FORBIDDEN_BY_REPO_POLICY' })
      }
      if (Array.isArray(repoPolicy.allowedRoMountDeps)) {
        const reqDeps = Array.isArray(roMountDeps) ? roMountDeps : null
        if (reqDeps && reqDeps.some(d => !repoPolicy.allowedRoMountDeps.includes(String(d).replace(/^\/+|\/+$/g, '')))) {
          throw Object.assign(new Error('RO_MOUNT_DEP_FORBIDDEN_BY_REPO_POLICY'), { code: 'RO_MOUNT_DEP_FORBIDDEN_BY_REPO_POLICY' })
        }
        resolvedRoMountDeps = (resolvedRoMountDeps ?? []).filter(d => repoPolicy.allowedRoMountDeps.includes(String(d).replace(/^\/+|\/+$/g, '')))
      }
    } else if (repoId && this.repoRegistry && !effectiveRepoDir) {
      repoPolicy = typeof this.repoRegistry.resolvePolicy === 'function' ? this.repoRegistry.resolvePolicy(repoId) : null
      effectiveRepoDir = repoPolicy ? repoPolicy.rootPath : this.repoRegistry.resolve(repoId)
    }

    // U-P0-7: Enforce exclusive repository-level write lock (canonicalized realpath) when using direct-remote in-place mode,
    // skipping already-terminal workflows during read-only inspection/reopen!
    const canonicalRepoDir = effectiveRepoDir ? fs.realpathSync(effectiveRepoDir) : effectiveRepoDir
    const alreadyTerminal = peekedSaved?.phase === 'COMPLETE' || peekedSaved?.phase === 'TERMINATED_NO_DELIVERY'
    if (resolvedIsolationMode === 'direct-remote' && !alreadyTerminal) {
      const holder = this.directRemoteRepoLocks.get(canonicalRepoDir)
      if (holder && holder !== workflowId) {
        throw Object.assign(new Error(`DIRECT_REMOTE_REPO_LOCKED_BY:${holder}`), { code: 'DIRECT_REMOTE_REPO_LOCKED' })
      }
      this.directRemoteRepoLocks.set(canonicalRepoDir, workflowId)
    }

    const workspace = new PrivateAuthoritativeWorkspace({
      workflowId,
      sourceRepoDir: canonicalRepoDir,
      sandboxBaseDir: this.sandboxBaseDir,
      isolationMode: resolvedIsolationMode,
      requireOsSandbox: this.requireOsSandbox || cfg.requireOsSandbox,
      strictSandboxFileOps: this.strictSandboxFileOps,
      requireCow: resolvedRequireCow,
      remoteHostIsolated: resolvedRemoteIsolated,
      remoteStrictMode: this.remoteStrictMode,
      roMountDeps: resolvedRoMountDeps,
      roToolchainPaths: this.remoteStrictMode ? [] : (cfg.roToolchainPaths ?? []),
      maxTreeBytes: cfg.maxTreeBytes,
      maxTreeFiles: cfg.maxTreeFiles,
      maxTreeDepth: cfg.maxTreeDepth,
    })
    const initInfo = workspace.init()
    const dbPath = path.join(workspace.controlDir, 'protocol.sqlite')
    const store = new DurableProtocolStore(dbPath)
    const existingSaved = store.loadWorkflowState(workflowId)
    if (Number.isSafeInteger(existingSaved?.barrierGeneration)) {
      workspace.barrier.restoreGeneration(existingSaved.barrierGeneration)
    }
    const effectiveLeaseTtlMs = existingSaved?.defaultLeaseTtlMs ?? resolvedLeaseTtlMs
    const leaseManager = new RoleLeaseManager({ store, entityRegistry: this.entityRegistry, defaultLeaseTtlMs: effectiveLeaseTtlMs })

    // Build normalized immutable Layer-1 requirements & Layer-3 acceptance map
    const reqs = (immutableRequirements.length ? immutableRequirements : [
      { reqId: 'req_primary', text: String(objective || 'Complete repository task'), mandatory: true, predicateStrength: 'STRICT' },
    ]).map(r => ({
      reqId: r.reqId ?? r.id,
      text: r.text ?? r.statement ?? r.description ?? r.reqId,
      mandatory: r.mandatory !== false,
      predicateStrength: r.predicateStrength ?? 'STRICT',
    }))
    const accMap = acceptanceMapping.length
      ? acceptanceMapping
      : reqs.map(r => ({ reqId: r.reqId, predicateStrength: r.predicateStrength ?? 'STRICT', check: 'verified_by_repo_test_or_anchored_probe' }))
    const initialContract = existingSaved?.contract ?? createThreeLayerContract({
      contractRev: 1,
      accRev: 1,
      immutableRequirements: reqs,
      revisableHypotheses: [],
      acceptanceMapping: accMap,
    })

    const evidenceLattice = new EvidenceLattice({ contractRev: initialContract.contractRev, accRev: initialContract.accRev })
    const falsificationLedger = new FalsificationLedger({
      snapshotGeneration: workspace.barrier.generation,
      contractRev: initialContract.contractRev,
      accRev: initialContract.accRev,
      envDigest: initInfo.osConfinementTier,
    })
    const candidatePool = new PersistentCandidatePool({
      workspace,
      contractRev: initialContract.contractRev,
      accRev: initialContract.accRev,
    })
    const fission = new VersionedFissionCoordinator()
    if (existingSaved?.fissionState) fission.hydrateState(existingSaved.fissionState)
    const budget = new ProtocolBudgetLedger({
      taskBudgetUsd: existingSaved?.budgetConfig?.taskBudgetUsd ?? resolvedTaskBudgetUsd,
      finalRevalidationReserveUsd: existingSaved?.budgetConfig?.finalRevalidationReserveUsd ?? resolvedReserveUsd,
      billingAttestation: existingSaved?.budgetConfig?.billingAttestation ?? resolvedBilling,
      initialSpentUsd: existingSaved?.budgetSpentUsd ?? 0,
      maxEscalationMultiplier: cfg.o7MaxCostMultiplier,
    })
    if (existingSaved?.budgetState) budget.hydrateState(existingSaved.budgetState)
    if (existingSaved?.entityHistory) this.entityRegistry.hydrateWorkflowHistory(workflowId, existingSaved.entityHistory)

    const contractHub = new ProtocolContractHub(initialContract, {
      evidenceLattice,
      falsificationLedger,
      candidateStore: candidatePool,
      fissionController: fission,
    })

    const plan = existingSaved?.plan ?? determineInitialRolePlan({
      mode: resolvedActivationMode,
      requiresExplicitPlanning,
      ambiguousRequirements,
      multiModuleHandoff,
      requirementCount: reqs.length,
      requiresIndependentAudit: resolvedRequiresAudit,
    })

    const wf = {
      workflowId,
      repoId: existingSaved?.repoId ?? repoId ?? null,
      repoPolicy,
      coreDriven: Boolean(existingSaved?.coreDriven ?? coreDriven),
      objective: existingSaved?.objective ?? String(objective ?? ''),
      workspace,
      store,
      leaseManager,
      contractHub,
      evidenceLattice,
      falsificationLedger,
      candidatePool,
      fission,
      budget,
      plan,
      maxWorkReturns: (Number.isSafeInteger(existingSaved?.maxWorkReturns) && existingSaved.maxWorkReturns >= 0 && existingSaved.maxWorkReturns <= 20)
        ? existingSaved.maxWorkReturns
        : resolvedMaxWorkReturns,
      phase: existingSaved?.phase ?? 'ACTIVE',
      checkpoint: existingSaved?.checkpoint ?? 'PAUSED',
      suspendedReason: existingSaved?.suspendedReason ?? 'SUSPENDED_AWAITING_ROLE',
      preplanningState: existingSaved?.preplanningState ?? {
        stage: plan.entryRole === 'preplanning' ? 'AWAITING_DRAFT' : 'BYPASSED_FAST_SINGLE_LEAF',
        draftReceived: false,
        proposalHash: null,
        reviewRunId: null,
        reviewDone: false,
        coreCommitted: plan.entryRole !== 'preplanning',
      },
      priorWorkReturns: existingSaved?.priorWorkReturns ?? 0,
      lastExecutorProof: existingSaved?.lastExecutorProof ?? null,
      lastCompiledReport: existingSaved?.lastCompiledReport ?? null,
      lastAuditVerdict: existingSaved?.lastAuditVerdict ?? null,
      terminalGate: existingSaved?.terminalGate ?? null,
      budgetConfig: existingSaved?.budgetConfig ?? {
        taskBudgetUsd: resolvedTaskBudgetUsd,
        finalRevalidationReserveUsd: resolvedReserveUsd,
        billingAttestation: resolvedBilling,
      },
      defaultLeaseTtlMs: effectiveLeaseTtlMs,
      stepSeq: existingSaved?.stepSeq ?? 0,
      pendingRecoveryPromise: null,
    }

    // O3 transitive invalidation hook (U-P0-5 / P1-7):
    // Revokes stale offered/claimed role leases, clears stale reports/audit/terminalGate,
    // AND re-offers a replacement role so the workflow is NEVER stranded with availableRoles=[]!
    contractHub.onInvalidate(({ contractRev, accRev, reason }) => {
      const revoked = leaseManager.revokeAllPendingForWorkflow(workflowId, 'STALE')
      wf.lastCompiledReport = null
      wf.lastAuditVerdict = null
      wf.terminalGate = null
      wf.lastExecutorProof = null
      let reoffered = null
      if (!wf.coreDriven && wf.phase !== 'COMPLETE' && wf.phase !== 'TERMINATED_NO_DELIVERY') {
        const nextRole = wf.plan.entryRole === 'preplanning' && !wf.preplanningState.coreCommitted
          ? 'preplanning'
          : 'executor'
        reoffered = this.#offerNextRole(wf, nextRole, {
          objective: wf.objective,
          rebaselineReason: reason,
          immutableRequirements: wf.contractHub.current.immutableRequirements,
          acceptanceMapping: wf.contractHub.current.acceptanceMapping,
          entryBaselineDigest: wf.workspace.baselineManifest.treeDigest,
        })
      }
      this.#persistWorkflow(wf)
      this.eventBus.emit('contract.revised', {
        workflowId,
        payload: {
          contractRev,
          accRev,
          reason,
          revokedLeases: revoked,
          reofferedRole: reoffered?.role ?? null,
          reofferedHandoffId: reoffered?.handoffId ?? null,
        },
      })
      return { revokedLeases: revoked, contractRev, accRev, reason, reofferedHandoffId: reoffered?.handoffId ?? null }
    })

    this.workflows.set(workflowId, wf)

    // If freshly started (and NOT coreDriven, where UnitFlowCore drives its own role offers), offer the entry role cleanly!
    if (!existingSaved) {
      if (!wf.coreDriven) {
        this.#withShortTransitionLock(workflowId, () => {
          this.#offerNextRole(wf, plan.entryRole, {
            objective: wf.objective,
            immutableRequirements: wf.contractHub.current.immutableRequirements,
            acceptanceMapping: wf.contractHub.current.acceptanceMapping,
            entryBaselineDigest: initInfo.baselineDigest,
          })
          this.#persistWorkflow(wf)
        })
      } else {
        this.#persistWorkflow(wf)
      }
      this.eventBus.emit('workflow.started', {
        workflowId,
        payload: {
          isolationMode: initInfo.isolationMode,
          materializationTier: initInfo.materializationTier,
          activationMode: plan.mode,
          entryRole: plan.entryRole,
          coreDriven: wf.coreDriven,
        },
      })
    } else {
      // Cold restart recovery (MP-16 / MP-20 / MP-23 / U-P0-6):
      this.#recoverWorkflowAfterRestart(wf)
    }

    const safeInitInfo = this.remoteStrictMode
      ? {
          isolationMode: initInfo.isolationMode,
          isolationAttestation: workspace.isolationAttestation,
          strongIsolationAttested: initInfo.strongIsolationAttested,
          remoteHostIsolated: initInfo.remoteHostIsolated,
          fullCopyAvoided: initInfo.fullCopyAvoided,
          materializationTier: initInfo.materializationTier,
          osConfinementTier: initInfo.osConfinementTier,
          baselineDigest: initInfo.baselineDigest,
          baselineFileCount: initInfo.baselineFileCount,
          fileCount: initInfo.baselineFileCount,
          repoId: wf.repoId,
        }
      : { ...initInfo, isolationAttestation: workspace.isolationAttestation, fileCount: initInfo.baselineFileCount }

    return {
      workflowId,
      recovered: Boolean(existingSaved),
      ...safeInitInfo,
      activationMode: plan.mode,
      entryRole: plan.entryRole,
      phase: wf.phase,
      checkpoint: wf.checkpoint,
      suspendedReason: wf.suspendedReason,
      workflowLockHeld: this.isWorkflowLockHeld(workflowId),
      nextOffers: this.listAvailableRoles(workflowId),
      ...(wf.recoveryError ? { recoveryError: String(wf.recoveryError?.message ?? wf.recoveryError) } : {}),
    }
  }

  /**
   * Simulate or execute clean restart recovery by dropping in-memory state and reopening from SQLite.
   * Supports both `repoId` (remote strict mode) and `sourceRepoDir` (local mode).
   */
  reopenWorkflow({ workflowId, repoId = null, sourceRepoDir = null, isolationMode = undefined, roMountDeps = undefined }) {
    const old = this.workflows.get(workflowId)
    let savedRepoId = repoId
    let savedIsolationMode = isolationMode
    let savedRoMountDeps = roMountDeps
    let savedRemoteIsolated = undefined
    if (old) {
      savedRepoId = savedRepoId ?? old.repoId
      savedIsolationMode = savedIsolationMode ?? old.workspace?.requestedIsolationMode ?? old.workspace?.isolationMode
      savedRoMountDeps = savedRoMountDeps ?? old.workspace?.roMountDeps
      savedRemoteIsolated = old.workspace?.remoteHostIsolated
      if (old.workspace?.isolationMode === 'direct-remote' && this.directRemoteRepoLocks.get(old.workspace.sourceRepoDir) === workflowId) {
        this.directRemoteRepoLocks.delete(old.workspace.sourceRepoDir)
      }
      try { old.store.close() } catch {}
      this.workflows.delete(workflowId)
    } else {
      // Cold process restart: peek persisted workflow_state BEFORE instantiating workspace so isolationMode/roMountDeps are preserved!
      const dbPath = path.join(this.sandboxBaseDir, workflowId, 'control', 'protocol.sqlite')
      if (fs.existsSync(dbPath)) {
        let peekStore = null
        try {
          peekStore = new DurableProtocolStore(dbPath)
          const saved = peekStore.loadWorkflowState(workflowId)
          if (saved) {
            savedRepoId = savedRepoId ?? saved.repoId ?? null
            savedIsolationMode = savedIsolationMode ?? saved.requestedIsolationMode ?? saved.isolationMode
            savedRoMountDeps = savedRoMountDeps ?? saved.roMountDeps
            savedRemoteIsolated = savedRemoteIsolated ?? saved.remoteHostIsolated
          }
        } catch {} finally {
          try { peekStore?.close() } catch {}
        }
      }
    }
    return this.startWorkflow({
      workflowId,
      repoId: savedRepoId,
      sourceRepoDir,
      isolationMode: savedIsolationMode,
      roMountDeps: savedRoMountDeps,
      remoteHostIsolated: savedRemoteIsolated,
    })
  }

  async reopenWorkflowAsync(opts) {
    const res = this.reopenWorkflow(opts)
    const wf = this.workflows.get(opts.workflowId)
    if (wf?.pendingRecoveryPromise) {
      await wf.pendingRecoveryPromise
      wf.pendingRecoveryPromise = null
    }
    if (wf?.recoveryError) {
      throw wf.recoveryError
    }
    return {
      ...res,
      phase: wf?.phase ?? res.phase,
      nextOffers: this.listAvailableRoles(opts.workflowId),
    }
  }

  #recoverWorkflowAfterRestart(wf) {
    wf.recoveryError = null
    // 1. Detect any unpersisted mutating tool calls -> RECONCILE_REQUIRED (MP-19)
    const activeHandoffs = wf.store.listHandoffs(wf.workflowId, ['OFFERED', 'CLAIMED', 'SUBMITTED'])
    const pendingAsyncConsumptions = []
    for (const ho of activeHandoffs) {
      const pendingMut = wf.store.listPendingMutatingTools(ho.handoffId)
      if (pendingMut.length > 0) {
        wf.store.markPendingToolsReconcileRequired(ho.handoffId)
        wf.store.updateHandoffState(ho.handoffId, 'RECONCILE_REQUIRED')
        wf.suspendedReason = 'RECONCILE_REQUIRED'
        this.#persistWorkflow(wf)
        return
      }
      // 2. Crash after SUBMITTED before business commit -> seal synchronously NOW and track async follow-up cleanly (MP-20 / U-P0-6)!
      if (ho.state === 'SUBMITTED') {
        const subs = wf.store.db.prepare(
          'SELECT * FROM submissions WHERE handoff_id = ? AND generation = ? ORDER BY created_at DESC LIMIT 1',
        ).get(ho.handoffId, ho.generation)
        if (subs) {
          const parsedResp = JSON.parse(subs.response_json)
          if (parsedResp?.stagedDeliverable) {
            const p = this.#consumeValidatedDeliverable(wf, ho, parsedResp.stagedDeliverable, subs.submission_id, parsedResp.leaseMeta)
              .then(committed => {
                wf.store.db.prepare('UPDATE submissions SET status = ?, response_json = ? WHERE idem_key = ?')
                  .run('COMMITTED', JSON.stringify(committed), subs.idem_key)
                return committed
              })
              .catch(err => {
                wf.recoveryError = err
                return null
              })
            pendingAsyncConsumptions.push(p)
          }
        }
      }
    }
    if (pendingAsyncConsumptions.length > 0) {
      wf.pendingRecoveryPromise = Promise.all(pendingAsyncConsumptions)
    }
    // 3. Preplanning 3-state recovery (MP-23): draftReceived && !reviewDone -> ensure reviewer offered, never re-plan!
    if (!wf.coreDriven && wf.preplanningState.draftReceived && !wf.preplanningState.reviewDone) {
      const existingRev = wf.store.listHandoffs(wf.workflowId, ['OFFERED', 'CLAIMED']).find(h => h.role === 'reviewer')
      if (!existingRev) {
        this.#offerNextRole(wf, 'reviewer', {
          preplanningProposalHash: wf.preplanningState.proposalHash,
          immutableRequirements: wf.contractHub.current.immutableRequirements,
        }, { fixedRunId: wf.preplanningState.reviewRunId ?? `rev_preplan_${wf.workflowId}_${(wf.preplanningState.proposalHash || 'v1').slice(0, 10)}` })
        this.#persistWorkflow(wf)
      }
    }
  }

  #persistWorkflow(wf) {
    wf.store.saveWorkflowState(wf.workflowId, {
      repoId: wf.repoId ?? null,
      coreDriven: Boolean(wf.coreDriven),
      requestedIsolationMode: wf.workspace.requestedIsolationMode,
      isolationMode: wf.workspace.isolationMode,
      remoteHostIsolated: Boolean(wf.workspace.remoteHostIsolated),
      roMountDeps: wf.workspace.roMountDeps,
      barrierGeneration: wf.workspace.barrier.generation,
      objective: wf.objective,
      contract: wf.contractHub.current,
      plan: wf.plan,
      maxWorkReturns: wf.maxWorkReturns,
      phase: wf.phase,
      checkpoint: wf.checkpoint,
      suspendedReason: wf.suspendedReason,
      preplanningState: wf.preplanningState,
      priorWorkReturns: wf.priorWorkReturns,
      lastExecutorProof: wf.lastExecutorProof,
      lastCompiledReport: wf.lastCompiledReport,
      lastAuditVerdict: wf.lastAuditVerdict,
      terminalGate: wf.terminalGate,
      budgetConfig: wf.budgetConfig,
      budgetSpentUsd: wf.budget.spentUsd,
      budgetState: wf.budget.serializeState(),
      fissionState: wf.fission.serializeState(),
      entityHistory: this.entityRegistry.serializeWorkflowHistory(wf.workflowId),
      defaultLeaseTtlMs: wf.defaultLeaseTtlMs,
      stepSeq: wf.stepSeq,
    })
  }

  #getWf(workflowId) {
    const wf = this.workflows.get(workflowId)
    if (!wf) throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: 'WORKFLOW_NOT_FOUND' })
    return wf
  }

  #offerNextRole(wf, role, material, {
    allowedPaths = null,
    fixedRunId = null,
    unitId = 'root',
    explicitHandoffId = null,
    explicitIntentHash = null,
    allowedToolsOverride = null,
  } = {}) {
    wf.stepSeq += 1
    const stepId = `step_${wf.stepSeq}_${role}`
    const runId = fixedRunId ?? `${wf.workflowId}_${stepId}_c${wf.contractHub.contractRev}_a${wf.contractHub.accRev}`
    const offered = wf.leaseManager.offerRole({
      workflowId: wf.workflowId,
      invocationId: 'inv_1',
      stepId,
      role,
      runId,
      contractRev: wf.contractHub.contractRev,
      accRev: wf.contractHub.accRev,
      entryBaselineDigest: wf.workspace.baselineManifest.treeDigest,
      immutableIntent: {
        unitId,
        objective: wf.objective,
        immutableRequirements: wf.contractHub.current.immutableRequirements,
      },
      handoffMaterial: material,
      allowedPaths,
      explicitHandoffId,
      explicitIntentHash,
      allowedToolsOverride,
    })
    wf.checkpoint = 'PAUSED'
    wf.suspendedReason = 'SUSPENDED_AWAITING_ROLE'
    this.eventBus.emit('role.offered', {
      workflowId: wf.workflowId,
      payload: { handoffId: offered.handoff.handoffId, role, runId, contractRev: wf.contractHub.contractRev },
    })
    return offered.handoff
  }

  /**
   * Real Host Protocol v1 additive `RoleHandoffPort` (`offer / inspect / reconcile / revoke`)
   * 100% contract-aligned with UnitFlowCore's 3-seam `roleHandoff` (U-P0-1)!
   */
  asRoleHandoffPort(workflowId) {
    const wf = this.#getWf(workflowId)
    return Object.freeze({
      offer: async spec => {
        const material = {
          ...(spec.material ?? {}),
          ...(spec.systemPrompt !== undefined ? { systemPrompt: spec.systemPrompt } : {}),
          ...(spec.userPrompt !== undefined ? { userPrompt: spec.userPrompt } : {}),
          ...(spec.taskPrompt !== undefined ? { taskPrompt: spec.taskPrompt } : {}),
          ...(spec.input !== undefined ? { input: spec.input } : {}),
          ...(spec.contract !== undefined ? { coreContract: spec.contract } : {}),
          ...(spec.taskId !== undefined ? { taskId: spec.taskId } : {}),
          ...(spec.attemptId !== undefined ? { attemptId: spec.attemptId } : {}),
          ...(spec.allowedTools !== undefined ? { coreAllowedTools: spec.allowedTools } : {}),
        }
        const ho = this.#offerNextRole(wf, spec.role, material, {
          allowedPaths: spec.allowedPaths ?? null,
          fixedRunId: spec.runId ?? spec.handoffId ?? null,
          unitId: spec.taskId ?? spec.unitId ?? 'root',
          explicitHandoffId: spec.handoffId ?? null,
          explicitIntentHash: spec.inputHash ?? null,
        })
        this.#persistWorkflow(wf)
        return ho
      },
      inspect: async handoffId => wf.store.getHandoff(handoffId),
      reconcile: async handoffId => {
        const ho = wf.store.getHandoff(handoffId)
        if (!ho) return { status: 'PENDING', handoff: null }
        const sealed = wf.store.getSealedRoleRecord(ho.runId)
        if (!sealed) return { status: 'PENDING', handoff: ho }
        const rec = sealed.record ?? {}
        const serverToolEvents = wf.store.listToolEvents(ho.handoffId, ho.generation)
          .filter(e => e.status === 'COMPLETED' && e.result)
        const coreToolEvents = []
        let seq = 0
        for (const ev of serverToolEvents) {
          coreToolEvents.push({
            seq: seq++,
            time: ev.createdAt,
            type: 'tool/call',
            data: { callId: ev.callId, name: ev.toolName, arguments: JSON.stringify(ev.args ?? {}) },
          })
          coreToolEvents.push({
            seq: seq++,
            time: ev.completedAt ?? ev.createdAt,
            type: 'tool/result',
            data: {
              callId: ev.callId,
              name: ev.toolName,
              content: ev.result.content ?? ev.result.stdout ?? '',
              isError: Boolean(ev.result.isError),
              value: ev.result,
              ...(ev.result.structuredVerification ? { structuredVerification: ev.result.structuredVerification } : {}),
            },
          })
        }
        return {
          status: 'DELIVERED',
          handoff: ho,
          sealedRecordSha256: sealed.recordSha256,
          delivery: {
            leaseId: rec.leaseId ?? `lease_sealed_${ho.generation}`,
            generation: sealed.generation ?? ho.generation,
            intentHash: ho.intentHash,
            submissionId: rec.submissionId ?? sealed.receiptHash,
            entityTier: rec.entityTier ?? 'E1',
            result: rec.canonicalResult,
            rawText: rec.coreReportText ?? (typeof rec.rawText === 'string' ? rec.rawText : JSON.stringify(rec.canonicalResult)),
            toolEvents: rec.coreToolEvents ?? coreToolEvents,
          },
        }
      },
      revoke: async (handoffId, reason = 'REVOKED') => wf.leaseManager.revokeHandoff(handoffId, reason),
    })
  }

  listAvailableRoles(workflowId, { now = Date.now() } = {}) {
    const wf = this.#getWf(workflowId)
    wf.leaseManager.expireTimedOutHandoffs(workflowId, now)
    const rows = wf.store.listHandoffs(workflowId, ['OFFERED', 'EXPIRED'])
    return rows.map(h => ({
      handoffId: h.handoffId,
      role: h.role,
      runId: h.runId,
      state: h.state,
      authority: h.authority,
      contractRev: h.contractRev,
      accRev: h.accRev,
      intentHash: h.intentHash,
      generation: h.generation,
      allowedTools: h.handoff.allowedTools,
      allowedPaths: h.handoff.allowedPaths,
    }))
  }

  claimRole({ workflowId, handoffId, entityId, connectionId, declaredModel, signedAttestation, principalSub = null, ttlMs, reserveBudgetUsd = 0, now }) {
    const wf = this.#getWf(workflowId)
    let budgetReservation = null
    if (reserveBudgetUsd > 0) {
      budgetReservation = wf.budget.reserve({
        callId: `claim_${handoffId}_${Date.now()}_${randomUUID().slice(0, 6)}`,
        maxCostUsd: reserveBudgetUsd,
        purpose: 'work',
      })
      if (!budgetReservation.admitted) {
        return {
          claimed: false,
          errorCode: budgetReservation.errorCode,
          budget: budgetReservation,
        }
      }
    }

    const res = wf.leaseManager.claimRole({
      handoffId,
      entityId,
      connectionId,
      declaredModel,
      signedAttestation,
      principalSub,
      ttlMs,
      now,
    })
    if (!res.claimed) {
      if (budgetReservation?.reservationId) wf.budget.release(budgetReservation.reservationId)
      return res
    }
    this.#persistWorkflow(wf)
    this.eventBus.emit('role.claimed', {
      workflowId,
      payload: {
        handoffId,
        leaseId: res.lease.leaseId,
        role: res.lease.role,
        generation: res.lease.generation,
        entityId: res.lease.entityId,
        entityTier: res.lease.entityTier,
      },
    })
    return {
      ...res,
      ...(budgetReservation ? { budgetReservationId: budgetReservation.reservationId } : {}),
      // Self-contained appended prompt so clients that do NOT load MCP Prompts still execute cleanly!
      appendedRoleBrief: this.#buildAppendedBrief(wf, res.handoff),
    }
  }

  #buildAppendedBrief(wf, ho) {
    return [
      `[UnitFlow M-Proto Role Handoff: ${ho.role}]`,
      `Workflow: ${wf.workflowId} | Handoff: ${ho.handoffId} | Generation: ${ho.generation} | Authority: ${ho.authority}`,
      `Contract Revision: ${ho.contractRev}.${ho.accRev} | Intent SHA-256: ${ho.intentHash}`,
      `Authorized MCP Sandbox Tools ONLY: ${ho.handoff.allowedTools.join(', ')}`,
      ho.handoff.allowedPaths ? `Restricted Write Scope: ${ho.handoff.allowedPaths.join(', ')}` : null,
      `Hard Server Invariants: All edits, tests, and probes MUST run inside UnitFlow MCP sandbox tools. Local host edits or self-reported test results are ignored by the authority ledger.`,
      `When finished, deliver your structured result via unitflow_role_submit(leaseId, generation, submissionId, result).`,
    ].filter(Boolean).join('\n')
  }

  renewLease({ workflowId, leaseId, generation, ttlMs, principalSub = null, now }) {
    const wf = this.#getWf(workflowId)
    return wf.leaseManager.renewLease({ leaseId, generation, ttlMs, principalSub, now })
  }

  releaseLease({ workflowId, leaseId, generation, principalSub = null }) {
    const wf = this.#getWf(workflowId)
    return wf.leaseManager.releaseLease({ leaseId, generation, principalSub })
  }

  /**
   * Execute an authorized MCP Sandbox tool under lease + generation fencing and record server receipt.
   */
  async executeSandboxTool({
    workflowId,
    leaseId,
    generation,
    toolName,
    args = {},
    principalSub = null,
    simulateCrashBeforePersist = false,
    now = Date.now(),
  }) {
    const wf = this.#getWf(workflowId)
    const auth = wf.leaseManager.authorizeLeaseTool({
      leaseId,
      generation,
      toolName,
      currentContractRev: wf.contractHub.contractRev,
      currentAccRev: wf.contractHub.accRev,
      principalSub,
      now,
    })
    if (!auth.authorized) return { ok: false, ...auth }

    const { lease, handoff: ho } = auth
    const isMutating = ['unitflow_write', 'unitflow_edit', 'unitflow_apply_patch'].includes(toolName)
      || (toolName === 'unitflow_bash' && ho.authority === 'workspace-write')
    if (ho.authority === 'read-only' && ['unitflow_write', 'unitflow_edit', 'unitflow_apply_patch'].includes(toolName)) {
      return { ok: false, errorCode: 'WORKSPACE_READ_ONLY', role: ho.role }
    }

    const callId = `tc_${randomUUID().slice(0, 12)}`
    wf.store.recordToolPending({
      callId,
      workflowId,
      handoffId: ho.handoffId,
      leaseId: lease.leaseId,
      generation: lease.generation,
      toolName,
      isMutating,
      args,
    })

    let result
    try {
      if (toolName === 'unitflow_read') {
        result = await wf.workspace.readFile(args.filePath, { offset: args.offset, limit: args.limit })
      } else if (toolName === 'unitflow_grep') {
        result = await wf.workspace.grep(args.pattern, { subPath: args.path, maxResults: args.maxResults })
      } else if (toolName === 'unitflow_glob') {
        result = await wf.workspace.glob(args.pattern, { maxResults: args.maxResults })
      } else if (toolName === 'unitflow_workspace_status') {
        result = await wf.workspace.workspaceStatus({ offset: args.offset, limit: args.limit })
      } else if (toolName === 'unitflow_workspace_diff') {
        result = await wf.workspace.workspaceDiff({ filePath: args.filePath })
      } else if (toolName === 'unitflow_write') {
        result = await wf.workspace.writeFile(args.filePath, args.content, { allowedPaths: ho.handoff.allowedPaths })
      } else if (toolName === 'unitflow_edit') {
        result = await wf.workspace.editFile(args.filePath, args.oldString, args.newString, {
          replaceAll: args.replaceAll,
          allowedPaths: ho.handoff.allowedPaths,
        })
      } else if (toolName === 'unitflow_apply_patch') {
        result = await wf.workspace.applyPatch(args.patchText, { allowedPaths: ho.handoff.allowedPaths })
      } else if (toolName === 'unitflow_bash') {
        const res = await wf.workspace.runBash(args.command, {
          mode: ho.authority === 'workspace-write' ? 'workspace-write' : 'read-only',
          timeoutMs: args.timeoutMs ?? 30000,
        })
        // Attach structured verification if this bash command invoked a real test runner (unified with unitflow_probe!)
        const runner = parseRealTestRunnerCommand(args.command, { isPassing: res.exitCode === 0 })
        let structuredVerification = null
        if (runner.isRealRunner) {
          const diff = await wf.workspace.currentDiffAsync()
          const classification = classifyProbeProvenance({
            command: args.command,
            baselineManifest: wf.workspace.baselineManifest,
            diffManifest: diff,
            workspaceDir: wf.workspace.workDir,
            exitCode: res.exitCode,
            stdout: res.stdout,
            stderr: res.stderr,
            isIndependentAuditor: false,
          })
          structuredVerification = {
            verifiedByServer: true,
            kind: classification.kind,
            provenance: classification.tier,
            anchored: classification.anchored,
            ...(classification.runner ? { runner: classification.runner } : {}),
            ...(classification.ephemeralTmpScript ? { ephemeralTmpScript: true } : {}),
            exitCode: res.exitCode,
            passed: classification.passed,
            targetPaths: classification.targetPaths ?? classification.referencedRepoFiles ?? [],
            candidateDigest: res.candidateDigest,
            snapshotGeneration: res.generation,
          }
        }
        result = { ok: res.exitCode === 0, ...res, structuredVerification }
      } else if (toolName === 'unitflow_probe') {
        result = await runIsolatedProbe({
          workspace: wf.workspace,
          command: args.command ?? null,
          probeScript: args.probeScript ?? null,
          interpreter: args.interpreter ?? 'node',
          targetPaths: args.targetPaths ?? [],
          timeoutMs: args.timeoutMs ?? 30000,
          isIndependentAuditor: ho.role === 'result_check' && ['E2', 'E3', 'E4'].includes(lease.entityTier),
        })
      } else if (toolName === 'unitflow_evidence_get') {
        result = {
          ok: true,
          contractRev: wf.contractHub.contractRev,
          accRev: wf.contractHub.accRev,
          snapshotGeneration: wf.workspace.barrier.generation,
          toolEvents: wf.store.listToolEvents(args.handoffId ?? ho.handoffId),
          falsifications: wf.falsificationLedger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 }),
          bestCandidate: wf.candidatePool.bestCandidate ? {
            id: wf.candidatePool.bestCandidate.snapshot.id,
            integrityDigest: wf.candidatePool.bestCandidate.snapshot.integrityDigest,
            provenanceTier: wf.candidatePool.bestCandidate.provenanceTier,
          } : null,
        }
      } else {
        result = { ok: false, errorCode: 'UNKNOWN_SANDBOX_TOOL', toolName }
      }
    } catch (err) {
      result = { ok: false, isError: true, errorCode: err?.code ?? 'SANDBOX_TOOL_ERROR', error: String(err?.message ?? err) }
    }

    // Re-check fencing token AFTER execution (MP-07: if lease expired or got fenced while running, reject authority!)
    const postAuth = wf.leaseManager.authorizeLeaseTool({
      leaseId,
      generation,
      toolName,
      currentContractRev: wf.contractHub.contractRev,
      currentAccRev: wf.contractHub.accRev,
      principalSub,
      now: Date.now(),
    })
    if (!postAuth.authorized) {
      return { ok: false, errorCode: postAuth.errorCode, fencedOutDuringExecution: true }
    }

    // MP-19 crash-injection point: mutating tool finished on disk, crash BEFORE persisting tool result!
    if (simulateCrashBeforePersist && isMutating) {
      return { ok: false, simulatedCrashBeforeToolPersist: true, callId }
    }

    const storedResult = {
      callId,
      toolName,
      verifiedByServer: true,
      ok: Boolean(result?.ok),
      isError: Boolean(result?.isError || !result?.ok),
      exitCode: result?.exitCode ?? (result?.ok ? 0 : 1),
      stdout: result?.stdout ?? '',
      stderr: result?.stderr ?? '',
      content: result?.stdout
        ? `${result.stdout}${result.stderr ? '\n' + result.stderr : ''}`
        : JSON.stringify(result).slice(0, 2000),
      candidateDigest: result?.candidateDigest ?? (await wf.workspace.currentManifestAsync()).treeDigest,
      snapshotGeneration: result?.generation ?? result?.snapshotGeneration ?? wf.workspace.barrier.generation,
      provenanceTier: result?.provenanceTier ?? result?.structuredVerification?.provenance ?? null,
      structuredVerification: result?.structuredVerification ?? null,
    }
    wf.store.recordToolCompleted(callId, storedResult)
    this.eventBus.emit(toolName === 'unitflow_probe' ? 'probe.verified' : 'tool.executed', {
      workflowId,
      payload: {
        callId,
        toolName,
        role: ho.role,
        ok: storedResult.ok,
        generation: storedResult.snapshotGeneration,
        provenance: storedResult.structuredVerification?.provenance ?? null,
      },
    })

    // Advance O5 falsification snapshotGeneration whenever workspace actually mutated & persist immediately!
    if (result?.mutated || ['unitflow_write', 'unitflow_edit', 'unitflow_apply_patch'].includes(toolName)) {
      if (result?.ok) {
        wf.falsificationLedger.advanceSnapshotGeneration(wf.workspace.barrier.generation)
        this.#persistWorkflow(wf)
      }
    }

    return {
      ...result,
      callId,
      verifiedByServer: true,
      generation: wf.workspace.barrier.generation,
    }
  }

  /**
   * Submit a role deliverable via protocol handoff (idempotent, fenced, schema-validated).
   * Accepts either structured object OR raw text (if an uncontrolled host wrapped JSON in Markdown -> MP-09!).
   */
  async submitRoleDeliverable({
    workflowId,
    leaseId,
    generation,
    submissionId = randomUUID(),
    result,
    rawText = null,
    budgetReservationId = null,
    actualCostUsd = null,
    principalSub = null,
    simulateCrashAfterSubmitBeforeCommit = false,
    now = Date.now(),
  }) {
    const wf = this.#getWf(workflowId)
    if (wf.pendingRecoveryPromise) {
      await wf.pendingRecoveryPromise
      wf.pendingRecoveryPromise = null
    }
    const lease = wf.store.getLease(leaseId)
    if (!lease) return { accepted: false, errorCode: 'LEASE_NOT_FOUND' }
    if (lease.principalSub && principalSub !== null && lease.principalSub !== String(principalSub)) {
      return { accepted: false, errorCode: 'LEASE_PRINCIPAL_MISMATCH' }
    }
    const ho = wf.store.getHandoff(lease.handoffId)
    if (!ho) return { accepted: false, errorCode: 'HANDOFF_NOT_FOUND' }

    // 1. Parse canonical result (handles uncontrolled host Markdown wrapping cleanly -> MP-09!)
    let canonicalResult = result
    let markdownRepaired = false
    if (canonicalResult === undefined && typeof rawText === 'string') {
      try {
        const parsed = parseModelJSON(rawText, { envelope: true })
        canonicalResult = parsed.value
        markdownRepaired = Boolean(parsed.repaired || (Array.isArray(parsed.repairs) && parsed.repairs.length > 0) || rawText.includes('```'))
      } catch (err) {
        return { accepted: false, errorCode: 'ROLE_RESULT_JSON_INVALID', error: String(err?.message ?? err) }
      }
    }
    if (!canonicalResult || typeof canonicalResult !== 'object') {
      return { accepted: false, errorCode: 'ROLE_RESULT_OBJECT_REQUIRED' }
    }

    // Reject forged provider-trace claims inside submission payload (MP-34!)
    if (canonicalResult.proofType === 'provider-trace-v1' || canonicalResult.fakeProviderFinish === 'stop' || canonicalResult.requests !== undefined) {
      return {
        accepted: false,
        errorCode: 'FORGED_PROVIDER_TRACE_REJECTED',
        reason: 'External MCP role cannot inject provider-trace-v1 or claim native finish=stop model events (MP-34).',
      }
    }

    // 2. Idempotency check BEFORE generation/state rejection so duplicate retries return original receipt (MP-21!)
    const idemKey = wf.leaseManager.idempotencyKey(ho, generation, submissionId)
    const payloadSha256 = sha256Json(canonicalResult)
    const priorSub = wf.store.getSubmission(idemKey)
    if (priorSub) {
      if (priorSub.payloadSha256 === payloadSha256) {
        return { ...priorSub.response, idempotentReplay: true }
      }
      return {
        accepted: false,
        errorCode: 'SUBMISSION_IDEMPOTENCY_CONFLICT',
        submissionId,
        reason: 'Same submissionId replayed with different payload content (MP-21).',
      }
    }

    // 3. Enforce active lease, monotonic generation fencing, principal ownership & contract revision freshness!
    const auth = wf.leaseManager.authorizeLeaseTool({
      leaseId,
      generation,
      toolName: 'unitflow_role_submit',
      currentContractRev: wf.contractHub.contractRev,
      currentAccRev: wf.contractHub.accRev,
      principalSub,
      now,
    })
    if (!auth.authorized) return { accepted: false, ...auth }

    // Reject stale candidateDigest if auditor or executor explicitly cited an outdated digest (MP-11!)
    const currentManifest = await wf.workspace.currentManifestAsync()
    if (!currentManifest.provenanceValid) {
      return { accepted: false, errorCode: 'PROVENANCE_FAILED', reason: currentManifest.errorMessage }
    }
    const currentDiff = await wf.workspace.currentDiffAsync()
    if (canonicalResult.contractRev !== undefined && canonicalResult.contractRev !== wf.contractHub.contractRev) {
      return {
        accepted: false,
        errorCode: 'STALE_CONTRACT_REV_SUBMISSION',
        suppliedContractRev: canonicalResult.contractRev,
        currentContractRev: wf.contractHub.contractRev,
      }
    }
    if (canonicalResult.candidateDigest && canonicalResult.candidateDigest !== currentManifest.treeDigest) {
      return {
        accepted: false,
        errorCode: 'STALE_CANDIDATE_DIGEST_SUBMISSION',
        suppliedDigest: canonicalResult.candidateDigest,
        currentDigest: currentManifest.treeDigest,
      }
    }

    // Collect server-verified tool receipts BEFORE pre-commit validation
    const serverTools = wf.store.listToolEvents(ho.handoffId, generation)
      .filter(e => e.status === 'COMPLETED' && e.result)
      .map(e => ({ ...e.result, arguments: e.args }))

    // U-P0-2: Validate full role deliverable & compile execution report STRICTLY BEFORE staging SUBMITTED / sealing / COMMITTED!
    // Applies to BOTH adapter-standalone AND core-unified modes so malformed deliverables NEVER burn leases!
    let preCompiledReport = null
    let outcomeNormalized = false
    if ((ho.role === 'executor' || ho.role === 'result_work') && canonicalResult.outcome === 'BLOCK') {
      canonicalResult = { ...canonicalResult, outcome: 'BLOCKED' }
      outcomeNormalized = true
    }
    if (ho.role === 'preplanning') {
      if (wf.coreDriven) {
        const parsedProposal = proposalSchema.safeParse(canonicalResult)
        if (!parsedProposal.success) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            role: ho.role,
            reason: `core-unified preplanning deliverable failed Core proposalSchema validation: ${parsedProposal.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')}`,
            issues: parsedProposal.error.issues,
          }
        }
        try {
          checkPlanningAcceptance(1, parsedProposal.data)
        } catch (err) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            coreErrorCode: err?.code ?? 'PREPLANNING_ACCEPTANCE_PROTOCOL_REQUIRED',
            role: ho.role,
            reason: String(err?.message ?? err),
          }
        }
      }
    } else if (ho.role === 'reviewer') {
      if (wf.coreDriven) {
        const reviewMaterial = ho.handoff?.material ?? ho.handoffMaterial ?? {}
        const reviewInput = reviewMaterial?.input ?? ho.handoff?.input ?? {}
        const sysPrompt = String(reviewMaterial?.systemPrompt ?? '')
        const isRootBlueprintAudit = Boolean(
          sysPrompt.startsWith('RULE_BLUEPRINT_AUDIT_V1')
          || reviewInput?.kind === 'rootEntry',
        )
        if (isRootBlueprintAudit) {
          const parsedRev = blueprintDecision.safeParse(canonicalResult)
          if (!parsedRev.success) {
            return {
              accepted: false,
              recoverable: true,
              errorCode: 'DELIVERABLE_VALIDATION_FAILED',
              role: ho.role,
              reason: `core-unified root blueprint reviewer failed Core blueprintDecision validation (allowed verdict: ["APPROVE", "REJECT"]; do not use "RETURN"): ${parsedRev.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')}`,
              issues: parsedRev.error.issues,
            }
          }
        } else {
          try {
            validateReview('reviewer', canonicalResult, reviewInput)
          } catch (err) {
            return {
              accepted: false,
              recoverable: true,
              errorCode: 'DELIVERABLE_VALIDATION_FAILED',
              coreErrorCode: err?.code ?? 'REVISION_REVIEW_INVALID',
              role: ho.role,
              reason: `core-unified revision reviewer failed Core validateReview validation (allowed verdict: ["APPROVE", "REJECT", "NEEDS_USER"] with valid JSON Pointer issues; do not use "RETURN"): ${String(err?.message ?? err)}`,
            }
          }
        }
      } else if (!['APPROVE', 'RETURN', 'REJECT'].includes(canonicalResult.verdict)) {
        return {
          accepted: false,
          recoverable: true,
          errorCode: 'DELIVERABLE_VALIDATION_FAILED',
          role: ho.role,
          reason: 'reviewer deliverable must include verdict in ["APPROVE", "RETURN", "REJECT"].',
        }
      }
    } else if (ho.role === 'unit_router') {
      if (wf.coreDriven) {
        const parsedRoute = unitRouteSchema.safeParse(canonicalResult)
        if (!parsedRoute.success) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            role: ho.role,
            reason: `unit_router deliverable failed Core unitRouteSchema validation: ${parsedRoute.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')}`,
            issues: parsedRoute.error.issues,
          }
        }
      }
    } else if (ho.role === 'result_check') {
      if (wf.coreDriven) {
        const rcInput = ho.handoff?.material?.input ?? ho.handoff?.input ?? ho.handoffMaterial?.input ?? {}
        try {
          validateReview('result_check', canonicalResult, rcInput)
        } catch (err) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            coreErrorCode: err?.code ?? 'RESULT_CHECK_SCHEMA_INVALID',
            role: ho.role,
            reason: `core-unified result_check accepts verdict "ACCEPT" (with issues: []) or "RETURN" (with concrete issues containing valid JSON Pointer path, item, reason, expected, observed, and correction: "WORK"|"REPORT"|"PLAN"; do not submit "FAIL" — exhausted RETURN(WORK) commits honestly as FAILED): ${String(err?.message ?? err)}`,
          }
        }
      } else if (!['ACCEPT', 'RETURN', 'FAIL'].includes(canonicalResult.verdict)) {
        return {
          accepted: false,
          recoverable: true,
          errorCode: 'DELIVERABLE_VALIDATION_FAILED',
          role: ho.role,
          reason: 'result_check deliverable must include verdict in ["ACCEPT", "RETURN", "FAIL"].',
        }
      }
      if (wf.coreDriven && canonicalResult.verdict === 'ACCEPT' && currentManifest.provenanceValid) {
        const allReceipts = []
        for (const h of wf.store.listHandoffs(wf.workflowId)) {
          for (const ev of wf.store.listToolEvents(h.handoffId)) {
            if (ev.status !== 'COMPLETED' || !ev.result?.verifiedByServer || !ev.result.structuredVerification) continue
            allReceipts.push({ ...ev.result, arguments: ev.args, handoffId: h.handoffId })
          }
        }
        const preAgg = aggregateDigestReceipts(allReceipts, { candidateDigest: currentManifest.treeDigest, requireReceiptDigest: true })
        if (preAgg.totalFailed > 0) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            role: ho.role,
            failingCallIds: preAgg.failingCallIds,
            reason: `Cannot seal ACCEPT while unresolved failing repository test/probe receipt(s) [${preAgg.failingCallIds.join(', ')}] exist on final candidateDigest ${currentManifest.treeDigest.slice(0, 12)}. Keep this active lease: if a real defect exists, submit verdict="RETURN" (with concrete issues and correction="WORK"); if an earlier non-test command errored, re-run a clean passing unmodified repository test via unitflow_probe before re-submitting ACCEPT.`,
          }
        }
        if (preAgg.nativePassed === 0 && preAgg.anchoredPassed === 0) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            role: ho.role,
            reason: `Cannot seal ACCEPT: zero untainted REPO_NATIVE_TEST or REPO_ANCHORED_PROBE passing receipts exist on final candidateDigest ${currentManifest.treeDigest.slice(0, 12)} (sealing now would terminate as UNRESOLVED/ALL_LIMITED). Keep this active lease and execute at least one unmodified repository test or positive repo-anchored unitflow_probe before re-submitting ACCEPT (or submit verdict="RETURN" with concrete issues if verification is blocked).`,
          }
        }
      }
    } else if (ho.role === 'executor' || ho.role === 'result_work') {
      if (!['PASS', 'FAILED', 'BLOCKED'].includes(canonicalResult.outcome) || typeof canonicalResult.summary !== 'string' || !canonicalResult.summary.trim()) {
        return {
          accepted: false,
          recoverable: true,
          errorCode: 'DELIVERABLE_VALIDATION_FAILED',
          role: ho.role,
          reason: `${ho.role} deliverable requires outcome in ["PASS","FAILED","BLOCKED"] and a non-empty summary string.`,
        }
      }
      if (!wf.coreDriven) {
        try {
          const acceptancePlan = {
            requirements: wf.contractHub.current.immutableRequirements.map(r => ({
              id: r.reqId,
              statement: r.text,
            })),
          }
          preCompiledReport = compileAdapterExecutionReport({
            claim: canonicalResult,
            serverToolReceipts: serverTools,
            diffManifest: currentDiff,
            acceptancePlan,
            targetCandidateDigest: currentManifest.treeDigest,
          })
        } catch (err) {
          return {
            accepted: false,
            recoverable: true,
            errorCode: 'DELIVERABLE_VALIDATION_FAILED',
            role: ho.role,
            reason: String(err?.message ?? err),
          }
        }
      }
    }

    // Settle budget only AFTER validation succeeds!
    let budgetSettlement = null
    if (budgetReservationId && actualCostUsd !== null) {
      budgetSettlement = wf.budget.settle(budgetReservationId, actualCostUsd)
    }

    const proof = buildExternalRoleProof({
      workflowId: wf.workflowId,
      taskId: ho.intent.unitId ?? 'root',
      attemptId: ho.runId,
      contextVersion: wf.contractHub.contractRev,
      role: ho.role,
      runId: ho.runId,
      leaseId: lease.leaseId,
      generation: lease.generation,
      submissionId,
      intentHash: ho.intentHash,
      handoffHash: ho.handoffHash,
      entityTier: lease.entityTier,
      entityId: lease.entityId,
      entryBaselineDigest: ho.entryBaselineDigest,
      candidateDigest: currentManifest.treeDigest,
      snapshotGeneration: wf.workspace.barrier.generation,
      serverToolEvents: serverTools,
      canonicalResult,
    })
    const proofCheck = verifyExternalRoleProof(proof, {
      intentHash: ho.intentHash,
      generation: lease.generation,
      candidateDigest: currentManifest.treeDigest,
    })
    if (!proofCheck.valid) {
      return { accepted: false, errorCode: proofCheck.errorCode }
    }

    // Pre-commit validation for auditor style-only returns (MP-15!)
    if (ho.role === 'result_check' && canonicalResult.verdict === 'RETURN') {
      const styleCheck = validateAuditorReturnIssues(
        canonicalResult.issues ?? [],
        wf.contractHub.current.immutableRequirements,
      )
      if (styleCheck.allRejectedAsStyle) {
        return {
          accepted: false,
          errorCode: 'AUDIT_UNRELATED_STYLE_PREFERENCE_REJECTED',
          rejectedStyleIssues: styleCheck.rejectedStyleIssues,
          reason: 'Auditor RETURN verdict cited only personal style preferences unrelated to immutable Layer-1 requirements (MP-15).',
        }
      }
    }

    const stagedDeliverable = {
      canonicalResult,
      rawText: outcomeNormalized ? JSON.stringify(canonicalResult) : (typeof rawText === 'string' ? rawText : null),
      proof,
      serverTools,
      preCompiledReport,
      diffManifest: currentDiff,
      candidateDigest: currentManifest.treeDigest,
      markdownRepaired,
      budgetSettlement,
    }
    const leaseMeta = { leaseId: lease.leaseId, entityId: lease.entityId, entityTier: lease.entityTier }

    wf.store.tx(() => {
      wf.store.updateHandoffState(ho.handoffId, 'SUBMITTED')
      wf.store.saveSubmission({
        idemKey,
        workflowId: wf.workflowId,
        handoffId: ho.handoffId,
        generation,
        submissionId,
        payloadSha256,
        status: 'SUBMITTED',
        response: { accepted: true, staged: true, stagedDeliverable, leaseMeta },
      })
      // Persist settled budget state atomically with SUBMITTED staging so crash-before-commit NEVER loses settled spend!
      this.#persistWorkflow(wf)
    })

    // MP-20 crash-injection point: persisted SUBMITTED, crash BEFORE business commit!
    if (simulateCrashAfterSubmitBeforeCommit) {
      return { accepted: true, simulatedCrashAfterSubmit: true, handoffId: ho.handoffId, submissionId }
    }

    const committed = await this.#consumeValidatedDeliverable(wf, ho, stagedDeliverable, submissionId, leaseMeta)
    // Update stored idempotency response with final committed result
    wf.store.db.prepare('UPDATE submissions SET status = ?, response_json = ? WHERE idem_key = ?')
      .run('COMMITTED', JSON.stringify(committed), idemKey)
    return committed
  }

  async #consumeValidatedDeliverable(wf, ho, stagedDeliverable, submissionId, leaseMeta) {
    const {
      canonicalResult,
      rawText = null,
      proof,
      serverTools,
      preCompiledReport = null,
      diffManifest: stagedDiff = null,
      candidateDigest = null,
      markdownRepaired,
      budgetSettlement,
    } = stagedDeliverable
    // Seal synchronously BEFORE any async step so crash recovery (`reopenWorkflow`) immediately observes COMMITTED!
    const diffManifest = stagedDiff ?? wf.workspace.currentDiff()
    const effectiveDigest = candidateDigest ?? proof?.handoff?.candidateDigest ?? diffManifest.currentDigest

    // Atomically seal the role record and commit lease + handoff state in one SQLite transaction (MP-25 / P1-11)
    let sealed
    wf.store.tx(() => {
      sealed = wf.store.sealRoleRecord({
        runId: ho.runId,
        workflowId: wf.workflowId,
        handoffId: ho.handoffId,
        role: ho.role,
        generation: ho.generation,
        receiptHash: proof.handoff.receiptHash,
        record: {
          role: ho.role,
          runId: ho.runId,
          leaseId: leaseMeta.leaseId,
          submissionId,
          entityTier: leaseMeta.entityTier,
          proofType: proof.proofType,
          receiptHash: proof.handoff.receiptHash,
          candidateDigest: effectiveDigest,
          canonicalResult,
          ...(typeof rawText === 'string' ? { rawText } : {}),
        },
      })
      wf.store.updateLeaseStatus(leaseMeta.leaseId, 'COMMITTED')
      wf.store.updateHandoffState(ho.handoffId, 'COMMITTED')
    })

    let nextRoleOffered = null
    let compiledReport = null
    let candidateAdmission = null
    let terminalGate = null

    if (wf.coreDriven) {
      // In Core-driven mode, UnitFlowEngine/UnitFlowOrchestrator owns all role transitions via RoleHandoffPort.reconcile()!
      this.#persistWorkflow(wf)
      this.eventBus.emit('role.committed', {
        workflowId: wf.workflowId,
        payload: { role: ho.role, runId: ho.runId, entityTier: leaseMeta.entityTier, coreDriven: true },
      })
      return {
        accepted: true,
        coreDriven: true,
        role: ho.role,
        runId: ho.runId,
        handoffId: ho.handoffId,
        submissionId,
        sealedRecordSha256: sealed.recordSha256,
        receiptHash: proof.handoff.receiptHash,
        proofType: proof.proofType,
        entityTier: leaseMeta.entityTier,
        markdownRepaired,
        ...(budgetSettlement ? { budgetSettlement } : {}),
        workflowLockHeld: this.isWorkflowLockHeld(wf.workflowId),
      }
    }

    if (ho.role === 'preplanning') {
      // MP-23 + U-P0-5: Three-state preplanning persistence with monotonic draftSeq + proposalHash in reviewer runId!
      wf.preplanningState.stage = 'DRAFT_RECEIVED'
      wf.preplanningState.draftReceived = true
      wf.preplanningState.draftSeq = (wf.preplanningState.draftSeq ?? 0) + 1
      wf.preplanningState.proposalHash = sha256Json(canonicalResult)
      wf.preplanningState.reviewRunId = `rev_preplan_${wf.workflowId}_c${wf.contractHub.contractRev}_d${wf.preplanningState.draftSeq}_${wf.preplanningState.proposalHash.slice(0, 8)}`
      nextRoleOffered = this.#offerNextRole(wf, 'reviewer', {
        proposal: canonicalResult,
        proposalHash: wf.preplanningState.proposalHash,
        immutableRequirements: wf.contractHub.current.immutableRequirements,
      }, { fixedRunId: wf.preplanningState.reviewRunId })
    } else if (ho.role === 'reviewer') {
      if (canonicalResult.verdict === 'APPROVE') {
        wf.preplanningState.stage = 'CORE_COMMITTED'
        wf.preplanningState.reviewDone = true
        wf.preplanningState.coreCommitted = true
        nextRoleOffered = this.#offerNextRole(wf, 'unit_router', {
          approvedProposalHash: wf.preplanningState.proposalHash,
          immutableRequirements: wf.contractHub.current.immutableRequirements,
        })
      } else {
        wf.preplanningState.stage = 'AWAITING_DRAFT'
        wf.preplanningState.draftReceived = false
        nextRoleOffered = this.#offerNextRole(wf, 'preplanning', {
          reviewerFeedback: canonicalResult.reason ?? 'Revision requested',
          immutableRequirements: wf.contractHub.current.immutableRequirements,
        })
      }
    } else if (ho.role === 'unit_router') {
      nextRoleOffered = this.#offerNextRole(wf, 'executor', {
        routeDecision: canonicalResult,
        immutableRequirements: wf.contractHub.current.immutableRequirements,
        acceptanceMapping: wf.contractHub.current.acceptanceMapping,
      })
    } else if (ho.role === 'executor' || ho.role === 'result_work') {
      // O6a + U-P0-3: Reuse pre-validated candidate-digest-bound report (or compile freshly on recovery)
      const acceptancePlan = {
        requirements: wf.contractHub.current.immutableRequirements.map(r => ({
          id: r.reqId,
          statement: r.text,
        })),
      }
      compiledReport = preCompiledReport ?? compileAdapterExecutionReport({
        claim: canonicalResult,
        serverToolReceipts: serverTools,
        diffManifest,
        acceptancePlan,
        targetCandidateDigest: effectiveDigest,
      })
      wf.lastExecutorProof = proof
      wf.lastCompiledReport = compiledReport

      // F5 + U-P0-3: Capture S_best strictly from CURRENT-candidate mechanical evidence with honest failure counts!
      const m = compiledReport.mechanicalSummary
      const verifiedRows = compiledReport.disposition.executionReport?.verification ?? []
      const verifiedUntaintedCount = verifiedRows.filter(v => v.status === 'VERIFIED').length
      const limitedCount = verifiedRows.filter(v => v.status === 'LIMITED').length
      const totalFailures = (m.repoNativeTestsFailed ?? 0) + (m.repoAnchoredProbesFailed ?? 0)
      const passingNativeCmd = serverTools.find(t =>
        t.structuredVerification?.provenance === PROVENANCE_TIER.REPO_NATIVE_TEST
        && t.structuredVerification?.passed === true
        && (!t.structuredVerification.candidateDigest || t.structuredVerification.candidateDigest === effectiveDigest),
      )?.arguments?.command ?? null

      if ((m.repoNativeTestsPassed > 0 || m.repoAnchoredProbesPassed > 0) && totalFailures === 0) {
        candidateAdmission = await wf.candidatePool.captureAndAdmit({
          contractRev: wf.contractHub.contractRev,
          accRev: wf.contractHub.accRev,
          provenanceTier: m.highestProvenanceTier,
          verifiedUntaintedCount: Math.max(verifiedUntaintedCount, m.repoNativeTestsPassed > 0 ? 1 : 0),
          limitedCount,
          untaintedRepoTestsPassed: m.repoNativeTestsPassed,
          untaintedRepoTestsFailed: totalFailures,
          untaintedAnchoredProbesPassed: m.repoAnchoredProbesPassed,
          hasConfirmedDefect: canonicalResult.outcome === 'FAILED',
          revalidationCommand: passingNativeCmd,
          label: `${ho.role}_g${wf.workspace.barrier.generation}`,
        })
      }

      if (wf.plan.requiresIndependentAudit) {
        const blindMaterial = buildBlindFirstAuditHandoff({
          stage: 'blind_initial',
          immutableRequirements: wf.contractHub.current.immutableRequirements,
          acceptanceMapping: wf.contractHub.current.acceptanceMapping,
          candidateDigest: effectiveDigest,
          diffSummary: {
            changedFileCount: diffManifest.changedFileCount,
            changedFiles: diffManifest.changedFiles,
          },
          serverVerifiedReceipts: serverTools.map(t => ({
            callId: t.callId,
            toolName: t.toolName,
            exitCode: t.exitCode,
            structuredVerification: t.structuredVerification,
          })),
          falsificationProjection: wf.falsificationLedger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 }),
        })
        nextRoleOffered = this.#offerNextRole(wf, 'result_check', blindMaterial)
      } else {
        terminalGate = await this.finalizeWorkflow(wf.workflowId, {
          hasConfirmedDefect: canonicalResult.outcome === 'FAILED' || totalFailures > 0,
        })
      }
    } else if (ho.role === 'result_check') {
      const auditedDigest = wf.lastExecutorProof?.handoff?.candidateDigest ?? effectiveDigest
      wf.lastAuditVerdict = {
        verdict: canonicalResult.verdict,
        reason: canonicalResult.reason ?? '',
        issues: canonicalResult.issues ?? [],
        auditedCandidateDigest: auditedDigest,
        entityTier: leaseMeta.entityTier,
        independenceVerified: ['E2', 'E3', 'E4'].includes(leaseMeta.entityTier),
        auditorReceipts: serverTools,
      }

      // Filter & aggregate auditor's own receipts strictly to auditedDigest (U-P0-3 / v4.8 shared aggregator)
      const auditorAgg = aggregateDigestReceipts(
        serverTools.map(t => ({ ...t, handoffId: ho.handoffId })),
        { candidateDigest: auditedDigest },
      )
      const auditAnchoredPasses = auditorAgg.anchoredPassed
      const auditAnchoredFailures = auditorAgg.anchoredFailed
      const auditNativePasses = auditorAgg.nativePassed
      const auditNativeFailures = auditorAgg.nativeFailed
      const auditMechanicalFailures = auditorAgg.totalFailed

      if (canonicalResult.verdict === 'ACCEPT' && auditMechanicalFailures === 0) {
        const execM = wf.lastCompiledReport?.mechanicalSummary ?? {
          repoNativeTestsPassed: 0,
          repoNativeTestsFailed: 0,
          repoAnchoredProbesPassed: 0,
          repoAnchoredProbesFailed: 0,
        }
        const totalNative = execM.repoNativeTestsPassed + auditNativePasses
        const totalAnchored = execM.repoAnchoredProbesPassed + auditAnchoredPasses
        const totalFailed = (execM.repoNativeTestsFailed ?? 0) + (execM.repoAnchoredProbesFailed ?? 0) + auditMechanicalFailures
        if ((totalNative > 0 || totalAnchored > 0) && totalFailed === 0) {
          const passingAuditCmd = auditorAgg.passingNativeCmd
          candidateAdmission = await wf.candidatePool.captureAndAdmit({
            contractRev: wf.contractHub.contractRev,
            accRev: wf.contractHub.accRev,
            provenanceTier: totalNative > 0 ? PROVENANCE_TIER.REPO_NATIVE_TEST : PROVENANCE_TIER.REPO_ANCHORED_PROBE,
            verifiedUntaintedCount: Math.max(
              (wf.lastCompiledReport?.disposition?.executionReport?.verification ?? []).filter(v => v.status === 'VERIFIED').length,
              totalNative > 0 ? 1 : 0,
            ),
            limitedCount: (wf.lastCompiledReport?.disposition?.executionReport?.verification ?? []).filter(v => v.status === 'LIMITED').length,
            untaintedRepoTestsPassed: totalNative,
            untaintedRepoTestsFailed: totalFailed,
            untaintedAnchoredProbesPassed: totalAnchored,
            hasConfirmedDefect: false,
            revalidationCommand: passingAuditCmd,
            label: `audited_accept_g${wf.workspace.barrier.generation}`,
          })
        }
        terminalGate = await this.finalizeWorkflow(wf.workflowId, {
          hasConfirmedDefect: totalFailed > 0,
          currentCandidateDigest: auditedDigest,
        })
      } else {
        // U-P0-4: Bind audit rejection strictly to auditedDigest!
        // Confirmed FAIL verdict or failing mechanical test/probe DISQUALIFIES that candidate from S_best forever!
        // Non-defect RETURN caveat caps fallback delivery of that candidate at LIMITED (never false VERIFIED).
        if (canonicalResult.verdict === 'FAIL' || auditMechanicalFailures > 0) {
          wf.candidatePool.markCandidateDefective(auditedDigest, canonicalResult.reason || 'AUDITED_FAIL_OR_TEST_FAILURE')
        } else {
          wf.candidatePool.markCandidateAuditCaveat(auditedDigest, canonicalResult.reason || 'AUDITED_RETURN_CAVEAT')
        }

        if (canonicalResult.verdict === 'RETURN' && wf.priorWorkReturns < wf.maxWorkReturns && !wf.budget.frozenByOvershoot) {
          wf.priorWorkReturns += 1
          const nextGen = wf.workspace.barrier.generation + 1
          wf.falsificationLedger.advanceSnapshotGeneration(nextGen)
          for (const [idx, issue] of (canonicalResult.issues ?? []).entries()) {
            wf.falsificationLedger.record({
              unitScope: 'root',
              hypothesisId: `ret_${wf.priorWorkReturns}_${idx}`,
              statement: String(issue.item ?? 'defect'),
              counterexample: String(issue.reason ?? ''),
              snapshotGeneration: nextGen,
            })
          }
          const reworkSelection = shouldUseWarmPrefixRework({
            priorWorkReturns: wf.priorWorkReturns - 1,
            executorPromptTokens: canonicalResult.measuredExecutorPromptTokens ?? null,
            issueCount: (canonicalResult.issues ?? []).length || 1,
            affectedFiles: Math.max(1, diffManifest.changedFileCount),
          })
          nextRoleOffered = this.#offerNextRole(wf, 'result_work', {
            reworkReason: canonicalResult.reason,
            issues: canonicalResult.issues ?? [],
            reworkMode: reworkSelection,
            falsificationProjection: wf.falsificationLedger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 }),
            immutableRequirements: wf.contractHub.current.immutableRequirements,
          })
        } else {
          // If FAIL or rework exhausted on the exact audited candidate, mark defective and finalize!
          if (canonicalResult.verdict !== 'ACCEPT' && wf.candidatePool.bestCandidate?.snapshot?.integrityDigest === auditedDigest) {
            wf.candidatePool.markCandidateDefective(auditedDigest, canonicalResult.reason || 'FINAL_AUDIT_REJECTED')
          }
          terminalGate = await this.finalizeWorkflow(wf.workflowId, {
            hasConfirmedDefect: true,
            budgetExhausted: wf.budget.frozenByOvershoot || wf.budget.guard.remainingWorkBudgetUsd() <= 0,
            currentCandidateDigest: auditedDigest,
          })
        }
      }
    }

    this.#persistWorkflow(wf)
    this.eventBus.emit('role.committed', {
      workflowId: wf.workflowId,
      payload: {
        role: ho.role,
        runId: ho.runId,
        entityTier: leaseMeta.entityTier,
        nextRole: nextRoleOffered?.role ?? null,
        candidateAdmitted: Boolean(candidateAdmission?.admitted),
        terminalState: terminalGate?.terminalState ?? null,
      },
    })
    return {
      accepted: true,
      role: ho.role,
      runId: ho.runId,
      submissionId,
      sealedRecordSha256: sealed.recordSha256,
      receiptHash: proof.handoff.receiptHash,
      proofType: proof.proofType,
      entityTier: leaseMeta.entityTier,
      markdownRepaired,
      ...(budgetSettlement ? { budgetSettlement } : {}),
      ...(compiledReport ? { mechanicalSummary: compiledReport.mechanicalSummary } : {}),
      ...(candidateAdmission ? { candidateAdmission } : {}),
      ...(nextRoleOffered ? { nextRole: { handoffId: nextRoleOffered.handoffId, role: nextRoleOffered.role, runId: nextRoleOffered.runId } } : {}),
      ...(terminalGate ? { terminalGate } : {}),
      workflowLockHeld: this.isWorkflowLockHeld(wf.workflowId),
    }
  }

  /**
   * Evaluate the six-state terminal gate, atomically restore S_best (or baseline w0 if empty),
   * and certify delivery readiness (O6b/O6c).
   */
  async finalizeWorkflow(workflowId, {
    hasConfirmedDefect = false,
    budgetExhausted = false,
    provenanceValid = true,
    omitDriver = false,
    currentCandidateDigest = null,
  } = {}) {
    const wf = this.#getWf(workflowId)
    const effectiveDigest = currentCandidateDigest
      ?? wf.lastAuditVerdict?.auditedCandidateDigest
      ?? wf.lastExecutorProof?.handoff?.candidateDigest
      ?? wf.lastCompiledReport?.mechanicalSummary?.candidateDigest
      ?? null
    const execM = wf.lastCompiledReport?.mechanicalSummary ?? {
      repoNativeTestsPassed: 0,
      repoNativeTestsFailed: 0,
      repoAnchoredProbesPassed: 0,
      repoAnchoredProbesFailed: 0,
      highestProvenanceTier: PROVENANCE_TIER.UNVERIFIED,
    }
    const finalAuditAgg = aggregateDigestReceipts(
      (wf.lastAuditVerdict?.auditorReceipts ?? []).map(t => ({ ...t, handoffId: t.handoffId ?? 'audit' })),
      { candidateDigest: effectiveDigest },
    )
    const auditNative = finalAuditAgg.nativePassed
    const auditNativeFailed = finalAuditAgg.nativeFailed
    const auditAnchored = finalAuditAgg.anchoredPassed
    const auditAnchoredFailed = finalAuditAgg.anchoredFailed

    const verificationRows = wf.lastCompiledReport?.disposition?.executionReport?.verification ?? []
    const totalNative = execM.repoNativeTestsPassed + auditNative
    const totalAnchored = execM.repoAnchoredProbesPassed + auditAnchored
    const totalFailed = (execM.repoNativeTestsFailed ?? 0) + (execM.repoAnchoredProbesFailed ?? 0) + auditNativeFailed + auditAnchoredFailed
    const highestTier = totalNative > 0
      ? PROVENANCE_TIER.REPO_NATIVE_TEST
      : totalAnchored > 0
        ? PROVENANCE_TIER.REPO_ANCHORED_PROBE
        : execM.highestProvenanceTier

    const gate = await wf.candidatePool.finalizeDelivery({
      omitDriver,
      provenanceValid,
      budgetExhausted: budgetExhausted || wf.budget.frozenByOvershoot,
      hasConfirmedDefect: hasConfirmedDefect || totalFailed > 0,
      verificationRows,
      untaintedRepoTestsPassed: totalNative,
      untaintedRepoTestsFailed: totalFailed,
      untaintedAnchoredProbesPassed: totalAnchored,
      provenanceTier: highestTier,
      currentCandidateDigest: effectiveDigest,
    })

    wf.terminalGate = gate
    wf.phase = gate.canDeliver ? 'COMPLETE' : 'TERMINATED_NO_DELIVERY'
    wf.checkpoint = 'REPORT_READY'
    wf.suspendedReason = null
    if (wf.workspace.isolationMode === 'direct-remote' && this.directRemoteRepoLocks.get(wf.workspace.sourceRepoDir) === wf.workflowId) {
      this.directRemoteRepoLocks.delete(wf.workspace.sourceRepoDir)
    }
    this.#persistWorkflow(wf)
    this.eventBus.emit('workflow.finalized', {
      workflowId: wf.workflowId,
      payload: {
        phase: wf.phase,
        terminalState: gate.terminalState,
        canDeliver: Boolean(gate.canDeliver),
      },
    })
    return {
      ...gate,
      budgetCertification: wf.budget.budgetCertification(),
      auditIndependence: wf.lastAuditVerdict
        ? { entityTier: wf.lastAuditVerdict.entityTier, independenceVerified: wf.lastAuditVerdict.independenceVerified }
        : { entityTier: 'NONE', independenceVerified: false },
    }
  }

  /**
   * Controller-only export of a certified immutable candidate snapshot back to targetDir (MP-05 / MP-10 / S-P0-3).
   * In `strictSandboxFileOps` or `remoteStrictMode`, executes inside a minimal-privilege empty-root bwrap worker
   * with ONLY `/candidate` (ro) and `/target` (rw) mounted!
   */
  async exportWorkflow({ workflowId, callerRole = 'controller', targetDir = null }) {
    const wf = this.#getWf(workflowId)
    if (this.remoteStrictMode && targetDir !== null) {
      return {
        exported: false,
        errorCode: 'RAW_HOST_PATH_FORBIDDEN_IN_REMOTE_MODE',
        reason: 'Custom targetDir is forbidden in remote strict mode; export targets only the registered entry repoId.',
      }
    }
    const delivered = wf.terminalGate?.deliveredCandidate
    const useConfined = Boolean(this.strictSandboxFileOps || this.remoteStrictMode || wf.workspace.strictSandboxFileOps)
    let policyExportTarget = null
    if (wf.repoId && this.repoRegistry && typeof this.repoRegistry.resolvePolicy === 'function') {
      try { policyExportTarget = this.repoRegistry.resolvePolicy(wf.repoId).exportTargetRoot } catch {}
    }
    const exportArgs = {
      workspace: wf.workspace,
      targetDir: targetDir ?? policyExportTarget ?? wf.workspace.sourceRepoDir,
      candidateDir: delivered?.snapshot?.snapDir ?? null,
      expectedCandidateDigest: delivered?.snapshot?.integrityDigest ?? null,
      terminalGate: wf.terminalGate,
      callerRole,
    }
    const out = useConfined
      ? await exportCertifiedCandidateConfined({
          ...exportArgs,
          requireOsSandbox: Boolean(this.requireOsSandbox || this.remoteStrictMode || wf.workspace.requireOsSandbox),
        })
      : exportCertifiedCandidate(exportArgs)
    if (out.exported) {
      this.eventBus.emit('workflow.exported', {
        workflowId,
        payload: {
          exportedDigest: out.exportedDigest,
          remoteInPlaceCertified: Boolean(out.remoteInPlaceCertified),
          executedInsideSandbox: Boolean(out.executedInsideSandbox),
        },
      })
      if (this.configManager.config.autoPruneTerminalSandboxes) {
        try {
          const activeIds = new Set(
            [...this.workflows.entries()]
              .filter(([, w]) => w.phase !== 'COMPLETE' && w.phase !== 'TERMINATED_NO_DELIVERY')
              .map(([id]) => id),
          )
          // Never touch the just-exported workflow itself during automatic background retention pruning
          activeIds.add(workflowId)
          cleanupSandboxDirectories({
            sandboxBaseDir: this.sandboxBaseDir,
            activeWorkflowIds: activeIds,
            pruneExpired: true,
            retainAuditTrail: true,
            retentionHours: this.configManager.config.sandboxRetentionHours,
            maxRetainedSandboxes: this.configManager.config.maxRetainedSandboxes,
          })
        } catch {}
      }
    }
    if (this.remoteStrictMode && out && typeof out === 'object') {
      const { targetDir: _dropTarget, candidateDir: _dropCand, ...sanitized } = out
      return sanitized
    }
    return out
  }

  /**
   * Controller/plugin-admin-only safe sandbox garbage collection (`unitflow_cleanup`).
   * Strictly refuses non-admin callers and active/non-terminal workflows.
   */
  cleanupSandboxes({
    callerRole = 'controller',
    workflowId = null,
    retainAuditTrail = true,
    pruneExpired = false,
    dryRun = false,
    retentionHours = undefined,
    maxRetainedSandboxes = undefined,
  } = {}) {
    if (!['controller', 'plugin-admin'].includes(callerRole)) {
      return {
        ok: false,
        errorCode: 'CLEANUP_ADMIN_ONLY',
        reason: `Role "${callerRole}" is forbidden from running sandbox cleanup; controller or plugin-admin authority required.`,
      }
    }
    if (!workflowId && !pruneExpired) {
      return {
        ok: false,
        errorCode: 'CLEANUP_TARGET_REQUIRED',
        reason: 'Provide workflowId and/or set pruneExpired=true.',
      }
    }
    if (workflowId) {
      const mem = this.workflows.get(workflowId)
      if (mem) {
        const isTerminal = mem.phase === 'COMPLETE' || mem.phase === 'TERMINATED_NO_DELIVERY'
        if (!isTerminal) {
          return {
            ok: false,
            errorCode: 'CLEANUP_ACTIVE_WORKFLOW_DENIED',
            workflowId,
            phase: mem.phase,
            reason: `Refusing to clean active/non-terminal workflow "${workflowId}" (phase=${mem.phase}).`,
          }
        }
        if (!dryRun && !retainAuditTrail) {
          try { mem.store.close() } catch {}
          this.workflows.delete(workflowId)
        }
      }
    }
    const activeIds = new Set(
      [...this.workflows.entries()]
        .filter(([id, w]) => {
          if (workflowId && id === workflowId && (w.phase === 'COMPLETE' || w.phase === 'TERMINATED_NO_DELIVERY')) {
            return false
          }
          return w.phase !== 'COMPLETE' && w.phase !== 'TERMINATED_NO_DELIVERY'
        })
        .map(([id]) => id),
    )
    const cfg = this.configManager.config
    const res = cleanupSandboxDirectories({
      sandboxBaseDir: this.sandboxBaseDir,
      activeWorkflowIds: activeIds,
      workflowId,
      retainAuditTrail: Boolean(retainAuditTrail),
      pruneExpired: Boolean(pruneExpired),
      retentionHours: retentionHours ?? cfg.sandboxRetentionHours,
      maxRetainedSandboxes: maxRetainedSandboxes ?? cfg.maxRetainedSandboxes,
      dryRun: Boolean(dryRun),
    })
    if (res.ok && !dryRun && res.cleaned.length > 0) {
      this.eventBus.emit('sandbox.cleaned', {
        workflowId: workflowId ?? null,
        payload: {
          cleanedCount: res.cleaned.length,
          reclaimedBytes: res.reclaimedBytes,
          retainAuditTrail: Boolean(retainAuditTrail),
        },
      })
    }
    return res
  }

  #buildStatusPayload(wf, manifest, diff) {
    return {
      workflowId: wf.workflowId,
      phase: wf.phase,
      checkpoint: wf.checkpoint,
      suspendedReason: wf.suspendedReason,
      workflowLockHeld: this.isWorkflowLockHeld(wf.workflowId),
      isolationMode: wf.workspace.isolationMode,
      isolationAttestation: wf.workspace.isolationAttestation,
      strongIsolationAttested: wf.workspace.strongIsolationAttested,
      remoteHostIsolated: wf.workspace.remoteHostIsolated,
      fullCopyAvoided: Boolean(wf.workspace.materializationReport?.fullCopyAvoided),
      materializationTier: wf.workspace.materializationReport?.effectiveTier ?? 'precopy-streaming',
      osConfinementTier: wf.workspace.bwrapInfo.tier,
      activationMode: wf.plan.mode,
      contractRev: wf.contractHub.contractRev,
      accRev: wf.contractHub.accRev,
      snapshotGeneration: wf.workspace.barrier.generation,
      baselineDigest: wf.workspace.baselineManifest.treeDigest,
      currentCandidateDigest: manifest.treeDigest,
      changedFileCount: diff.changedFileCount,
      preplanningState: wf.preplanningState,
      availableRoles: this.listAvailableRoles(wf.workflowId),
      bestCandidate: wf.candidatePool.bestCandidate ? {
        id: wf.candidatePool.bestCandidate.snapshot.id,
        integrityDigest: wf.candidatePool.bestCandidate.snapshot.integrityDigest,
        provenanceTier: wf.candidatePool.bestCandidate.provenanceTier,
      } : null,
      budgetCertification: wf.budget.budgetCertification(),
      terminalGate: wf.terminalGate,
    }
  }

  getStatus(workflowId) {
    const wf = this.#getWf(workflowId)
    const manifest = wf.workspace.currentManifest()
    const diff = wf.workspace.currentDiff()
    return this.#buildStatusPayload(wf, manifest, diff)
  }

  async getStatusAsync(workflowId) {
    const wf = this.#getWf(workflowId)
    const manifest = await wf.workspace.currentManifestAsync()
    const diff = await wf.workspace.currentDiffAsync()
    return this.#buildStatusPayload(wf, manifest, diff)
  }

  closeAll() {
    for (const wf of this.workflows.values()) {
      try { wf.store.close() } catch {}
    }
    this.workflows.clear()
    this.directRemoteRepoLocks.clear()
  }
}

export { TERMINAL_STATES, ACTIVATION_MODE, BILLING_ATTESTATION }
