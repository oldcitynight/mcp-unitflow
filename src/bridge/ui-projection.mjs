// SPDX-License-Identifier: GPL-3.0-only
// Frontend UI View-Model Projection for MCP Client Plugins
// (ChatGPT Desktop, Codex CLI TUI, Antigravity APP MCP Side-Pane, OpenCode, Web Dashboards).

function projectCoreGraph(wf) {
  if (!wf.coreDriver || typeof wf.coreDriver.projectBrowserGraph !== 'function') {
    return { status: 'none', graph: null }
  }
  return wf.coreDriver.projectBrowserGraph()
}

function collectRequirementVerifications(wf, allHandoffs) {
  const fromCompiled = wf.lastCompiledReport?.disposition?.executionReport?.verification
  if (Array.isArray(fromCompiled) && fromCompiled.length > 0) {
    return new Map(fromCompiled.map(v => [v.requirementId, v]))
  }
  // Core-driven path stores per-requirement verification inside sealed executor/result_work deliverables
  const byReq = new Map()
  for (const ho of allHandoffs) {
    if (ho.role !== 'executor' && ho.role !== 'result_work') continue
    const sealed = wf.store.getSealedRoleRecord(ho.runId)
    const verList = sealed?.record?.canonicalResult?.executionReport?.verification
    if (!Array.isArray(verList)) continue
    for (const v of verList) {
      if (v?.requirementId) byReq.set(v.requirementId, v)
    }
  }
  return byReq
}

function assembleWorkflowUiSnapshot(coordinator, wf, workflowId, status) {
  const allHandoffs = wf.store.listHandoffs(workflowId)
  const now = Date.now()

  const roleCards = allHandoffs.map(ho => {
    const activeLease = wf.store.getActiveLeaseForHandoff(ho.handoffId)
    const sealed = wf.store.getSealedRoleRecord(ho.runId)
    const toolCount = wf.store.listToolEvents(ho.handoffId).length
    return {
      handoffId: ho.handoffId,
      stepId: ho.stepId,
      role: ho.role,
      runId: ho.runId,
      state: ho.state,
      authority: ho.authority,
      generation: ho.generation,
      contractRev: ho.contractRev,
      accRev: ho.accRev,
      intentHash: ho.intentHash,
      toolEventCount: toolCount,
      activeLease: activeLease ? {
        leaseId: activeLease.leaseId,
        entityId: activeLease.entityId,
        entityTier: activeLease.entityTier,
        independenceVerified: ['E2', 'E3', 'E4'].includes(activeLease.entityTier),
        renewCount: activeLease.renewCount,
        ttlRemainingMs: Math.max(0, activeLease.expiresAt - now),
      } : null,
      sealed: sealed ? {
        recordSha256: sealed.recordSha256,
        receiptHash: sealed.receiptHash,
        sealedAt: sealed.sealedAt,
        verdict: sealed.record?.canonicalResult?.verdict ?? sealed.record?.canonicalResult?.outcome ?? null,
        candidateDigest: sealed.record?.candidateDigest ?? null,
      } : null,
    }
  })

  const verificationByReq = collectRequirementVerifications(wf, allHandoffs)
  const coreGraphProjection = projectCoreGraph(wf)
  const requirementMatrix = (wf.contractHub.current.immutableRequirements ?? []).map(req => {
    const ver = verificationByReq.get(req.reqId)
    return {
      reqId: req.reqId,
      text: req.text,
      textSha256: req.textSha256 ?? null,
      mandatory: req.mandatory !== false,
      predicateStrength: req.predicateStrength ?? 'STRICT',
      verificationStatus: ver?.status ?? (wf.coreDriven && verificationByReq.size === 0 ? 'UNAVAILABLE' : 'NOT_VERIFIED'),
      verificationMethod: ver?.method ?? 'NONE',
      boundTestIds: ver?.testIds ?? [],
    }
  })

  const availableActions = []
  if (wf.terminalGate?.canDeliver) {
    availableActions.push({ id: 'export', label: 'Export Certified Deliverable', authority: 'controller' })
  }
  if (allHandoffs.some(h => ['OFFERED', 'CLAIMED'].includes(h.state))) {
    availableActions.push({ id: 'revoke_active', label: 'Revoke Active Role Lease', authority: 'controller' })
    availableActions.push({ id: 'apply_guidance', label: 'Inject User Guidance (O3 Rebaseline)', authority: 'controller' })
  }

  return {
    schema: 'unitflow.mproto.ui-snapshot.v1',
    generatedAt: now,
    workflowId,
    objective: wf.objective,
    header: {
      phase: status.phase,
      checkpoint: status.checkpoint,
      suspendedReason: status.suspendedReason,
      workflowLockHeld: status.workflowLockHeld,
      activationMode: status.activationMode,
      contractRev: status.contractRev,
      accRev: status.accRev,
      snapshotGeneration: status.snapshotGeneration,
    },
    isolationBadge: {
      isolationMode: wf.workspace.isolationMode,
      isolationAttestation: wf.workspace.isolationAttestation,
      strongIsolationAttested: wf.workspace.strongIsolationAttested,
      remoteHostIsolated: wf.workspace.remoteHostIsolated,
      fullCopyAvoided: Boolean(wf.workspace.materializationReport?.fullCopyAvoided),
      materializationTier: wf.workspace.materializationReport?.effectiveTier ?? 'precopy-streaming',
      osConfinementTier: wf.workspace.bwrapInfo.tier,
      platform: process.platform,
      changedFileCount: status.changedFileCount,
      baselineDigest: status.baselineDigest,
      currentCandidateDigest: status.currentCandidateDigest,
    },
    rolesGraph: {
      preplanningState: wf.preplanningState,
      cards: roleCards,
      fissionSubgraphs: structuredClone(wf.fission.subgraphs),
    },
    coreGraph: coreGraphProjection.graph,
    coreGraphStatus: coreGraphProjection.status,
    evidenceMatrix: {
      requirements: requirementMatrix,
      mechanicalSummary: wf.lastCompiledReport?.mechanicalSummary ?? null,
      bestCandidate: status.bestCandidate,
      falsificationProjection: wf.falsificationLedger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 }),
      terminalGate: wf.terminalGate,
    },
    budgetPanel: status.budgetCertification,
    recentEvents: coordinator.eventBus
      ? (typeof coordinator.eventBus.listRecent === 'function'
          ? coordinator.eventBus.listRecent(30, { workflowId }).events
          : coordinator.eventBus.listSince(0, { workflowId, limit: 30 }).events)
      : [],
    availableActions,
  }
}

export function buildWorkflowUiSnapshot(coordinator, workflowId) {
  const wf = coordinator.workflows.get(workflowId)
  if (!wf) {
    throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: 'WORKFLOW_NOT_FOUND' })
  }
  return assembleWorkflowUiSnapshot(coordinator, wf, workflowId, coordinator.getStatus(workflowId))
}

export async function buildWorkflowUiSnapshotAsync(coordinator, workflowId) {
  const wf = coordinator.workflows.get(workflowId)
  if (!wf) {
    throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: 'WORKFLOW_NOT_FOUND' })
  }
  const status = await coordinator.getStatusAsync(workflowId)
  return assembleWorkflowUiSnapshot(coordinator, wf, workflowId, status)
}

function summarizeWorkflow(wfId, s, wf = null) {
  return {
    workflowId: wfId,
    objective: wf?.objective ?? '',
    phase: s.phase,
    suspendedReason: s.suspendedReason,
    isolationMode: s.isolationMode,
    materializationTier: s.materializationTier,
    contractRev: s.contractRev,
    changedFileCount: s.changedFileCount,
    terminalState: s.terminalGate?.terminalState ?? null,
    availableRoleCount: s.availableRoles.length,
  }
}

export function buildServerUiOverview(coordinator, configManager = null) {
  const summaries = []
  for (const [wfId, wf] of coordinator.workflows.entries()) {
    summaries.push(summarizeWorkflow(wfId, coordinator.getStatus(wfId), wf))
  }
  return {
    schema: 'unitflow.mproto.server-overview.v1',
    generatedAt: Date.now(),
    workflowCount: summaries.length,
    workflows: summaries,
    latestEventSeq: coordinator.eventBus?.seq ?? 0,
    config: configManager ? configManager.getPublicConfig() : null,
  }
}

export async function buildServerUiOverviewAsync(coordinator, configManager = null) {
  const summaries = []
  for (const [wfId, wf] of coordinator.workflows.entries()) {
    summaries.push(summarizeWorkflow(wfId, await coordinator.getStatusAsync(wfId), wf))
  }
  return {
    schema: 'unitflow.mproto.server-overview.v1',
    generatedAt: Date.now(),
    workflowCount: summaries.length,
    workflows: summaries,
    latestEventSeq: coordinator.eventBus?.seq ?? 0,
    config: configManager ? configManager.getPublicConfig() : null,
  }
}
