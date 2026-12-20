// SPDX-License-Identifier: GPL-3.0-only
// U-P0-1: Real Production `MProtoCoreDriver` unifying `mcp-unitflow` with `UnitFlowCore`
// (`UnitFlowEngine` + `UnitFlowOrchestrator`) through the real `RoleHandoffPort` (`asRoleHandoffPort`).
//
// Features:
//   - Disk-persisted Core BlobStore, LedgerStore, FlowJournalStore, and SessionRecords under
//     `<workspace.controlDir>/core-state/` so genuine cold-process restart recovery works mid-workflow!
//   - Zero `host.llm.complete()` calls: EVERY role (`preplanning`, `reviewer`, `unit_router`,
//     `executor`, `result_work`, `result_check`) is offered via `coordinator.asRoleHandoffPort(workflowId)`,
//     claimed and executed by external MCP entities inside the isolated sandbox, and reconciled natively
//     into `UnitFlowEngine` / `UnitFlowOrchestrator` without holding the workflow lease across waits!

import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import {
  HOST_PROTOCOL,
  UnitFlowEngine,
  UnitFlowOrchestrator,
  MemoryBlobStore,
  MemoryFlowJournalStore,
  MemoryLedgerStore,
  bindHost,
  digest,
  copy,
  formatGraphView,
} from 'unitflow-core'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { aggregateDigestReceipts } from '../evidence/provenance.mjs'

const sha256Hex = buf => createHash('sha256').update(buf).digest('hex')

/**
 * Disk-persisted JSON snapshot wrapper around Core's MemoryBlobStore / MemoryLedgerStore /
 * MemoryFlowJournalStore / SessionRecords so full Core state survives process restarts cleanly.
 */
export class DiskPersistedCoreState {
  constructor(stateDir) {
    this.stateDir = stateDir
    this.snapshotPath = path.join(stateDir, 'core-state.snapshot.json')
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    this.blobs = new MemoryBlobStore('disk://core-ledger')
    this.journal = new MemoryFlowJournalStore()
    this.ledger = null
    this.pendingLedgerDoc = null
    this.sessionRecords = new Map()
    this.recordSeq = 0
    this.userMessages = []
    this.loadedFromDisk = false
    this.#load()
  }

  #load() {
    if (!fs.existsSync(this.snapshotPath)) return
    const raw = JSON.parse(fs.readFileSync(this.snapshotPath, 'utf8'))
    if (Array.isArray(raw.blobs)) {
      for (const [k, b64] of raw.blobs) {
        this.blobs.writeBytes(k, new Uint8Array(Buffer.from(b64, 'base64')))
      }
    }
    if (raw.ledgerState !== undefined && raw.ledgerState !== null) {
      this.pendingLedgerDoc = raw.ledgerState
    }
    if (raw.journalSnapshot && typeof raw.journalSnapshot === 'object') {
      this.journal.importSnapshot(raw.journalSnapshot)
    }
    if (Array.isArray(raw.sessionRecords)) {
      for (const [k, list] of raw.sessionRecords) {
        this.sessionRecords.set(k, list)
      }
    }
    if (Number.isSafeInteger(raw.recordSeq)) this.recordSeq = raw.recordSeq
    if (Array.isArray(raw.userMessages)) this.userMessages = raw.userMessages
    this.loadedFromDisk = true
  }

  openLedger(opts) {
    if (!this.ledger) {
      this.ledger = new MemoryLedgerStore(opts)
      if (this.pendingLedgerDoc !== null) {
        this.ledger.hydrate(this.pendingLedgerDoc)
        this.pendingLedgerDoc = null
      }
    }
    return this.ledger
  }

  save() {
    const blobEntries = this.blobs.keys().map(k => [k, Buffer.from(this.blobs.readBytes(k)).toString('base64')])
    const ledgerState = this.ledger ? this.ledger.read() : this.pendingLedgerDoc
    const payload = {
      version: 2,
      blobs: blobEntries,
      ledgerState,
      journalSnapshot: this.journal.exportSnapshot(),
      sessionRecords: [...this.sessionRecords.entries()],
      recordSeq: this.recordSeq,
      userMessages: this.userMessages,
    }
    const tmp = `${this.snapshotPath}.${process.pid}.${Date.now()}.tmp`
    fs.writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 })
    fs.renameSync(tmp, this.snapshotPath)
  }

  clear() {
    this.loadedFromDisk = false
    try { fs.rmSync(this.stateDir, { recursive: true, force: true }) } catch {}
  }
}

function buildCoreHostForWorkflow({ coordinator, workflowId, persisted, objective, immutableRequirements }) {
  const wf = coordinator.workflows.get(workflowId)
  if (!wf) throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: 'WORKFLOW_NOT_FOUND' })
  const leases = new Set()
  const authority = { cwd: '/workspace', sandboxMode: 'workspace-write', approvalPolicy: 'auto', planMode: false }

  if (persisted.userMessages.length === 0) {
    const reqText = (immutableRequirements ?? []).map(r => `- [${r.reqId ?? r.id}] ${r.text ?? r.statement}`).join('\n')
    persisted.userMessages = [{
      id: 'u_core_init',
      role: 'user',
      source: { kind: 'user' },
      content: [{ type: 'text', text: `${objective}${reqText ? '\nRequirements:\n' + reqText : ''}` }],
    }]
  }

  const sandboxTools = [
    'unitflow_read',
    'unitflow_grep',
    'unitflow_glob',
    'unitflow_workspace_status',
    'unitflow_workspace_diff',
    'unitflow_write',
    'unitflow_edit',
    'unitflow_apply_patch',
    'unitflow_bash',
    'unitflow_probe',
    'unitflow_evidence_get',
  ]

  const nativeTools = sandboxTools.map(name => ({
    name,
    description: `MCP sandbox tool ${name}`,
    parameters: { type: 'object', properties: {}, additionalProperties: true },
  }))

  const rawHost = {
    id: 'mcp-unitflow-unified-host',
    version: '0.1.0-rc2',
    platform: process.platform,
    protocol: { major: HOST_PROTOCOL.major, minor: HOST_PROTOCOL.minor },
    capabilities: {
      durableLease: true,
      backupAtBoundary: false,
      processIsolation: wf.workspace.bwrapInfo?.available ? 'full' : 'partial',
      nativeCompaction: false,
      visualEvidence: false,
      nativePreplanner: false,
      childSessionRecovery: false,
      userQuestions: true,
      liveUnitLimit: false,
      streamingOutput: false,
      roleHandoff: true,
    },
    storage: {
      identity: () => `disk://mcp-unitflow/${workflowId}`,
      openLedger(opts) {
        return persisted.openLedger(opts)
      },
      openJournal() {
        return persisted.journal
      },
      blobs: persisted.blobs,
      evidence: {
        verify(scope, ref) {
          if (!ref || ref.kind !== 'artifact' || typeof ref.ref !== 'string' || typeof ref.sha256 !== 'string') {
            throw Object.assign(new Error('INVALID_EVIDENCE_REF'), { code: 'INVALID_EVIDENCE_REF' })
          }
          if (scope === 'ledger') {
            const key = persisted.blobs.keyFromRef(ref.ref)
            if (!key || !persisted.blobs.exists(key)) {
              throw Object.assign(new Error(`EVIDENCE_NOT_FOUND: ${ref.ref}`), { code: 'EVIDENCE_NOT_FOUND' })
            }
            const bytes = persisted.blobs.readBytes(key)
            const actual = sha256Hex(bytes)
            if (actual !== ref.sha256) {
              throw Object.assign(new Error(`EVIDENCE_CHECKSUM_MISMATCH: ${ref.ref}`), { code: 'EVIDENCE_CHECKSUM_MISMATCH' })
            }
            return { kind: 'artifact', ref: ref.ref, path: ref.ref, sha256: actual, bytes: bytes.byteLength }
          }
          const rel = ref.ref.replace(/^workspace:\/\//, '')
          const manifest = wf.workspace.currentManifest()
          const hit = manifest.files.find(f => f.path === rel)
          if (!hit) throw Object.assign(new Error(`EVIDENCE_NOT_FOUND: ${ref.ref}`), { code: 'EVIDENCE_NOT_FOUND' })
          if (hit.sha256 !== ref.sha256) throw Object.assign(new Error(`EVIDENCE_CHECKSUM_MISMATCH: ${ref.ref}`), { code: 'EVIDENCE_CHECKSUM_MISMATCH' })
          return { kind: 'artifact', ref: ref.ref, path: hit.path, sha256: hit.sha256, bytes: hit.bytes }
        },
        current(scope, ref) {
          if (scope === 'ledger') {
            const key = persisted.blobs.keyFromRef(ref.ref)
            if (!key || !persisted.blobs.exists(key)) {
              return { ref: ref.ref, acceptedSha256: ref.sha256, status: 'MISSING', currentSha256: null }
            }
            const actual = sha256Hex(persisted.blobs.readBytes(key))
            return {
              ref: ref.ref,
              acceptedSha256: ref.sha256,
              status: actual === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
              currentSha256: actual,
            }
          }
          const rel = ref.ref.replace(/^workspace:\/\//, '')
          const manifest = wf.workspace.currentManifest()
          const hit = manifest.files.find(f => f.path === rel)
          if (!hit) return { ref: ref.ref, acceptedSha256: ref.sha256, status: 'MISSING', currentSha256: null }
          return {
            ref: ref.ref,
            acceptedSha256: ref.sha256,
            status: hit.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
            currentSha256: hit.sha256,
          }
        },
        same(scope, a, b) {
          return scope === 'ledger' ? persisted.blobs.keyFromRef(a) === persisted.blobs.keyFromRef(b) : a === b
        },
        readText(scope, ref) {
          if (scope === 'ledger') return persisted.blobs.readText(persisted.blobs.keyFromRef(ref))
          const rel = ref.replace(/^workspace:\/\//, '')
          const { absPath } = wf.workspace.resolveSafePath(rel)
          return fs.readFileSync(absPath, 'utf8')
        },
      },
      async acquireLease(scopeKey) {
        if (leases.has(scopeKey)) {
          throw Object.assign(new Error('DIRECT_EXECUTION_LEASE_HELD'), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
        }
        leases.add(scopeKey)
        let released = false
        return {
          check() {
            if (released || !leases.has(scopeKey)) {
              throw Object.assign(new Error('LOCK_OWNERSHIP_CHANGED'), { code: 'LOCK_OWNERSHIP_CHANGED' })
            }
          },
          release() {
            released = true
            leases.delete(scopeKey)
          },
        }
      },
    },
    llm: {
      resolveRoute(req) {
        return {
          provider: req?.baseConfig?.provider ?? 'mcp-external',
          model: req?.baseConfig?.model ?? 'external-mcp-entity',
          transportKind: 'direct',
          contextWindow: 131072,
          reasoningEffort: 'auto',
          supportsImages: false,
          receipt: { provider: 'mcp-external', model: 'external-mcp-entity', transport: 'direct' },
        }
      },
      async complete() {
        throw Object.assign(new Error('CORE_DRIVER_LLM_COMPLETE_FORBIDDEN_UNDER_ROLE_HANDOFF'), { code: 'CORE_DRIVER_LLM_COMPLETE_FORBIDDEN' })
      },
    },
    tools: {
      catalog() {
        return {
          nativeTools,
          nativeRoleDefaults: {},
          defaultToolErrorRules: [],
          visualEvidenceToolId: null,
          nativeLeafImageAvailable: false,
          toolAliases: {},
        }
      },
      async createExecutionScope(spec = {}) {
        const allowed = spec.allowedTools ?? []
        return {
          scopeId: `scope_${spec.sessionId ?? workflowId}`,
          toolSchemas: allowed.map(name => ({
            name,
            description: `MCP sandbox tool ${name}`,
            parameters: { type: 'object', properties: {}, additionalProperties: true },
          })),
          systemPromptAdditions: [],
          permissionsSnapshot: copy(authority),
          checkPermissionsChanged: () => null,
          onToolSurfaceInvalidated: () => () => {},
          async executeTool() {
            throw new Error('DIRECT_TOOL_LOOP_NOT_USED_IN_ROLE_HANDOFF')
          },
          snapshotChildEvents: () => [],
          async complete() {},
          async dispose() {},
        }
      },
    },
    workspace: {
      resolvePublicPath(relPath) {
        const cleaned = String(relPath ?? '').replaceAll('\\', '/').trim()
        if (!cleaned || cleaned === '.' || cleaned === './') return 'workspace://'
        return `workspace://${wf.workspace.resolveSafePath(cleaned).relPath}`
      },
      statFile(relPath) {
        const rel = wf.workspace.resolveSafePath(relPath).relPath
        const hit = wf.workspace.currentManifest().files.find(f => f.path === rel)
        if (!hit) throw Object.assign(new Error(`ENOENT: ${rel}`), { code: 'ENOENT' })
        return { path: hit.path, ref: `workspace://${hit.path}`, size: hit.bytes, sha256: hit.sha256 }
      },
      readTextPage(relPath, { offset = 0, limit = 8192 } = {}) {
        const { relPath: rel, absPath } = wf.workspace.resolveSafePath(relPath)
        const hit = wf.workspace.currentManifest().files.find(f => f.path === rel)
        if (!hit) throw Object.assign(new Error(`ENOENT: ${rel}`), { code: 'ENOENT' })
        const text = fs.readFileSync(absPath, 'utf8')
        const slice = text.slice(offset, offset + limit)
        return {
          path: rel,
          ref: `workspace://${rel}`,
          sha256: hit.sha256,
          offset,
          next: offset + slice.length < text.length ? offset + slice.length : null,
          totalLength: text.length,
          text: slice,
        }
      },
      listDirectory(relPath = '') {
        const prefix = String(relPath ?? '').replace(/^\/+|\/+$/g, '')
        const manifest = wf.workspace.currentManifest()
        const names = new Set()
        for (const f of manifest.files) {
          if (prefix && !f.path.startsWith(prefix + '/')) continue
          const rest = prefix ? f.path.slice(prefix.length + 1) : f.path
          const head = rest.split('/')[0]
          if (head) names.add(head)
        }
        return { path: prefix, entries: [...names].sort() }
      },
      async snapshotDirectory(relPath = '') {
        const prefix = String(relPath ?? '').replace(/^\/+|\/+$/g, '')
        const manifest = await wf.workspace.currentManifestAsync()
        const entries = []
        for (const f of manifest.files) {
          if (prefix && f.path !== prefix && !f.path.startsWith(prefix + '/')) continue
          const rel = prefix ? f.path.slice(prefix.length + 1) : f.path
          entries.push({ path: rel, size: f.bytes, sha256: f.sha256 })
        }
        return { path: prefix, entries }
      },
      async inspectZip(relPath) {
        throw Object.assign(new Error(`ZIP_NOT_SUPPORTED_IN_MCP_SANDBOX_HOST: ${relPath}`), { code: 'ZIP_NOT_SUPPORTED' })
      },
    },
    session: {
      history: () => [],
      userMessages: () => copy(persisted.userMessages),
      appendRecord(sessionId, recordType, data) {
        const key = `${sessionId}\0${recordType}`
        const list = persisted.sessionRecords.get(key) ?? []
        list.push({ seq: ++persisted.recordSeq, data: copy(data) })
        persisted.sessionRecords.set(key, list)
      },
      listRecords(sessionId, recordType) {
        return copy(persisted.sessionRecords.get(`${sessionId}\0${recordType}`) ?? [])
      },
      async flush() {
        persisted.save()
        return true
      },
      authority: () => copy(authority),
      authorityHash: () => digest(authority),
      isController: () => true,
      isPlanOnly: () => false,
      askUser: async () => 'auto_start',
    },
    ui: {
      notify() {},
      async publishText() {},
      recordActivity() {},
    },
    env: {
      installedRelease: () => installedGraphRelease(),
    },
    roleHandoff: coordinator.asRoleHandoffPort(workflowId),
  }

  return { host: bindHost(rawHost), leases, sandboxTools }
}

/**
 * Production Unified Driver connecting `MProtoWorkflowCoordinator` (MCP side) with
 * real `UnitFlowEngine` + `UnitFlowOrchestrator` (Core side) via `asRoleHandoffPort()`.
 */
export class MProtoCoreDriver {
  constructor({ coordinator, workflowId, controllerSessionId = `ctrl_${workflowId}`, objective = '', immutableRequirements = [] }) {
    this.coordinator = coordinator
    this.workflowId = workflowId
    this.controllerSessionId = controllerSessionId
    const wf = coordinator.workflows.get(workflowId)
    if (!wf) throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: 'WORKFLOW_NOT_FOUND' })
    this.wf = wf
    this.wf.coreDriver = this
    this.persisted = new DiskPersistedCoreState(path.join(wf.workspace.controlDir, 'core-state'))
    const reqs = immutableRequirements.length ? immutableRequirements : wf.contractHub.current.immutableRequirements
    const built = buildCoreHostForWorkflow({
      coordinator,
      workflowId,
      persisted: this.persisted,
      objective: objective || wf.objective,
      immutableRequirements: reqs,
    })
    this.host = built.host
    this.leases = built.leases
    this.engine = new UnitFlowEngine({
      host: this.host,
      workflowId,
      controller: controllerSessionId,
      unitWorkflowVersion: 2,
      config: {
        projectRoot: '/workspace',
        provider: 'mcp-external',
        model: 'external-mcp-entity',
        transport: 'direct',
        allowedTools: built.sandboxTools,
        unitFinalReport: false,
        ...(Number.isInteger(wf.maxWorkReturns) && wf.maxWorkReturns >= 0 ? { maxWorkReturns: wf.maxWorkReturns } : {}),
        direct: { durable: true, runtime: { modules: ['state'] } },
        supervision: true,
        supervisionContext: 'reports',
        revision: {
          policy: {
            objective: objective || wf.objective,
            requirements: reqs.map(r => ({
              id: r.reqId ?? r.id,
              text: r.text ?? r.statement,
            })),
          },
        },
      },
    })
    this.orchestrator = new UnitFlowOrchestrator({ engine: this.engine })
  }

  async start() {
    if (!this.persisted.loadedFromDisk) {
      await this.orchestrator.control(this.controllerSessionId, 'start')
      await this.orchestrator.drive(this.controllerSessionId)
      this.persisted.save()
      await this.#syncTerminalWithCoordinator()
    } else {
      let st = this.orchestrator.status(this.controllerSessionId)
      if (st.phase !== 'COMPLETE' && st.phase !== 'NEEDS_ATTENTION' && st.phase !== 'PAUSED'
          && this.coordinator.listAvailableRoles(this.workflowId).length === 0) {
        await this.advance()
        st = this.orchestrator.status(this.controllerSessionId)
      }
      if ((st.phase === 'COMPLETE' || st.phase === 'NEEDS_ATTENTION')
          && this.wf.workspace.isolationMode === 'direct-remote'
          && this.coordinator.directRemoteRepoLocks.get(this.wf.workspace.sourceRepoDir) === this.wf.workflowId) {
        this.coordinator.directRemoteRepoLocks.delete(this.wf.workspace.sourceRepoDir)
      }
    }
    return this.getCoreStatus()
  }

  async advance() {
    await this.orchestrator.control(this.controllerSessionId, 'continue')
    await this.orchestrator.drive(this.controllerSessionId)
    this.persisted.save()
    await this.#syncTerminalWithCoordinator()
    return this.getCoreStatus()
  }

  async #syncTerminalWithCoordinator() {
    const st = this.orchestrator.status(this.controllerSessionId)
    const wf = this.wf
    if (st.phase === 'COMPLETE' && st.rootOutcome === 'PASS') {
      const manifest = await wf.workspace.currentManifestAsync()
      // P0-01 fix: NEVER hardcode passing test counts! Aggregate REAL server-verified tool receipts
      // executed against the FINAL manifest.treeDigest across all workflow handoffs!
      const allHandoffs = wf.store.listHandoffs(wf.workflowId)
      const allReceipts = []
      for (const ho of allHandoffs) {
        const evs = wf.store.listToolEvents(ho.handoffId)
        for (const ev of evs) {
          if (ev.status !== 'COMPLETED' || !ev.result?.verifiedByServer) continue
          if (!ev.result.structuredVerification) continue
          allReceipts.push({ ...ev.result, arguments: ev.args, handoffId: ho.handoffId })
        }
      }
      const {
        nativePassed,
        anchoredPassed,
        totalFailed,
        provenanceTier,
        passingNativeCmd,
      } = aggregateDigestReceipts(allReceipts, { candidateDigest: manifest.treeDigest, requireReceiptDigest: true })
      if (!wf.candidatePool.bestCandidate && (nativePassed > 0 || anchoredPassed > 0) && totalFailed === 0) {
        await wf.candidatePool.captureAndAdmit({
          contractRev: wf.contractHub.contractRev,
          accRev: wf.contractHub.accRev,
          provenanceTier,
          verifiedUntaintedCount: nativePassed + anchoredPassed,
          untaintedRepoTestsPassed: nativePassed,
          untaintedRepoTestsFailed: totalFailed,
          untaintedAnchoredProbesPassed: anchoredPassed,
          hasConfirmedDefect: totalFailed > 0,
          revalidationCommand: passingNativeCmd,
          label: 'core_audited_pass',
        })
      }
      wf.terminalGate = await wf.candidatePool.finalizeDelivery({
        provenanceValid: manifest.provenanceValid,
        hasConfirmedDefect: totalFailed > 0,
        untaintedRepoTestsPassed: nativePassed,
        untaintedRepoTestsFailed: totalFailed,
        untaintedAnchoredProbesPassed: anchoredPassed,
        provenanceTier,
        currentCandidateDigest: manifest.treeDigest,
      })
      wf.phase = wf.terminalGate.canDeliver ? 'COMPLETE' : 'TERMINATED_NO_DELIVERY'
      wf.checkpoint = 'REPORT_READY'
      wf.suspendedReason = null
      if (wf.workspace.isolationMode === 'direct-remote' && this.coordinator.directRemoteRepoLocks.get(wf.workspace.sourceRepoDir) === wf.workflowId) {
        this.coordinator.directRemoteRepoLocks.delete(wf.workspace.sourceRepoDir)
      }
      wf.store.saveWorkflowState(wf.workflowId, {
        ...wf.store.loadWorkflowState(wf.workflowId),
        phase: wf.phase,
        checkpoint: wf.checkpoint,
        suspendedReason: wf.suspendedReason,
        terminalGate: wf.terminalGate,
      })
    } else if (st.phase === 'COMPLETE' || st.phase === 'NEEDS_ATTENTION') {
      wf.phase = st.phase === 'COMPLETE' ? 'TERMINATED_NO_DELIVERY' : 'NEEDS_ATTENTION'
      wf.checkpoint = st.phase
      wf.suspendedReason = st.reason ?? null
      if (wf.workspace.isolationMode === 'direct-remote' && this.coordinator.directRemoteRepoLocks.get(wf.workspace.sourceRepoDir) === wf.workflowId) {
        this.coordinator.directRemoteRepoLocks.delete(wf.workspace.sourceRepoDir)
      }
      wf.store.saveWorkflowState(wf.workflowId, {
        ...wf.store.loadWorkflowState(wf.workflowId),
        phase: wf.phase,
        checkpoint: wf.checkpoint,
        suspendedReason: wf.suspendedReason,
      })
    }
  }

  projectBrowserGraph() {
    const state = this.engine.graph.read()
    if (!state?.graph?.state?.plan) {
      return { status: 'empty', graph: null }
    }
    try {
      const display = this.engine.graph.status(state)
      const graph = formatGraphView({ ...display, skipChoices: [] }, state.graph.state.plan)
      return { status: 'ready', graph }
    } catch (err) {
      return { status: 'unavailable', graph: null, error: String(err?.message ?? err) }
    }
  }

  getCoreStatus() {
    const st = this.orchestrator.status(this.controllerSessionId)
    return {
      workflowId: this.workflowId,
      corePhase: st.phase,
      coreReason: st.reason ?? null,
      rootOutcome: st.rootOutcome ?? null,
      heldCoreLeases: this.leases.size,
      engineBusy: this.engine.busy,
      availableRoles: this.coordinator.listAvailableRoles(this.workflowId),
      graphRevision: this.engine.graph.read()?.revision ?? 0,
    }
  }
}
