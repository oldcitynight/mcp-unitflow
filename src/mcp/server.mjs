// SPDX-License-Identifier: GPL-3.0-only
// Standards-Compliant MCP JSON-RPC 2.0 Server for UnitFlow M-Proto.
// Supports both live stdio JSON-RPC framing AND direct in-process dispatch.

import fs from 'node:fs'
import path from 'node:path'
import readline from 'node:readline'
import { MProtoWorkflowCoordinator } from '../protocol/handoff-coordinator.mjs'
import { MProtoCoreDriver } from '../protocol/core-driver.mjs'
import { listPromptDescriptors, getPromptMessages, listWorkflowResources, readWorkflowResource } from './prompts-and-resources.mjs'
import { buildWorkflowUiSnapshotAsync, buildServerUiOverviewAsync } from '../bridge/ui-projection.mjs'
import { TOKEN_SCOPE, AGENT_ALLOWED_MCP_TOOLS, UI_READONLY_ALLOWED_MCP_TOOLS } from '../security/capability-auth.mjs'

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = Object.freeze([
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
])
export const MCP_PROTOCOL_VERSION = '2024-11-05'

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'unitflow_start',
    description: 'Create or recover a UnitFlow M-Proto workflow, locking entry baseline w0 and immutable Layer-1 requirements.',
    inputSchema: {
      type: 'object',
      required: ['objective'],
      properties: {
        workflowId: { type: 'string' },
        repoId: { type: 'string' },
        sourceRepoDir: { type: 'string' },
        objective: { type: 'string' },
        immutableRequirements: { type: 'array' },
        acceptanceMapping: { type: 'array' },
        activationMode: { type: 'string', enum: ['sparse', 'classic'] },
        engineMode: { type: 'string', enum: ['core-unified', 'adapter-standalone'] },
        isolationMode: { type: 'string', enum: ['auto', 'private-authoritative', 'private-cow', 'private-precopy', 'direct-remote', 'shared-compat'] },
        requireCow: { type: 'boolean' },
        remoteHostIsolated: { type: 'boolean' },
        roMountDeps: { type: 'array', items: { type: 'string' } },
        requiresExplicitPlanning: { type: 'boolean' },
        ambiguousRequirements: { type: 'boolean' },
        multiModuleHandoff: { type: 'boolean' },
        requiresIndependentAudit: { type: 'boolean' },
        taskBudgetUsd: { type: 'number' },
        finalRevalidationReserveUsd: { type: 'number' },
        billingAttestation: { type: 'string' },
        maxWorkReturns: { type: 'integer' },
        defaultLeaseTtlMs: { type: 'integer' },
      },
    },
  },
  {
    name: 'unitflow_next',
    description: 'List currently claimable UnitFlow role handoffs and their required authority/tools.',
    inputSchema: { type: 'object', required: ['workflowId'], properties: { workflowId: { type: 'string' } } },
  },
  {
    name: 'unitflow_claim',
    description: 'Claim an available role handoff with monotonic generation fencing token and entity attestation.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'handoffId', 'entityId'],
      properties: {
        workflowId: { type: 'string' },
        handoffId: { type: 'string' },
        entityId: { type: 'string' },
        connectionId: { type: 'string' },
        declaredModel: { type: 'string' },
        signedAttestation: { type: 'object' },
        ttlMs: { type: 'integer' },
        reserveBudgetUsd: { type: 'number' },
      },
    },
  },
  {
    name: 'unitflow_renew',
    description: 'Renew an active role lease TTL without mutating sealed role records.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, ttlMs: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_release',
    description: 'Release an active role lease cleanly back to OFFERED state.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_status',
    description: 'Inspect current workflow status, contract revision, candidate digest, budget certification, and terminal gate.',
    inputSchema: { type: 'object', required: ['workflowId'], properties: { workflowId: { type: 'string' } } },
  },
  {
    name: 'unitflow_read',
    description: 'Read UTF-8 file lines from the adapter-owned authoritative sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'filePath'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, filePath: { type: 'string' }, offset: { type: 'integer' }, limit: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_grep',
    description: 'Regex search across public files in the adapter-owned authoritative sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'pattern'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, pattern: { type: 'string' }, path: { type: 'string' }, maxResults: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_glob',
    description: 'Match public file paths in the adapter-owned authoritative sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'pattern'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, pattern: { type: 'string' }, maxResults: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_workspace_status',
    description: 'Read uncapped full-tree SHA-256 diff summary (paginated display) against baseline w0.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, offset: { type: 'integer' }, limit: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_workspace_diff',
    description: 'Read before/after diff preview for changed files inside the authoritative sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, filePath: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_write',
    description: 'Atomically write a file inside the writable candidate sandbox (workspace-write roles only).',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'filePath', 'content'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, filePath: { type: 'string' }, content: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_edit',
    description: 'Exact incremental string replacement inside the writable candidate sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'filePath', 'oldString', 'newString'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, filePath: { type: 'string' }, oldString: { type: 'string' }, newString: { type: 'string' }, replaceAll: { type: 'boolean' } },
    },
  },
  {
    name: 'unitflow_apply_patch',
    description: 'Two-phase atomic multi-file patch application inside the writable candidate sandbox.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'patchText'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, patchText: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_bash',
    description: 'Run a confined shell command inside the adapter OS sandbox (role-scoped read-only or workspace-write).',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'command'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, command: { type: 'string' }, timeoutMs: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_probe',
    description: 'Execute a repo test or positive repo-anchored probe inside an isolated immutable snapshot copy (never mutates live workspace).',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, command: { type: 'string' }, probeScript: { type: 'string' }, interpreter: { type: 'string', enum: ['node', 'python3', 'bash'] }, targetPaths: { type: 'array', items: { type: 'string' } }, timeoutMs: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_evidence_get',
    description: 'Read server-verified sandbox tool receipts, O5 falsification ledger, and S_best metadata.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, handoffId: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_role_submit',
    description: 'Idempotently submit a role deliverable (structured JSON object or rawText) under lease + generation fencing.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'leaseId', 'generation', 'submissionId'],
      properties: { workflowId: { type: 'string' }, leaseId: { type: 'string' }, generation: { type: 'integer' }, submissionId: { type: 'string' }, result: { type: 'object' }, rawText: { type: 'string' }, budgetReservationId: { type: 'string' }, actualCostUsd: { type: 'number' } },
    },
  },
  {
    name: 'unitflow_revise_contract',
    description: 'Apply an O3 non-weakening contract revision (Layer-1 SHA-256 locked) with transitive downstream invalidation.',
    inputSchema: {
      type: 'object',
      required: ['workflowId', 'nextContract'],
      properties: { workflowId: { type: 'string' }, nextContract: { type: 'object' }, modelId: { type: 'string' }, reason: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_export',
    description: 'Controller-only certified candidate export with target baseline w0 conflict check.',
    inputSchema: {
      type: 'object',
      required: ['workflowId'],
      properties: { workflowId: { type: 'string' }, callerRole: { type: 'string' }, targetDir: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_cleanup',
    description: 'Controller/admin-only safe sandbox garbage collection for terminal workflows (preserves active workflows and optionally retains control/ audit trail).',
    inputSchema: {
      type: 'object',
      properties: {
        workflowId: { type: 'string' },
        callerRole: { type: 'string' },
        retainAuditTrail: { type: 'boolean' },
        pruneExpired: { type: 'boolean' },
        dryRun: { type: 'boolean' },
        retentionHours: { type: 'integer' },
        maxRetainedSandboxes: { type: 'integer' },
      },
    },
  },
  {
    name: 'unitflow_ui_snapshot',
    description: 'Fetch structured frontend rendering view-model for a workflow (or server overview when workflowId omitted).',
    inputSchema: {
      type: 'object',
      properties: { workflowId: { type: 'string' } },
    },
  },
  {
    name: 'unitflow_events_poll',
    description: 'Poll monotonic UI/telemetry events since cursor sequence number for client-plugin rendering.',
    inputSchema: {
      type: 'object',
      properties: { workflowId: { type: 'string' }, sinceSeq: { type: 'integer' }, limit: { type: 'integer' } },
    },
  },
  {
    name: 'unitflow_config_get',
    description: 'Read current guarded server runtime configuration and immutable security invariants.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'unitflow_config_patch',
    description: 'Controller/plugin-admin-only runtime configuration patch (rejects non-admin roles and security invariant weakening).',
    inputSchema: {
      type: 'object',
      required: ['patch'],
      properties: {
        patch: { type: 'object' },
        callerRole: { type: 'string' },
        actorId: { type: 'string' },
        reason: { type: 'string' },
      },
    },
  },
])

export class MProtoMcpServer {
  constructor({
    sandboxBaseDir,
    attestationSecret = null,
    requireOsSandbox = false,
    strictSandboxFileOps = false,
    remoteStrictMode = false,
    repoRegistry = null,
    initialConfig = {},
    coordinator = null,
    defaultProtocolVersion = null,
    legacyTextOnly = null,
  }) {
    this.coordinator = coordinator ?? new MProtoWorkflowCoordinator({
      sandboxBaseDir,
      attestationSecret,
      requireOsSandbox,
      strictSandboxFileOps,
      remoteStrictMode,
      repoRegistry,
      initialConfig,
    })
    const configuredDefault = defaultProtocolVersion ?? process.env.UNITFLOW_MPROTO_MCP_PROTOCOL_DEFAULT ?? MCP_PROTOCOL_VERSION
    this.defaultProtocolVersion = SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(configuredDefault)
      ? configuredDefault
      : MCP_PROTOCOL_VERSION
    this.legacyTextOnly = legacyTextOnly !== null
      ? Boolean(legacyTextOnly)
      : process.env.UNITFLOW_MPROTO_LEGACY_TEXT_ONLY === '1'
    this.initialized = false
    this.negotiatedProtocolVersion = this.defaultProtocolVersion
    this.coreDrivers = new Map()
  }

  async reopenCoreWorkflow({ workflowId, repoId = null, sourceRepoDir = null }) {
    this.coreDrivers.delete(workflowId)
    const startRes = await this.coordinator.reopenWorkflowAsync({ workflowId, repoId, sourceRepoDir })
    const wf = this.coordinator.workflows.get(workflowId)
    if (wf?.coreDriven) {
      const driver = new MProtoCoreDriver({
        coordinator: this.coordinator,
        workflowId,
        objective: wf.objective,
        immutableRequirements: wf.contractHub.current.immutableRequirements,
      })
      this.coreDrivers.set(workflowId, driver)
      let coreStatus = await driver.start()
      // If a role was sealed just before crash and Core hasn't reconciled it yet, advance automatically!
      if (coreStatus.corePhase === 'PAUSED' && coreStatus.availableRoles.length === 0) {
        coreStatus = await driver.advance()
      }
      return { ...startRes, engineMode: 'core-unified', coreStatus, nextOffers: coreStatus.availableRoles }
    }
    return startRes
  }

  async #dispatchTool(name, args = {}, authContext = null) {
    const c = this.coordinator
    const principalSub = authContext?.claims?.sub ?? null
    switch (name) {
      case 'unitflow_start': {
        const useCore = args.engineMode === 'core-unified'
        const res = c.startWorkflow({ ...args, coreDriven: useCore || Boolean(args.coreDriven) })
        const wf = c.workflows.get(res.workflowId)
        if (wf?.pendingRecoveryPromise) {
          await wf.pendingRecoveryPromise
          wf.pendingRecoveryPromise = null
        }
        const recoveryMeta = {
          phase: wf?.phase ?? res.phase,
          checkpoint: wf?.checkpoint ?? res.checkpoint,
          suspendedReason: wf?.suspendedReason ?? res.suspendedReason,
          nextOffers: c.listAvailableRoles(res.workflowId),
          ...(wf?.recoveryError ? { recoveryError: String(wf.recoveryError?.message ?? wf.recoveryError) } : {}),
        }
        if (wf?.coreDriven) {
          let driver = this.coreDrivers.get(res.workflowId)
          try {
            if (!driver || driver.wf !== wf) {
              driver = new MProtoCoreDriver({
                coordinator: c,
                workflowId: res.workflowId,
                objective: wf.objective,
                immutableRequirements: wf.contractHub.current.immutableRequirements,
              })
              this.coreDrivers.set(res.workflowId, driver)
            }
            let coreStatus = await driver.start()
            if (res.recovered && coreStatus.corePhase === 'PAUSED' && coreStatus.availableRoles.length === 0) {
              coreStatus = await driver.advance()
            }
            return {
              ...res,
              ...recoveryMeta,
              engineMode: 'core-unified',
              coreStatus,
              nextOffers: coreStatus.availableRoles,
            }
          } catch (err) {
            this.coreDrivers.delete(res.workflowId)
            if (!res.recovered) {
              // Roll back unstarted workflow registration, core-state snapshot, AND partial SQLite rows so retries start completely fresh.
              try { driver?.persisted?.clear?.() } catch {}
              try {
                if (wf.workspace?.controlDir) {
                  fs.rmSync(path.join(wf.workspace.controlDir, 'core-state'), { recursive: true, force: true })
                }
              } catch {}
              try {
                if (typeof wf.store?.deleteWorkflowData === 'function') wf.store.deleteWorkflowData(res.workflowId)
                else wf.store?.deleteWorkflowState?.(res.workflowId)
              } catch {}
              try { wf.store?.close?.() } catch {}
              if (wf.workspace?.isolationMode === 'direct-remote' && c.directRemoteRepoLocks.get(wf.workspace.sourceRepoDir) === res.workflowId) {
                c.directRemoteRepoLocks.delete(wf.workspace.sourceRepoDir)
              }
              c.workflows.delete(res.workflowId)
            }
            throw err
          }
        }
        return { ...res, ...recoveryMeta, engineMode: 'adapter-standalone' }
      }
      case 'unitflow_next':
        return { workflowId: args.workflowId, availableRoles: c.listAvailableRoles(args.workflowId) }
      case 'unitflow_claim':
        return c.claimRole({ ...args, principalSub })
      case 'unitflow_renew':
        return c.renewLease({ ...args, principalSub })
      case 'unitflow_release':
        return c.releaseLease({ ...args, principalSub })
      case 'unitflow_status': {
        const st = await c.getStatusAsync(args.workflowId)
        const driver = this.coreDrivers.get(args.workflowId)
        return driver ? { ...st, engineMode: 'core-unified', coreStatus: driver.getCoreStatus() } : st
      }
      case 'unitflow_role_submit': {
        const res = await c.submitRoleDeliverable({ ...args, principalSub })
        const driver = this.coreDrivers.get(args.workflowId)
        if (driver && res?.accepted === true && !res?.idempotentReplay) {
          const coreStatus = await driver.advance()
          return { ...res, coreStatus, nextOffers: coreStatus.availableRoles }
        }
        return res
      }
      case 'unitflow_revise_contract': {
        const wf = c.workflows.get(args.workflowId)
        if (!wf) return { committed: false, errorCode: 'WORKFLOW_NOT_FOUND' }
        const rev = wf.contractHub.applyRevision(args.nextContract, { modelId: args.modelId, reason: args.reason })
        const driver = this.coreDrivers.get(args.workflowId)
        if (driver && rev?.committed) {
          const st = driver.getCoreStatus()
          if (st.corePhase === 'PAUSED' && st.availableRoles.length === 0) {
            const nextStatus = await driver.advance()
            return { ...rev, coreStatus: nextStatus, nextOffers: nextStatus.availableRoles }
          }
          return { ...rev, coreStatus: st, nextOffers: st.availableRoles }
        }
        return rev
      }
      case 'unitflow_export':
        return c.exportWorkflow(args)
      case 'unitflow_cleanup':
        return c.cleanupSandboxes(args)
      case 'unitflow_ui_snapshot':
        return args.workflowId
          ? buildWorkflowUiSnapshotAsync(c, args.workflowId)
          : buildServerUiOverviewAsync(c, c.configManager)
      case 'unitflow_events_poll':
        return c.eventBus.listSince(args.sinceSeq ?? 0, {
          workflowId: args.workflowId ?? null,
          limit: args.limit ?? 100,
        })
      case 'unitflow_config_get':
        return c.configManager.getPublicConfig()
      case 'unitflow_config_patch':
        return c.configManager.patchConfig(args.patch, {
          callerRole: args.callerRole ?? 'executor', // fail-closed default unless controller/plugin-admin explicitly authenticated
          actorId: args.actorId ?? principalSub ?? 'mcp-client',
          reason: args.reason ?? 'mcp_config_patch',
        })
      case 'unitflow_read':
      case 'unitflow_grep':
      case 'unitflow_glob':
      case 'unitflow_workspace_status':
      case 'unitflow_workspace_diff':
      case 'unitflow_write':
      case 'unitflow_edit':
      case 'unitflow_apply_patch':
      case 'unitflow_bash':
      case 'unitflow_probe':
      case 'unitflow_evidence_get': {
        const { workflowId, leaseId, generation, ...toolArgs } = args
        return c.executeSandboxTool({ workflowId, leaseId, generation, toolName: name, args: toolArgs, principalSub })
      }
      default:
        throw Object.assign(new Error(`UNKNOWN_TOOL: ${name}`), { code: -32601 })
    }
  }

  /**
   * Handle a single MCP JSON-RPC 2.0 request object and return the JSON-RPC 2.0 response (or null for notifications).
   */
  async handleMessage(msg, authContext = null) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 Request' } }
    }
    const { id, method, params = {} } = msg
    if (method.startsWith('notifications/')) {
      return null
    }
    try {
      let result
      if (method === 'initialize') {
        this.initialized = true
        const requested = typeof params?.protocolVersion === 'string' ? params.protocolVersion.trim() : null
        this.negotiatedProtocolVersion = requested && SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(requested)
          ? requested
          : this.defaultProtocolVersion
        result = {
          protocolVersion: this.negotiatedProtocolVersion,
          capabilities: {
            tools: { listChanged: false },
            prompts: { listChanged: false },
            resources: { subscribe: false, listChanged: true },
          },
          serverInfo: { name: 'mcp-unitflow', version: '0.1.0-rc2' },
        }
      } else if (method === 'ping') {
        result = {}
      } else if (method === 'tools/list') {
        const claims = authContext?.claims ?? null
        let tools = TOOL_DEFINITIONS
        if (claims?.scope === TOKEN_SCOPE.AGENT) {
          tools = TOOL_DEFINITIONS.filter(t => AGENT_ALLOWED_MCP_TOOLS.has(t.name))
        } else if (claims?.scope === TOKEN_SCOPE.UI_READONLY) {
          tools = TOOL_DEFINITIONS.filter(t => UI_READONLY_ALLOWED_MCP_TOOLS.has(t.name))
        }
        result = { tools }
      } else if (method === 'tools/call') {
        const { name, arguments: rawToolArgs = {} } = params
        let toolArgs = rawToolArgs
        if (authContext?.tokenAuthority && authContext?.claims) {
          const check = authContext.tokenAuthority.authorizeMcpTool(authContext.claims, name, rawToolArgs)
          if (!check.allowed) {
            throw Object.assign(new Error(check.reason || check.errorCode), { code: -32003, errorCode: check.errorCode, httpStatus: check.status })
          }
          // Pin callerRole strictly from verified token scope — NEVER let client spoof callerRole='controller'!
          if (name === 'unitflow_config_patch' || name === 'unitflow_export' || name === 'unitflow_cleanup') {
            toolArgs = {
              ...rawToolArgs,
              callerRole: authContext.claims.scope === 'admin' ? 'controller' : authContext.claims.scope,
            }
          }
        }
        const payload = await this.#dispatchTool(name, toolArgs, authContext)
        const isErr = Boolean(
          payload
          && typeof payload === 'object'
          && (payload.ok === false || payload.accepted === false || payload.claimed === false || payload.exported === false || payload.committed === false || payload.authorized === false || payload.updated === false || payload.renewed === false || payload.released === false),
        )
        result = {
          content: [{ type: 'text', text: JSON.stringify(payload) }],
          ...(this.legacyTextOnly ? {} : { structuredContent: payload }),
          isError: isErr,
        }
      } else if (method === 'prompts/list') {
        result = { prompts: listPromptDescriptors() }
      } else if (method === 'prompts/get') {
        const prompt = getPromptMessages(params.name, params.arguments ?? {})
        if (!prompt) throw Object.assign(new Error(`PROMPT_NOT_FOUND: ${params.name}`), { code: -32602 })
        result = prompt
      } else if (method === 'resources/list') {
        let resources = listWorkflowResources(this.coordinator)
        const claims = authContext?.claims ?? null
        if (claims && Array.isArray(claims.workflowIds)) {
          resources = resources.filter(r => {
            const m = String(r.uri || '').match(/^unitflow:\/\/workflow\/([^/]+)\//)
            return m && claims.workflowIds.includes(m[1])
          })
        }
        result = { resources }
      } else if (method === 'resources/read') {
        const claims = authContext?.claims ?? null
        if (claims && authContext?.tokenAuthority) {
          const m = String(params.uri || '').match(/^unitflow:\/\/workflow\/([^/]+)\//)
          if (m) {
            const wfCheck = authContext.tokenAuthority.authorizeWorkflowAccess(claims, m[1])
            if (!wfCheck.allowed) {
              throw Object.assign(new Error(wfCheck.errorCode), { code: -32003, errorCode: wfCheck.errorCode, httpStatus: wfCheck.status })
            }
          } else if (claims.scope === TOKEN_SCOPE.AGENT || Array.isArray(claims.workflowIds)) {
            throw Object.assign(new Error('SCOPE_FORBIDDEN'), { code: -32003, errorCode: 'SCOPE_FORBIDDEN', httpStatus: 403 })
          }
        }
        result = await readWorkflowResource(this.coordinator, params.uri)
      } else {
        throw Object.assign(new Error(`METHOD_NOT_FOUND: ${method}`), { code: -32601 })
      }
      return { jsonrpc: '2.0', id, result }
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: typeof err?.code === 'number' ? err.code : -32000,
          message: String(err?.message ?? err),
          data: (err?.errorCode || (typeof err?.code === 'string' && err.code))
            ? { errorCode: err.errorCode ?? err.code }
            : undefined,
        },
      }
    }
  }

  /**
   * Serve newline-delimited JSON-RPC 2.0 over standard stdio streams.
   * Control & heartbeat requests (ping, unitflow_renew, unitflow_status, unitflow_next, UI snapshots)
   * execute concurrently so long-running unitflow_bash / unitflow_probe calls NEVER starve lease heartbeats!
   */
  serveStdio(input = process.stdin, output = process.stdout) {
    const rl = readline.createInterface({ input, crlfDelay: Infinity })
    const heavyQueue = []
    let processingHeavy = false
    const NON_BLOCKING_TOOLS = new Set([
      'unitflow_renew',
      'unitflow_status',
      'unitflow_next',
      'unitflow_ui_snapshot',
      'unitflow_events_poll',
      'unitflow_config_get',
      'unitflow_evidence_get',
    ])
    const isNonBlockingRpc = parsed => {
      if (!parsed || typeof parsed !== 'object') return false
      if (parsed.method !== 'tools/call') return true
      return NON_BLOCKING_TOOLS.has(parsed.params?.name)
    }

    const writeLine = obj => {
      try { output.write(JSON.stringify(obj) + '\n') } catch {}
    }

    const runParsed = async parsed => {
      const resp = await this.handleMessage(parsed)
      if (resp !== null) writeLine(resp)
    }

    const drainHeavy = async () => {
      if (processingHeavy) return
      processingHeavy = true
      while (heavyQueue.length > 0) {
        const parsed = heavyQueue.shift()
        await runParsed(parsed)
      }
      processingHeavy = false
    }

    // Push live MCP JSON-RPC notifications to client plugins (ChatGPT Desktop / Antigravity / Codex)
    const unsubscribe = this.coordinator.eventBus.subscribe(ev => {
      writeLine({
        jsonrpc: '2.0',
        method: 'notifications/unitflow/event',
        params: ev,
      })
      if (ev.workflowId) {
        writeLine({
          jsonrpc: '2.0',
          method: 'notifications/resources/updated',
          params: { uri: `unitflow://workflow/${ev.workflowId}/ui-snapshot` },
        })
      }
    })

    rl.on('line', line => {
      if (!line.trim()) return
      let parsed
      try {
        parsed = JSON.parse(line)
      } catch {
        writeLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })
        return
      }
      if (isNonBlockingRpc(parsed)) {
        void runParsed(parsed)
      } else {
        heavyQueue.push(parsed)
        void drainHeavy()
      }
    })
    rl.on('close', () => {
      unsubscribe()
      this.coordinator.closeAll()
    })
    return rl
  }
}
