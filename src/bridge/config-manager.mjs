// SPDX-License-Identifier: GPL-3.0-only
// Guarded Runtime Configuration Manager for MCP Client Plugins
// (ChatGPT Desktop / Codex CLI / Antigravity APP / OpenCode Settings Panels).
// Enforces a 3-tier safety boundary:
//   - MUTABLE_RUNTIME: safe operational tuning (activationMode, isolation defaults, TTL, budgets, roMountDeps)
//   - NEXT_WORKFLOW_ONLY: applies only to newly started workflows (never weakens a running workflow!)
//   - IMMUTABLE_SECURITY_INVARIANT: hard-rejected (cannot disable F1-F16 / O1-O7 safety invariants!)
// Requires `controller` / `plugin-admin` authority — running Agent roles CANNOT mutate server config!

import { V22_COGNITIVE_ESCALATION_ROLES } from 'unitflow-core'
import { ACTIVATION_MODE } from '../protocol/activation-policy.mjs'
import { BILLING_ATTESTATION } from '../protocol/budget-ledger.mjs'
import { TREE_LIMIT_BOUNDS, resolveTreeLimits } from '../sandbox/snapshot.mjs'
import { validateRoToolchainPath, sanitizeRoToolchainPaths } from '../sandbox/os-confinement.mjs'
import { DEFAULT_SANDBOX_RETENTION_HOURS, DEFAULT_MAX_RETAINED_SANDBOXES, SANDBOX_GC_BOUNDS } from '../sandbox/sandbox-gc.mjs'

export const IMMUTABLE_SECURITY_KEYS = Object.freeze(new Set([
  'allow80FileTruncation',
  'disableIsolatedProbes',
  'allowSyntheticMockPass',
  'allowReadAsBehaviorTest',
  'disableFailClosedRestore',
  'allowLayer1TextMutation',
  'allowEchoPytestSpoof',
  'allowFakeProviderTrace',
  'disableProvenanceDominance',
  'disableGenerationFencing',
]))

const VALID_ISOLATION_MODES = new Set(['auto', 'private-authoritative', 'private-cow', 'private-precopy', 'direct-remote', 'shared-compat'])
const VALID_ACTIVATION_MODES = new Set([ACTIVATION_MODE.SPARSE, ACTIVATION_MODE.CLASSIC])
const VALID_BILLING = new Set(Object.values(BILLING_ATTESTATION))

export class GuardedServerConfigManager {
  constructor(initial = {}, { eventBus = null, remoteStrictMode = false } = {}) {
    this.eventBus = eventBus
    this.remoteStrictMode = Boolean(remoteStrictMode || initial.remoteStrictMode)
    this.version = 1
    this.auditLog = []
    const treeLimits = resolveTreeLimits(initial)
    this.config = {
      // Operational defaults (MUTABLE_RUNTIME — affect new workflows & global policies)
      activationMode: initial.activationMode ?? ACTIVATION_MODE.SPARSE,
      defaultIsolationMode: initial.defaultIsolationMode ?? 'auto',
      requireCow: Boolean(initial.requireCow ?? false),
      remoteHostIsolated: Boolean(initial.remoteHostIsolated ?? false),
      roMountDeps: Array.isArray(initial.roMountDeps) ? [...initial.roMountDeps] : ['node_modules', '.venv'],
      defaultLeaseTtlMs: Number(initial.defaultLeaseTtlMs ?? 120000),
      maxWorkReturns: Number(initial.maxWorkReturns ?? 2),
      defaultTaskBudgetUsd: Number(initial.defaultTaskBudgetUsd ?? 2.0),
      defaultFinalRevalidationReserveUsd: Number(initial.defaultFinalRevalidationReserveUsd ?? 0.05),
      defaultBillingAttestation: initial.defaultBillingAttestation ?? BILLING_ATTESTATION.TRUSTED_PROVIDER_METERING,
      requiresIndependentAudit: initial.requiresIndependentAudit !== false,
      o7CognitiveRoles: [...V22_COGNITIVE_ESCALATION_ROLES],
      o7MaxCostMultiplier: Math.min(15, Math.max(1, Number(initial.o7MaxCostMultiplier ?? 15))),
      uiEventBufferSize: Number(initial.uiEventBufferSize ?? 1000),
      // Configurable sandbox manifest & traversal limits (Next-workflow-only, bounded against DoS)
      maxTreeBytes: treeLimits.maxTotalBytes,
      maxTreeFiles: treeLimits.maxFiles,
      maxTreeDepth: treeLimits.maxDepth,
      // Local operator-only read-only host toolchain binds for bwrap (hard-locked [] in remoteStrictMode!)
      roToolchainPaths: this.remoteStrictMode ? [] : sanitizeRoToolchainPaths(initial.roToolchainPaths ?? []),
      // Safe sandbox disk GC policy (applies strictly to terminal COMPLETE / TERMINATED_NO_DELIVERY sandboxes)
      sandboxRetentionHours: Math.min(
        SANDBOX_GC_BOUNDS.sandboxRetentionHours.max,
        Math.max(SANDBOX_GC_BOUNDS.sandboxRetentionHours.min, Math.trunc(Number(initial.sandboxRetentionHours ?? DEFAULT_SANDBOX_RETENTION_HOURS) || DEFAULT_SANDBOX_RETENTION_HOURS)),
      ),
      maxRetainedSandboxes: Math.min(
        SANDBOX_GC_BOUNDS.maxRetainedSandboxes.max,
        Math.max(SANDBOX_GC_BOUNDS.maxRetainedSandboxes.min, Math.trunc(Number(initial.maxRetainedSandboxes ?? DEFAULT_MAX_RETAINED_SANDBOXES) || DEFAULT_MAX_RETAINED_SANDBOXES)),
      ),
      autoPruneTerminalSandboxes: initial.autoPruneTerminalSandboxes !== false,
      // Next-workflow-only boundary
      requireOsSandbox: Boolean(initial.requireOsSandbox ?? this.remoteStrictMode),
      // Hard security invariants (ALWAYS true / non-weakened, read-only visibility for UI plugins)
      invariants: Object.freeze({
        uncappedStreamingSha256: true,
        isolatedImmutableProbes: true,
        positiveRepoAnchoring: true,
        strictReadVsBehaviorSplit: true,
        failClosedRestoreDriver: true,
        layer1TextSha256Lock: true,
        rejectEchoPytestSpoof: true,
        rejectForgedProviderTrace: true,
        provenanceDominatesBudget: true,
        monotonicGenerationFencing: true,
        remoteStrictMode: this.remoteStrictMode,
      }),
    }
  }

  getPublicConfig() {
    return structuredClone({
      version: this.version,
      ...this.config,
    })
  }

  /**
   * Apply a guarded configuration patch from a client plugin (Antigravity / ChatGPT Desktop / Codex CLI).
   * Rejects non-admin callers AND rejects any attempt to weaken immutable security invariants!
   */
  patchConfig(patch, { callerRole = 'controller', actorId = 'plugin-ui', reason = 'client_plugin_update' } = {}) {
    if (!['controller', 'plugin-admin'].includes(callerRole)) {
      const denied = {
        updated: false,
        errorCode: 'CONFIG_ADMIN_ONLY',
        callerRole,
        reason: `Role "${callerRole}" is forbidden from mutating server config; only controller/plugin-admin may update settings.`,
      }
      this.auditLog.push({ ok: false, actorId, callerRole, patch, errorCode: denied.errorCode, at: Date.now() })
      return denied
    }
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      return { updated: false, errorCode: 'CONFIG_PATCH_INVALID' }
    }

    const errors = []
    const changes = {}

    for (const [key, value] of Object.entries(patch)) {
      if (IMMUTABLE_SECURITY_KEYS.has(key) || key === 'invariants') {
        errors.push({ key, code: 'CONFIG_INVARIANT_IMMUTABLE', reason: `Security invariant "${key}" cannot be weakened or overridden via client plugin config.` })
        continue
      }
      switch (key) {
        case 'activationMode':
          if (!VALID_ACTIVATION_MODES.has(value)) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'defaultIsolationMode':
          if (!VALID_ISOLATION_MODES.has(value)) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else if (this.remoteStrictMode && value === 'shared-compat') errors.push({ key, code: 'CONFIG_REMOTE_STRICT_LOCKED', reason: 'shared-compat is forbidden in remoteStrictMode.' })
          else changes[key] = value
          break
        case 'requireCow':
        case 'remoteHostIsolated':
        case 'requiresIndependentAudit':
          if (typeof value !== 'boolean') errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'requireOsSandbox':
          if (typeof value !== 'boolean') errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else if (this.remoteStrictMode && value === false) errors.push({ key, code: 'CONFIG_REMOTE_STRICT_LOCKED', reason: 'requireOsSandbox cannot be disabled in remoteStrictMode.' })
          else changes[key] = value
          break
        case 'roMountDeps':
          if (!Array.isArray(value) || value.some(x => typeof x !== 'string' || !x.trim() || x.includes('..') || x.startsWith('/') || x.includes('\\'))) {
            errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          } else {
            changes[key] = [...new Set(value)]
          }
          break
        case 'defaultLeaseTtlMs':
          if (!Number.isSafeInteger(value) || value < 1000 || value > 3600000) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'maxWorkReturns':
          if (!Number.isSafeInteger(value) || value < 0 || value > 10) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'defaultTaskBudgetUsd':
          if (!Number.isFinite(value) || value <= 0 || value > 1000) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = Number(value)
          break
        case 'defaultFinalRevalidationReserveUsd':
          if (!Number.isFinite(value) || value < 0) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = Number(value)
          break
        case 'defaultBillingAttestation':
          if (!VALID_BILLING.has(value)) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'o7MaxCostMultiplier':
          // Red Card 4 hard cap: never allow exceeding PRED-6 15x per-task multiplier!
          if (!Number.isFinite(value) || value < 1 || value > 15) {
            errors.push({ key, code: 'CONFIG_MULTIPLIER_EXCEEDS_15X_CAP', reason: 'o7MaxCostMultiplier must stay within [1, 15] (Red Card 4 / PRED-6).' })
          } else {
            changes[key] = Number(value)
          }
          break
        case 'uiEventBufferSize':
          if (!Number.isSafeInteger(value) || value < 50 || value > 20000) errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        case 'maxTreeBytes':
        case 'maxTreeFiles':
        case 'maxTreeDepth': {
          const bounds = TREE_LIMIT_BOUNDS[key]
          if (!Number.isSafeInteger(value)) {
            errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          } else if (value < bounds.min || value > bounds.max) {
            errors.push({
              key,
              code: 'CONFIG_VALUE_OUT_OF_RANGE',
              reason: `${key} must be within [${bounds.min}, ${bounds.max}].`,
            })
          } else {
            changes[key] = value
          }
          break
        }
        case 'roToolchainPaths': {
          if (!Array.isArray(value)) {
            errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          } else if (this.remoteStrictMode && value.length > 0) {
            errors.push({ key, code: 'CONFIG_REMOTE_STRICT_LOCKED', reason: 'roToolchainPaths is forbidden in remoteStrictMode.' })
          } else {
            const resolved = []
            let bad = false
            for (const item of value) {
              const check = validateRoToolchainPath(item)
              if (!check.valid) {
                errors.push({ key, code: check.code, reason: check.reason })
                bad = true
                break
              }
              if (!resolved.includes(check.realPath)) resolved.push(check.realPath)
            }
            if (!bad) changes[key] = resolved
          }
          break
        }
        case 'sandboxRetentionHours':
        case 'maxRetainedSandboxes': {
          const bounds = SANDBOX_GC_BOUNDS[key]
          if (!Number.isSafeInteger(value)) {
            errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          } else if (value < bounds.min || value > bounds.max) {
            errors.push({ key, code: 'CONFIG_VALUE_OUT_OF_RANGE', reason: `${key} must be within [${bounds.min}, ${bounds.max}].` })
          } else {
            changes[key] = value
          }
          break
        }
        case 'autoPruneTerminalSandboxes':
          if (typeof value !== 'boolean') errors.push({ key, code: 'CONFIG_VALUE_INVALID' })
          else changes[key] = value
          break
        default:
          errors.push({ key, code: 'CONFIG_KEY_UNKNOWN', reason: `Unknown config key "${key}".` })
      }
    }

    if (errors.length > 0) {
      this.auditLog.push({ ok: false, actorId, callerRole, patch, errors, at: Date.now() })
      return {
        updated: false,
        errorCode: errors[0].code,
        errors,
        version: this.version,
      }
    }

    const before = {}
    for (const [k, v] of Object.entries(changes)) {
      before[k] = this.config[k]
      this.config[k] = v
    }
    if (changes.uiEventBufferSize !== undefined && this.eventBus) {
      this.eventBus.setMaxBufferSize(changes.uiEventBufferSize)
    }
    this.version += 1
    const entry = { ok: true, version: this.version, actorId, callerRole, reason, before, after: changes, at: Date.now() }
    this.auditLog.push(entry)
    this.eventBus?.emit('config.updated', { payload: { version: this.version, actorId, changes } })
    return {
      updated: true,
      version: this.version,
      changes,
      config: this.getPublicConfig(),
    }
  }
}
