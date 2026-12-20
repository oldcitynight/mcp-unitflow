// SPDX-License-Identifier: GPL-3.0-only
// Safe Sandbox Disk Garbage Collector (`unitflow_cleanup` & Post-Export Retention Pruning).
// Security & Safety Invariants:
//   - Confined strictly to direct, non-symlink child directories inside `realpathSync(sandboxBaseDir)`.
//   - NEVER deletes active/in-memory or non-terminal (`ACTIVE` / `PAUSED` / `NEEDS_ATTENTION`) sandboxes,
//     nor arbitrary non-UnitFlow directories lacking `control/protocol.sqlite`.
//   - Default `retainAuditTrail: true` removes ONLY heavy materialized working trees
//     (`baseline_w0`, `work_candidate`, `candidates`, `probes`, `baseline_lazy_w0`, `.restore-*`),
//     reclaiming ~99% of disk space while preserving `control/protocol.sqlite` & `control/core-state/`.
//   - Requires controller / plugin-admin authority; agent & ui_readonly scopes are strictly forbidden!

import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'

export const DEFAULT_SANDBOX_RETENTION_HOURS = 72
export const DEFAULT_MAX_RETAINED_SANDBOXES = 20
export const SANDBOX_GC_BOUNDS = Object.freeze({
  sandboxRetentionHours: Object.freeze({ min: 1, max: 720 }),
  maxRetainedSandboxes: Object.freeze({ min: 1, max: 200 }),
})

const VALID_WORKFLOW_DIR_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/
const TERMINAL_PHASES = new Set(['COMPLETE', 'TERMINATED_NO_DELIVERY'])
const HEAVY_SUBDIRS = ['baseline_w0', 'work_candidate', 'candidates', 'probes', 'baseline_lazy_w0']

function dirSizeBytes(targetPath, depth = 0) {
  if (depth > 48) return 0
  let total = 0
  try {
    const lst = fs.lstatSync(targetPath)
    if (lst.isSymbolicLink()) return 0
    if (lst.isFile()) return lst.size
    if (!lst.isDirectory()) return 0
    for (const ent of fs.readdirSync(targetPath, { withFileTypes: true })) {
      total += dirSizeBytes(path.join(targetPath, ent.name), depth + 1)
    }
  } catch {}
  return total
}

function readTerminalMetadata(sandboxDir, wfId) {
  const dbPath = path.join(sandboxDir, 'control', 'protocol.sqlite')
  if (!fs.existsSync(dbPath)) {
    return { isUnitFlowSandbox: false, phase: null, updatedAtMs: 0 }
  }
  const lst = fs.lstatSync(dbPath)
  if (!lst.isFile() || lst.isSymbolicLink()) {
    return { isUnitFlowSandbox: false, phase: null, updatedAtMs: 0 }
  }
  let db = null
  try {
    db = new DatabaseSync(dbPath, { open: true, readOnly: true })
    const row = db.prepare('SELECT state_json, updated_at FROM workflow_state WHERE workflow_id = ?').get(wfId)
    if (!row?.state_json) {
      return { isUnitFlowSandbox: true, phase: null, updatedAtMs: lst.mtimeMs }
    }
    const parsed = JSON.parse(row.state_json)
    return {
      isUnitFlowSandbox: true,
      phase: typeof parsed?.phase === 'string' ? parsed.phase : null,
      updatedAtMs: Number(row.updated_at) || lst.mtimeMs,
    }
  } catch {
    return { isUnitFlowSandbox: true, phase: null, updatedAtMs: lst.mtimeMs }
  } finally {
    try { db?.close() } catch {}
  }
}

function listHeavyEntries(sandboxDir) {
  const targets = []
  for (const name of HEAVY_SUBDIRS) {
    const p = path.join(sandboxDir, name)
    if (fs.existsSync(p)) targets.push(p)
  }
  try {
    for (const ent of fs.readdirSync(sandboxDir, { withFileTypes: true })) {
      if (ent.name.startsWith('.restore-')) {
        targets.push(path.join(sandboxDir, ent.name))
      }
    }
  } catch {}
  return targets
}

/**
 * Clean one specific terminal workflow sandbox OR prune expired terminal sandboxes under `sandboxBaseDir`.
 */
export function cleanupSandboxDirectories({
  sandboxBaseDir,
  activeWorkflowIds = new Set(),
  workflowId = null,
  retainAuditTrail = true,
  pruneExpired = false,
  retentionHours = DEFAULT_SANDBOX_RETENTION_HOURS,
  maxRetainedSandboxes = DEFAULT_MAX_RETAINED_SANDBOXES,
  dryRun = false,
  nowMs = Date.now(),
}) {
  if (!sandboxBaseDir || !fs.existsSync(sandboxBaseDir)) {
    return {
      ok: true,
      dryRun: Boolean(dryRun),
      reclaimedBytes: 0,
      cleaned: [],
      skipped: [],
    }
  }
  const realBase = fs.realpathSync(sandboxBaseDir)
  const cleaned = []
  const skipped = []
  let reclaimedBytes = 0

  const inspectOne = dirName => {
    if (!VALID_WORKFLOW_DIR_RE.test(dirName)) {
      skipped.push({ workflowId: dirName, reason: 'SKIP_INVALID_DIR_NAME' })
      return null
    }
    const abs = path.join(realBase, dirName)
    let lst
    try {
      lst = fs.lstatSync(abs)
    } catch {
      skipped.push({ workflowId: dirName, reason: 'SKIP_NOT_FOUND' })
      return null
    }
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      skipped.push({ workflowId: dirName, reason: 'SKIP_SYMLINK_OR_NOT_DIR' })
      return null
    }
    const realChild = fs.realpathSync(abs)
    if (!realChild.startsWith(realBase + path.sep)) {
      skipped.push({ workflowId: dirName, reason: 'SKIP_PATH_ESCAPE' })
      return null
    }
    const meta = readTerminalMetadata(realChild, dirName)
    if (!meta.isUnitFlowSandbox) {
      skipped.push({ workflowId: dirName, reason: 'SKIP_NOT_UNITFLOW_SANDBOX' })
      return null
    }
    if (activeWorkflowIds.has(dirName)) {
      skipped.push({ workflowId: dirName, phase: meta.phase, reason: 'SKIP_ACTIVE_IN_MEMORY' })
      return null
    }
    if (!meta.phase || !TERMINAL_PHASES.has(meta.phase)) {
      skipped.push({ workflowId: dirName, phase: meta.phase, reason: 'SKIP_NON_TERMINAL_PHASE' })
      return null
    }
    return { workflowId: dirName, absPath: realChild, phase: meta.phase, updatedAtMs: meta.updatedAtMs }
  }

  const executeClean = (entry, keepAudit) => {
    if (keepAudit) {
      const heavy = listHeavyEntries(entry.absPath)
      let bytes = 0
      for (const h of heavy) bytes += dirSizeBytes(h)
      if (!dryRun) {
        for (const h of heavy) fs.rmSync(h, { recursive: true, force: true })
      }
      reclaimedBytes += bytes
      cleaned.push({
        workflowId: entry.workflowId,
        phase: entry.phase,
        mode: 'retain-audit-trail',
        removedEntries: heavy.map(h => path.basename(h)),
        reclaimedBytes: bytes,
      })
    } else {
      const bytes = dirSizeBytes(entry.absPath)
      if (!dryRun) {
        fs.rmSync(entry.absPath, { recursive: true, force: true })
      }
      reclaimedBytes += bytes
      cleaned.push({
        workflowId: entry.workflowId,
        phase: entry.phase,
        mode: 'full-sandbox-remove',
        removedEntries: [entry.workflowId],
        reclaimedBytes: bytes,
      })
    }
  }

  if (workflowId) {
    const cleanId = String(workflowId).trim()
    const entry = inspectOne(cleanId)
    if (entry) {
      executeClean(entry, Boolean(retainAuditTrail))
    }
  }

  if (pruneExpired) {
    const entries = fs.readdirSync(realBase, { withFileTypes: true })
      .filter(e => e.isDirectory())
      .map(e => e.name)
      .filter(name => name !== workflowId)
    const eligible = []
    for (const name of entries) {
      const entry = inspectOne(name)
      if (entry) eligible.push(entry)
    }
    // Sort newest first; prune anything older than retentionHours OR beyond maxRetainedSandboxes!
    eligible.sort((a, b) => b.updatedAtMs - a.updatedAtMs)
    const cutoffMs = nowMs - (Math.max(1, Number(retentionHours) || DEFAULT_SANDBOX_RETENTION_HOURS) * 3600 * 1000)
    const keepCap = Math.max(1, Number(maxRetainedSandboxes) || DEFAULT_MAX_RETAINED_SANDBOXES)
    for (let i = 0; i < eligible.length; i++) {
      const entry = eligible[i]
      const expiredByAge = entry.updatedAtMs < cutoffMs
      const expiredByCount = i >= keepCap
      if (expiredByAge || expiredByCount) {
        executeClean(entry, Boolean(retainAuditTrail))
      }
    }
  }

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    reclaimedBytes,
    cleaned,
    skipped,
  }
}
