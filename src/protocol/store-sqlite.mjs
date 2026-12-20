// SPDX-License-Identifier: GPL-3.0-only
// P0-02 / P0-03 / F14 / MP-16..MP-25: Durable node:sqlite Control-Plane Store.
// Strictly separates:
//   - Immutable handoff intents & write-once sealed_role_records (NEVER mutated by heartbeats -> MP-25)
//   - Mutable active_leases heartbeat/expiration table
//   - Idempotent submissions table keyed by (workflowId, invocationId, stepId, runId, generation, submissionId)
//   - Server-attested tool_events with PENDING / COMPLETED / RECONCILE_REQUIRED crash reconciliation (MP-19)

import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

const sha256Text = text => createHash('sha256').update(String(text)).digest('hex')

export class DurableProtocolStore {
  constructor(dbPath) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 })
    this.dbPath = dbPath
    this.db = new DatabaseSync(dbPath)
    this.db.exec('PRAGMA journal_mode = WAL;')
    this.db.exec('PRAGMA synchronous = FULL;')
    this.db.exec('PRAGMA foreign_keys = ON;')
    this.#initSchema()
  }

  #initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS workflow_state (
        workflow_id TEXT PRIMARY KEY,
        state_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS handoffs (
        handoff_id TEXT PRIMARY KEY,
        workflow_id TEXT NOT NULL,
        invocation_id TEXT NOT NULL,
        step_id TEXT NOT NULL,
        role TEXT NOT NULL,
        run_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        state TEXT NOT NULL,
        authority TEXT NOT NULL,
        contract_rev INTEGER NOT NULL,
        acc_rev INTEGER NOT NULL,
        intent_hash TEXT NOT NULL,
        handoff_hash TEXT NOT NULL,
        entry_baseline_digest TEXT NOT NULL,
        intent_json TEXT NOT NULL,
        handoff_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      -- Strictly separate mutable lease heartbeats from sealed records (MP-25!)
      CREATE TABLE IF NOT EXISTS active_leases (
        lease_id TEXT PRIMARY KEY,
        handoff_id TEXT NOT NULL,
        workflow_id TEXT NOT NULL,
        role TEXT NOT NULL,
        generation INTEGER NOT NULL,
        entity_id TEXT NOT NULL,
        entity_tier TEXT NOT NULL,
        connection_id TEXT NOT NULL,
        principal_sub TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL,
        renew_count INTEGER NOT NULL DEFAULT 0,
        claimed_at INTEGER NOT NULL,
        last_heartbeat_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY (handoff_id) REFERENCES handoffs(handoff_id)
      );

      -- Write-once immutable sealed role records (verified by record_sha256)
      CREATE TABLE IF NOT EXISTS sealed_role_records (
        run_id TEXT PRIMARY KEY,
        workflow_id TEXT NOT NULL,
        handoff_id TEXT NOT NULL,
        role TEXT NOT NULL,
        generation INTEGER NOT NULL,
        receipt_hash TEXT NOT NULL,
        record_json TEXT NOT NULL,
        record_sha256 TEXT NOT NULL,
        sealed_at INTEGER NOT NULL
      );

      -- Idempotent submission consumption table (MP-21)
      CREATE TABLE IF NOT EXISTS submissions (
        idem_key TEXT PRIMARY KEY,
        workflow_id TEXT NOT NULL,
        handoff_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        submission_id TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        status TEXT NOT NULL,
        response_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      -- Server-attested sandbox tool execution log (supports MP-19 reconciliation)
      CREATE TABLE IF NOT EXISTS tool_events (
        call_id TEXT PRIMARY KEY,
        workflow_id TEXT NOT NULL,
        handoff_id TEXT NOT NULL,
        lease_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        tool_name TEXT NOT NULL,
        is_mutating INTEGER NOT NULL,
        status TEXT NOT NULL,
        args_json TEXT NOT NULL,
        result_json TEXT,
        created_at INTEGER NOT NULL,
        completed_at INTEGER
      );

      CREATE INDEX IF NOT EXISTS idx_handoffs_wf ON handoffs(workflow_id, state);
      CREATE INDEX IF NOT EXISTS idx_leases_handoff ON active_leases(handoff_id, status);
      CREATE INDEX IF NOT EXISTS idx_tools_handoff ON tool_events(handoff_id, generation);
    `)
    // Additive migration for pre-existing workflow SQLite DBs missing `principal_sub`
    try {
      const cols = this.db.prepare('PRAGMA table_info(active_leases)').all()
      if (!cols.some(c => c.name === 'principal_sub')) {
        this.db.exec("ALTER TABLE active_leases ADD COLUMN principal_sub TEXT NOT NULL DEFAULT ''")
      }
    } catch {}
  }

  /**
   * Synchronous short atomic transaction (honors FlowJournal non-async tx rule).
   */
  tx(fn) {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      if (result && typeof result.then === 'function') {
        this.db.exec('ROLLBACK')
        throw Object.assign(new Error('FLOW_ASYNC_TRANSACTION'), { code: 'FLOW_ASYNC_TRANSACTION' })
      }
      this.db.exec('COMMIT')
      return result
    } catch (err) {
      try { this.db.exec('ROLLBACK') } catch {}
      throw err
    }
  }

  saveWorkflowState(workflowId, stateObj) {
    const stmt = this.db.prepare(`
      INSERT INTO workflow_state (workflow_id, state_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(workflow_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at
    `)
    stmt.run(workflowId, JSON.stringify(stateObj), Date.now())
  }

  loadWorkflowState(workflowId) {
    const row = this.db.prepare('SELECT state_json FROM workflow_state WHERE workflow_id = ?').get(workflowId)
    return row ? JSON.parse(row.state_json) : null
  }

  deleteWorkflowState(workflowId) {
    this.db.prepare('DELETE FROM workflow_state WHERE workflow_id = ?').run(workflowId)
  }

  deleteWorkflowData(workflowId) {
    this.tx(() => {
      this.db.prepare('DELETE FROM tool_events WHERE workflow_id = ?').run(workflowId)
      this.db.prepare('DELETE FROM submissions WHERE workflow_id = ?').run(workflowId)
      this.db.prepare('DELETE FROM sealed_role_records WHERE workflow_id = ?').run(workflowId)
      this.db.prepare('DELETE FROM active_leases WHERE workflow_id = ?').run(workflowId)
      this.db.prepare('DELETE FROM handoffs WHERE workflow_id = ?').run(workflowId)
      this.db.prepare('DELETE FROM workflow_state WHERE workflow_id = ?').run(workflowId)
    })
  }

  insertHandoff(row) {
    this.db.prepare(`
      INSERT INTO handoffs (
        handoff_id, workflow_id, invocation_id, step_id, role, run_id, generation,
        state, authority, contract_rev, acc_rev, intent_hash, handoff_hash,
        entry_baseline_digest, intent_json, handoff_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      row.handoffId, row.workflowId, row.invocationId, row.stepId, row.role, row.runId, row.generation,
      row.state, row.authority, row.contractRev, row.accRev, row.intentHash, row.handoffHash,
      row.entryBaselineDigest, JSON.stringify(row.intent), JSON.stringify(row.handoff),
      row.createdAt, row.updatedAt,
    )
  }

  getHandoff(handoffId) {
    const r = this.db.prepare('SELECT * FROM handoffs WHERE handoff_id = ?').get(handoffId)
    return r ? this.#decodeHandoff(r) : null
  }

  getHandoffByRunId(runId) {
    const r = this.db.prepare('SELECT * FROM handoffs WHERE run_id = ?').get(runId)
    return r ? this.#decodeHandoff(r) : null
  }

  listHandoffs(workflowId, states = null) {
    if (Array.isArray(states) && states.length > 0) {
      const placeholders = states.map(() => '?').join(',')
      const rows = this.db.prepare(
        `SELECT * FROM handoffs WHERE workflow_id = ? AND state IN (${placeholders}) ORDER BY created_at ASC`,
      ).all(workflowId, ...states)
      return rows.map(r => this.#decodeHandoff(r))
    }
    const rows = this.db.prepare('SELECT * FROM handoffs WHERE workflow_id = ? ORDER BY created_at ASC').all(workflowId)
    return rows.map(r => this.#decodeHandoff(r))
  }

  updateHandoffState(handoffId, state, generation = null) {
    if (generation !== null) {
      this.db.prepare('UPDATE handoffs SET state = ?, generation = ?, updated_at = ? WHERE handoff_id = ?')
        .run(state, generation, Date.now(), handoffId)
    } else {
      this.db.prepare('UPDATE handoffs SET state = ?, updated_at = ? WHERE handoff_id = ?')
        .run(state, Date.now(), handoffId)
    }
  }

  #decodeHandoff(r) {
    return {
      handoffId: r.handoff_id,
      workflowId: r.workflow_id,
      invocationId: r.invocation_id,
      stepId: r.step_id,
      role: r.role,
      runId: r.run_id,
      generation: r.generation,
      state: r.state,
      authority: r.authority,
      contractRev: r.contract_rev,
      accRev: r.acc_rev,
      intentHash: r.intent_hash,
      handoffHash: r.handoff_hash,
      entryBaselineDigest: r.entry_baseline_digest,
      intent: JSON.parse(r.intent_json),
      handoff: JSON.parse(r.handoff_json),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    }
  }

  insertLease(lease) {
    this.db.prepare(`
      INSERT INTO active_leases (
        lease_id, handoff_id, workflow_id, role, generation, entity_id,
        entity_tier, connection_id, principal_sub, status, renew_count, claimed_at, last_heartbeat_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      lease.leaseId, lease.handoffId, lease.workflowId, lease.role, lease.generation,
      lease.entityId, lease.entityTier, lease.connectionId, String(lease.principalSub ?? ''), lease.status,
      lease.renewCount ?? 0, lease.claimedAt, lease.lastHeartbeatAt, lease.expiresAt,
    )
  }

  getLease(leaseId) {
    if (typeof leaseId !== 'string' || !leaseId) return null
    const r = this.db.prepare('SELECT * FROM active_leases WHERE lease_id = ?').get(leaseId)
    return r ? this.#decodeLease(r) : null
  }

  getActiveLeaseForHandoff(handoffId) {
    const r = this.db.prepare(
      "SELECT * FROM active_leases WHERE handoff_id = ? AND status = 'ACTIVE' ORDER BY generation DESC LIMIT 1",
    ).get(handoffId)
    return r ? this.#decodeLease(r) : null
  }

  renewLeaseHeartbeat(leaseId, newExpiresAt) {
    // ONLY mutates `active_leases`, NEVER touches `sealed_role_records` (MP-25)!
    this.db.prepare(`
      UPDATE active_leases
      SET renew_count = renew_count + 1, last_heartbeat_at = ?, expires_at = ?
      WHERE lease_id = ? AND status = 'ACTIVE'
    `).run(Date.now(), newExpiresAt, leaseId)
    return this.getLease(leaseId)
  }

  updateLeaseStatus(leaseId, status) {
    this.db.prepare('UPDATE active_leases SET status = ? WHERE lease_id = ?').run(status, leaseId)
  }

  revokeActiveLeasesForHandoff(handoffId, status = 'REVOKED') {
    this.db.prepare("UPDATE active_leases SET status = ? WHERE handoff_id = ? AND status = 'ACTIVE'")
      .run(status, handoffId)
  }

  #decodeLease(r) {
    return {
      leaseId: r.lease_id,
      handoffId: r.handoff_id,
      workflowId: r.workflow_id,
      role: r.role,
      generation: r.generation,
      entityId: r.entity_id,
      entityTier: r.entity_tier,
      connectionId: r.connection_id,
      principalSub: r.principal_sub ?? '',
      status: r.status,
      renewCount: r.renew_count,
      claimedAt: r.claimed_at,
      lastHeartbeatAt: r.last_heartbeat_at,
      expiresAt: r.expires_at,
    }
  }

  sealRoleRecord({ runId, workflowId, handoffId, role, generation, receiptHash, record }) {
    const existing = this.getSealedRoleRecord(runId)
    if (existing) {
      throw Object.assign(new Error(`SEALED_RECORD_IMMUTABLE: ${runId}`), { code: 'SEALED_RECORD_IMMUTABLE' })
    }
    const json = JSON.stringify(record)
    const hash = sha256Text(json)
    this.db.prepare(`
      INSERT INTO sealed_role_records (
        run_id, workflow_id, handoff_id, role, generation, receipt_hash, record_json, record_sha256, sealed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(runId, workflowId, handoffId, role, generation, receiptHash, json, hash, Date.now())
    return { runId, recordSha256: hash, receiptHash }
  }

  getSealedRoleRecord(runId) {
    const r = this.db.prepare('SELECT * FROM sealed_role_records WHERE run_id = ?').get(runId)
    if (!r) return null
    const recomputed = sha256Text(r.record_json)
    if (recomputed !== r.record_sha256) {
      throw Object.assign(new Error(`FLOW_ROLE_RECEIPT_CHANGED: ${runId}`), { code: 'FLOW_ROLE_RECEIPT_CHANGED' })
    }
    return {
      runId: r.run_id,
      workflowId: r.workflow_id,
      handoffId: r.handoff_id,
      role: r.role,
      generation: r.generation,
      receiptHash: r.receipt_hash,
      recordSha256: r.record_sha256,
      sealedAt: r.sealed_at,
      record: JSON.parse(r.record_json),
    }
  }

  getSubmission(idemKey) {
    const r = this.db.prepare('SELECT * FROM submissions WHERE idem_key = ?').get(idemKey)
    return r ? {
      idemKey: r.idem_key,
      workflowId: r.workflow_id,
      handoffId: r.handoff_id,
      generation: r.generation,
      submissionId: r.submission_id,
      payloadSha256: r.payload_sha256,
      status: r.status,
      response: JSON.parse(r.response_json),
      createdAt: r.created_at,
    } : null
  }

  saveSubmission({ idemKey, workflowId, handoffId, generation, submissionId, payloadSha256, status, response }) {
    this.db.prepare(`
      INSERT INTO submissions (
        idem_key, workflow_id, handoff_id, generation, submission_id, payload_sha256, status, response_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(idemKey, workflowId, handoffId, generation, submissionId, payloadSha256, status, JSON.stringify(response), Date.now())
  }

  recordToolPending({ callId, workflowId, handoffId, leaseId, generation, toolName, isMutating, args }) {
    this.db.prepare(`
      INSERT INTO tool_events (
        call_id, workflow_id, handoff_id, lease_id, generation, tool_name, is_mutating, status, args_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
    `).run(callId, workflowId, handoffId, leaseId, generation, toolName, isMutating ? 1 : 0, JSON.stringify(args ?? {}), Date.now())
  }

  recordToolCompleted(callId, resultObj) {
    this.db.prepare(`
      UPDATE tool_events SET status = 'COMPLETED', result_json = ?, completed_at = ? WHERE call_id = ?
    `).run(JSON.stringify(resultObj), Date.now(), callId)
  }

  listToolEvents(handoffId, generation = null) {
    const rows = generation !== null
      ? this.db.prepare('SELECT * FROM tool_events WHERE handoff_id = ? AND generation = ? ORDER BY created_at ASC').all(handoffId, generation)
      : this.db.prepare('SELECT * FROM tool_events WHERE handoff_id = ? ORDER BY created_at ASC').all(handoffId)
    return rows.map(r => ({
      callId: r.call_id,
      workflowId: r.workflow_id,
      handoffId: r.handoff_id,
      leaseId: r.lease_id,
      generation: r.generation,
      toolName: r.tool_name,
      isMutating: Boolean(r.is_mutating),
      status: r.status,
      args: JSON.parse(r.args_json),
      result: r.result_json ? JSON.parse(r.result_json) : null,
      createdAt: r.created_at,
      completedAt: r.completed_at,
    }))
  }

  listPendingMutatingTools(handoffId) {
    const rows = this.db.prepare(
      "SELECT * FROM tool_events WHERE handoff_id = ? AND is_mutating = 1 AND status = 'PENDING'",
    ).all(handoffId)
    return rows.map(r => ({
      callId: r.call_id,
      toolName: r.tool_name,
      generation: r.generation,
      args: JSON.parse(r.args_json),
    }))
  }

  markPendingToolsReconcileRequired(handoffId) {
    const res = this.db.prepare(
      "UPDATE tool_events SET status = 'RECONCILE_REQUIRED' WHERE handoff_id = ? AND is_mutating = 1 AND status = 'PENDING'",
    ).run(handoffId)
    return res.changes ?? 0
  }

  close() {
    this.db.close()
  }
}
