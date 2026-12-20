// SPDX-License-Identifier: GPL-3.0-only
// Outer Ring + Post-Compromise TCB Boundary (S-P0-4 / S-P0-5 / P1-2 / P1-3 / P1-4 / P1-5):
//   1. Three-Scope Signed Short-Lived Capability Tokens (`agent` | `ui_readonly` | `admin`)
//      with constant-time HMAC-SHA256 verification, strict v1 claim validation (`v`, `jti`, `sub`,
//      `iat`, `nbf`, `exp`), optional SQLite-persisted `jti` revocation (survives restarts!),
//      instant revocation hooks (evicts live SSE streams), monotonic-clock bounded sliding-window
//      rate limiting (per-token AND pre-auth client IP/key), and workflow pinning.
//   2. Frozen Server-Side Repository Resource Policy Registry (`repoId` -> frozen policy):
//      completely eliminates raw host filesystem paths AND enforces per-repo isolationMode,
//      allowDirectRemote, allowedRoMountDeps, and exportTargetRoot!

import fs from 'node:fs'
import path from 'node:path'
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { DatabaseSync } from 'node:sqlite'

export const TOKEN_SCOPE = Object.freeze({
  AGENT: 'agent',
  UI_READONLY: 'ui_readonly',
  ADMIN: 'admin',
})

export const AGENT_ALLOWED_MCP_TOOLS = Object.freeze(new Set([
  'unitflow_next',
  'unitflow_claim',
  'unitflow_renew',
  'unitflow_release',
  'unitflow_status',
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
  'unitflow_role_submit',
]))

export const UI_READONLY_ALLOWED_MCP_TOOLS = Object.freeze(new Set([
  'unitflow_next',
  'unitflow_status',
  'unitflow_ui_snapshot',
  'unitflow_events_poll',
  'unitflow_config_get',
]))

export const ADMIN_ONLY_MCP_TOOLS = Object.freeze(new Set([
  'unitflow_start',
  'unitflow_export',
  'unitflow_cleanup',
  'unitflow_config_patch',
  'unitflow_revise_contract',
]))

const DEFAULT_ALLOWED_ISOLATION_MODES = Object.freeze([
  'auto',
  'private-authoritative',
  'private-cow',
  'private-precopy',
])

const DEFAULT_ALLOWED_RO_MOUNT_DEPS = Object.freeze(['node_modules', '.venv'])

const b64u = buf => Buffer.from(buf).toString('base64url')
const unb64u = str => Buffer.from(str, 'base64url')

function evictRateMap(map, maxEntries, windowMs, nowMono) {
  if (map.size <= maxEntries) return
  for (const [k, arr] of map.entries()) {
    const kept = arr.filter(t => t >= nowMono - windowMs)
    if (kept.length === 0) map.delete(k)
    else map.set(k, kept)
    if (map.size <= maxEntries) return
  }
  while (map.size > maxEntries) {
    const oldestKey = map.keys().next().value
    if (oldestKey === undefined) break
    map.delete(oldestKey)
  }
}

export class CapabilityTokenAuthority {
  constructor({
    signingSecret,
    strictSecret = false,
    maxRequestsPerMinute = 240,
    maxPreAuthRequestsPerMinute = 300,
    maxRateEntries = 4096,
    revocationDbPath = null,
  } = {}) {
    const minLen = strictSecret ? 32 : 16
    if (!signingSecret || String(signingSecret).length < minLen) {
      throw Object.assign(new Error('CAPABILITY_SIGNING_SECRET_TOO_WEAK'), { code: 'CAPABILITY_SIGNING_SECRET_TOO_WEAK' })
    }
    this.#secret = String(signingSecret)
    this.strictSecret = Boolean(strictSecret)
    this.maxRequestsPerMinute = Math.max(10, Number(maxRequestsPerMinute) || 240)
    this.maxPreAuthRequestsPerMinute = Math.max(20, Number(maxPreAuthRequestsPerMinute) || 300)
    this.maxRateEntries = Math.max(64, Number(maxRateEntries) || 4096)
    this.revokedJtis = new Set()
    this.rateWindows = new Map() // jti -> [monoMs]
    this.preAuthWindows = new Map() // clientKey -> [monoMs]
    this.revokeListeners = new Set()
    this.revocationDbPath = revocationDbPath
    this.revocationDb = null

    if (revocationDbPath) {
      fs.mkdirSync(path.dirname(revocationDbPath), { recursive: true, mode: 0o700 })
      this.revocationDb = new DatabaseSync(revocationDbPath)
      this.revocationDb.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS revoked_jtis (
          jti TEXT PRIMARY KEY,
          revoked_at INTEGER NOT NULL,
          expires_at INTEGER
        );
      `)
      const rows = this.revocationDb.prepare('SELECT jti FROM revoked_jtis').all()
      for (const r of rows) this.revokedJtis.add(r.jti)
    }
  }

  #secret

  onRevoke(fn) {
    this.revokeListeners.add(fn)
    return () => { this.revokeListeners.delete(fn) }
  }

  close() {
    if (this.revocationDb) {
      try { this.revocationDb.close() } catch {}
      this.revocationDb = null
    }
  }

  issueToken({
    scope = TOKEN_SCOPE.AGENT,
    sub = 'remote-entity',
    workflowIds = null, // optional array restricting token to specific workflowId(s)
    ttlSeconds = 900,
    nbfOffsetSeconds = 0,
    nowMs = Date.now(),
  }) {
    if (!Object.values(TOKEN_SCOPE).includes(scope)) {
      throw Object.assign(new Error(`INVALID_TOKEN_SCOPE: ${scope}`), { code: 'INVALID_TOKEN_SCOPE' })
    }
    const cleanSub = String(sub ?? '').trim()
    if (!cleanSub) {
      throw Object.assign(new Error('INVALID_TOKEN_SUB'), { code: 'INVALID_TOKEN_SUB' })
    }
    const iat = Math.floor(nowMs / 1000)
    const exp = iat + Math.max(1, Math.min(86400, Number(ttlSeconds) || 900))
    const nbf = Number(nbfOffsetSeconds) ? iat + Math.trunc(Number(nbfOffsetSeconds)) : undefined
    const payload = {
      v: 1,
      jti: `tok_${randomUUID().replaceAll('-', '').slice(0, 16)}`,
      scope,
      sub: cleanSub,
      ...(Array.isArray(workflowIds) ? { workflowIds: [...workflowIds] } : {}),
      iat,
      ...(nbf !== undefined ? { nbf } : {}),
      exp,
    }
    const payloadB64 = b64u(JSON.stringify(payload))
    const sig = createHmac('sha256', this.#secret).update(`uf1.${payloadB64}`).digest('base64url')
    return { token: `uf1.${payloadB64}.${sig}`, payload }
  }

  revokeJti(jti, { expiresAt = null } = {}) {
    const id = String(jti)
    this.revokedJtis.add(id)
    if (this.revocationDb) {
      this.revocationDb.prepare(
        'INSERT OR REPLACE INTO revoked_jtis (jti, revoked_at, expires_at) VALUES (?, ?, ?)',
      ).run(id, Date.now(), expiresAt)
    }
    for (const fn of this.revokeListeners) {
      try { fn(id) } catch {}
    }
  }

  checkPreAuthRateLimit(clientKey, { nowMono = performance.now() } = {}) {
    const key = String(clientKey || 'unknown').slice(0, 128)
    const windowStart = nowMono - 60000
    const arr = (this.preAuthWindows.get(key) ?? []).filter(t => t >= windowStart)
    if (arr.length >= this.maxPreAuthRequestsPerMinute) {
      this.preAuthWindows.set(key, arr)
      return { allowed: false, status: 429, errorCode: 'PRE_AUTH_RATE_LIMITED' }
    }
    arr.push(nowMono)
    this.preAuthWindows.set(key, arr)
    evictRateMap(this.preAuthWindows, this.maxRateEntries, 60000, nowMono)
    return { allowed: true }
  }

  verifyToken(rawToken, { nowMs = Date.now(), nowMono = performance.now(), consumeRateLimit = true } = {}) {
    const str = String(rawToken ?? '').trim()
    const parts = str.split('.')
    if (parts.length !== 3 || parts[0] !== 'uf1') {
      return { valid: false, status: 401, errorCode: 'TOKEN_MALFORMED' }
    }
    const [, payloadB64, sigB64] = parts
    const expectedSig = createHmac('sha256', this.#secret).update(`uf1.${payloadB64}`).digest('base64url')
    const a = Buffer.from(sigB64, 'utf8')
    const b = Buffer.from(expectedSig, 'utf8')
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { valid: false, status: 401, errorCode: 'TOKEN_SIGNATURE_INVALID' }
    }
    let payload
    try {
      payload = JSON.parse(unb64u(payloadB64).toString('utf8'))
    } catch {
      return { valid: false, status: 401, errorCode: 'TOKEN_PAYLOAD_INVALID' }
    }
    if (!payload || typeof payload !== 'object' || payload.v !== 1) {
      return { valid: false, status: 401, errorCode: 'TOKEN_VERSION_INVALID' }
    }
    if (typeof payload.jti !== 'string' || payload.jti.length < 6) {
      return { valid: false, status: 401, errorCode: 'TOKEN_JTI_INVALID' }
    }
    if (typeof payload.sub !== 'string' || !payload.sub.trim()) {
      return { valid: false, status: 401, errorCode: 'TOKEN_SUB_INVALID' }
    }
    if (!Object.values(TOKEN_SCOPE).includes(payload.scope)) {
      return { valid: false, status: 401, errorCode: 'TOKEN_SCOPE_INVALID' }
    }
    if (this.revokedJtis.has(payload.jti)) {
      return { valid: false, status: 401, errorCode: 'TOKEN_REVOKED' }
    }
    const nowSec = Math.floor(nowMs / 1000)
    if (!Number.isFinite(payload.iat) || !Number.isFinite(payload.exp) || payload.exp <= payload.iat || payload.exp - payload.iat > 86400) {
      return { valid: false, status: 401, errorCode: 'TOKEN_LIFETIME_INVALID' }
    }
    if (payload.nbf !== undefined && (!Number.isFinite(payload.nbf) || nowSec < payload.nbf)) {
      return { valid: false, status: 401, errorCode: 'TOKEN_NOT_YET_VALID' }
    }
    if (nowSec >= payload.exp) {
      return { valid: false, status: 401, errorCode: 'TOKEN_EXPIRED' }
    }
    if (consumeRateLimit) {
      const windowStart = nowMono - 60000
      const arr = (this.rateWindows.get(payload.jti) ?? []).filter(t => t >= windowStart)
      if (arr.length >= this.maxRequestsPerMinute) {
        this.rateWindows.set(payload.jti, arr)
        return { valid: false, status: 429, errorCode: 'TOKEN_RATE_LIMITED' }
      }
      arr.push(nowMono)
      this.rateWindows.set(payload.jti, arr)
      evictRateMap(this.rateWindows, this.maxRateEntries, 60000, nowMono)
    }
    return { valid: true, claims: payload }
  }

  /**
   * Enforce strict MCP tool authorization for a verified capability token.
   */
  authorizeMcpTool(claims, toolName, toolArgs = {}) {
    if (!claims) return { allowed: false, status: 401, errorCode: 'AUTH_REQUIRED' }
    const scope = claims.scope
    if (scope === TOKEN_SCOPE.AGENT && !AGENT_ALLOWED_MCP_TOOLS.has(toolName)) {
      return {
        allowed: false,
        status: 403,
        errorCode: 'SCOPE_FORBIDDEN',
        reason: `Token scope "agent" is forbidden from calling "${toolName}".`,
      }
    }
    if (scope === TOKEN_SCOPE.UI_READONLY && !UI_READONLY_ALLOWED_MCP_TOOLS.has(toolName)) {
      return {
        allowed: false,
        status: 403,
        errorCode: 'SCOPE_FORBIDDEN',
        reason: `Token scope "ui_readonly" is forbidden from calling "${toolName}".`,
      }
    }
    // Enforce workflowId pinning uniformly across ALL scopes (agent, ui_readonly, and pinned admin)!
    if (Array.isArray(claims.workflowIds)) {
      const wfId = toolArgs?.workflowId
      if (wfId && !claims.workflowIds.includes(wfId)) {
        return {
          allowed: false,
          status: 403,
          errorCode: 'WORKFLOW_SCOPE_FORBIDDEN',
          workflowId: wfId,
        }
      }
      if (!wfId && (toolName === 'unitflow_ui_snapshot' || toolName === 'unitflow_events_poll' || toolName === 'unitflow_start' || toolName === 'unitflow_cleanup')) {
        return {
          allowed: false,
          status: 403,
          errorCode: 'WORKFLOW_SCOPE_FORBIDDEN',
          reason: 'Pinned workflow token must specify an authorized workflowId.',
        }
      }
      if (toolName === 'unitflow_cleanup' && toolArgs?.pruneExpired) {
        return {
          allowed: false,
          status: 403,
          errorCode: 'WORKFLOW_SCOPE_FORBIDDEN',
          reason: 'Pinned workflow token is forbidden from global pruneExpired cleanup.',
        }
      }
    }
    return { allowed: true }
  }

  authorizeWorkflowAccess(claims, workflowId) {
    if (!claims) return { allowed: false, status: 401, errorCode: 'AUTH_REQUIRED' }
    if (Array.isArray(claims.workflowIds)) {
      if (!workflowId || !claims.workflowIds.includes(workflowId)) {
        return { allowed: false, status: 403, errorCode: 'WORKFLOW_SCOPE_FORBIDDEN', workflowId }
      }
    }
    return { allowed: true }
  }
}

/**
 * Static Server-Boot Repository Resource Policy Allowlist (`repoId` -> frozen policy).
 * Frozen after server boot so remote HTTP MCP callers can NEVER supply raw host paths,
 * unauthorized isolation modes, or arbitrary dependency mounts! (S-P0-5)
 */
export class StaticRepoRegistry {
  #policies = new Map()
  #frozen = false

  constructor(entries = {}) {
    for (const [repoId, rootPathOrPolicy] of Object.entries(entries)) {
      this.register(repoId, rootPathOrPolicy)
    }
  }

  register(repoId, rootPathOrPolicy) {
    if (this.#frozen) {
      throw Object.assign(new Error('REPO_REGISTRY_FROZEN'), { code: 'REPO_REGISTRY_FROZEN' })
    }
    const id = String(repoId ?? '').trim()
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(id)) {
      throw Object.assign(new Error(`INVALID_REPO_ID: ${repoId}`), { code: 'INVALID_REPO_ID' })
    }
    const isObj = rootPathOrPolicy && typeof rootPathOrPolicy === 'object'
    const rawRoot = isObj ? rootPathOrPolicy.rootPath : rootPathOrPolicy
    const real = fs.realpathSync(rawRoot)
    if (!fs.statSync(real).isDirectory()) {
      throw Object.assign(new Error(`REPO_PATH_NOT_DIRECTORY: ${rawRoot}`), { code: 'REPO_PATH_NOT_DIRECTORY' })
    }
    const allowDirectRemote = Boolean(isObj && rootPathOrPolicy.allowDirectRemote)
    const allowedIsolationModes = Object.freeze(
      isObj && Array.isArray(rootPathOrPolicy.allowedIsolationModes)
        ? [...rootPathOrPolicy.allowedIsolationModes]
        : (allowDirectRemote
            ? [...DEFAULT_ALLOWED_ISOLATION_MODES, 'direct-remote']
            : [...DEFAULT_ALLOWED_ISOLATION_MODES]),
    )
    const allowedRoMountDeps = Object.freeze(
      isObj && Array.isArray(rootPathOrPolicy.allowedRoMountDeps)
        ? rootPathOrPolicy.allowedRoMountDeps.map(d => String(d).replace(/^\/+|\/+$/g, '')).filter(d => d && !d.includes('..') && !d.includes('\0'))
        : [...DEFAULT_ALLOWED_RO_MOUNT_DEPS],
    )
    const exportTargetRoot = isObj && rootPathOrPolicy.exportTargetRoot
      ? fs.realpathSync(rootPathOrPolicy.exportTargetRoot)
      : real

    this.#policies.set(id, Object.freeze({
      repoId: id,
      rootPath: real,
      exportTargetRoot,
      allowDirectRemote,
      allowedIsolationModes,
      allowedRoMountDeps,
    }))
    return this
  }

  freeze() {
    this.#frozen = true
    return this
  }

  resolvePolicy(repoId) {
    const id = String(repoId ?? '').trim()
    const policy = this.#policies.get(id)
    if (!policy) {
      throw Object.assign(new Error(`REPO_ID_NOT_REGISTERED: ${id}`), { code: 'REPO_ID_NOT_REGISTERED' })
    }
    return policy
  }

  resolve(repoId) {
    return this.resolvePolicy(repoId).rootPath
  }

  listPublicIds() {
    // Expose ONLY opaque repoIds — NEVER leak real host paths!
    return [...this.#policies.keys()].sort()
  }
}
