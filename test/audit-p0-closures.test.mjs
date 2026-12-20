// SPDX-License-Identifier: GPL-3.0-only
// Regression & Verification Suite Closing Every P0 + Key P1 Finding from Dual Read-Only Audits
// (Usability U-P0-2..U-P0-8 + Security S-P0-1..S-P0-6 + P1-1..P1-10 + P2-1..P2-4).

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { MProtoWorkflowCoordinator } from '../src/protocol/handoff-coordinator.mjs'
import { MProtoMcpServer } from '../src/mcp/server.mjs'
import { MProtoControlApiServer, DEPLOYMENT_MODE } from '../src/bridge/control-api.mjs'
import { CapabilityTokenAuthority, StaticRepoRegistry, TOKEN_SCOPE } from '../src/security/capability-auth.mjs'
import { EntityAttestationRegistry } from '../src/protocol/entity-attestation.mjs'
import { createThreeLayerContract, validateNonWeakeningRebaseline } from 'unitflow-core'
import { detectBwrap } from '../src/sandbox/os-confinement.mjs'

function makeRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-p0-repo-'))
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'test'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'src/math.mjs'), 'export function add(a, b) { return a - b }\n')
  fs.writeFileSync(path.join(dir, 'test/math.test.mjs'), [
    "import test from 'node:test'",
    "import assert from 'node:assert/strict'",
    "import { add } from '../src/math.mjs'",
    "test('add works', () => { assert.equal(add(2, 3), 5) })",
    '',
  ].join('\n'))
  return dir
}

function rawHttp({ host = '127.0.0.1', port, method = 'GET', reqPath = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path: reqPath, headers }, res => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json = null
        try { json = JSON.parse(text) } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json })
      })
    })
    req.on('error', reject)
    if (body !== null) req.write(body)
    req.end()
  })
}

test('U-P0-2 & U-P0-3: Malformed submit preserves active lease; post-test edit invalidates stale test receipt', async () => {
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-p0-sb1-'))
  const hasBwrap = detectBwrap().available
  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir, requireOsSandbox: hasBwrap, strictSandboxFileOps: hasBwrap })
  try {
    const started = coord.startWorkflow({
      workflowId: 'wf_p0_23',
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b)',
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2,3) returns 5' }],
      activationMode: 'sparse',
    })
    const claim = coord.claimRole({
      workflowId: 'wf_p0_23',
      handoffId: started.nextOffers[0].handoffId,
      entityId: 'exec_1',
    })
    assert.equal(claim.claimed, true)

    // U-P0-2: Submit malformed deliverable (missing summary) -> MUST fail BEFORE sealing & keep lease ACTIVE!
    const badSubmit = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_23',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      submissionId: 'sub_bad_1',
      result: { outcome: 'PASS' }, // missing non-empty summary
    })
    assert.equal(badSubmit.accepted, false)
    assert.equal(badSubmit.recoverable, true)
    assert.equal(badSubmit.errorCode, 'DELIVERABLE_VALIDATION_FAILED')

    // Lease MUST still be usable to edit + run tests!
    const editOk = await coord.executeSandboxTool({
      workflowId: 'wf_p0_23',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_edit',
      args: { filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' },
    })
    assert.equal(editOk.ok, true)

    const testPass = await coord.executeSandboxTool({
      workflowId: 'wf_p0_23',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_bash',
      args: { command: 'node --test test/math.test.mjs' },
    })
    assert.equal(testPass.ok, true)

    // U-P0-3: Now silently break src/math.mjs AFTER the passing test WITHOUT re-running tests!
    const breakEdit = await coord.executeSandboxTool({
      workflowId: 'wf_p0_23',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_edit',
      args: { filePath: 'src/math.mjs', oldString: 'return a + b', newString: 'return a * 999' },
    })
    assert.equal(breakEdit.ok, true)

    const goodSubmit = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_23',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      submissionId: 'sub_good_1',
      result: {
        outcome: 'PASS',
        summary: 'Edited src/math.mjs (but broke it after test)',
        criteriaClaims: [{ criterion: 'add works', result: 'unverified after edit', requirementId: 'req_add', status: 'LIMITED', testCallIds: [] }],
      },
    })
    assert.equal(goodSubmit.accepted, true, `Unexpected reject: ${JSON.stringify(goodSubmit)}`)
    assert.ok(goodSubmit.mechanicalSummary.staleReceiptsExcluded >= 1, 'Stale pre-edit receipt must be excluded')
    assert.equal(goodSubmit.mechanicalSummary.repoNativeTestsPassed, 0, 'Zero fresh tests passed on current broken candidate')
    assert.equal(goodSubmit.candidateAdmission, undefined, 'Unverified post-edit candidate must NOT be admitted to S_best')
    assert.equal(coord.workflows.get('wf_p0_23').candidatePool.bestCandidate, null)
  } finally {
    coord.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('U-P0-4: Audited FAIL disqualifies broken candidate from S_best and prevents false VERIFIED delivery', async () => {
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-p0-sb4-'))
  const secret = 'p0-4-attestation-secret-key'
  const signer = new EntityAttestationRegistry({ attestationSecret: secret })
  const hasBwrap = detectBwrap().available
  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir, attestationSecret: secret, requireOsSandbox: hasBwrap, strictSandboxFileOps: hasBwrap })
  try {
    const started = coord.startWorkflow({
      workflowId: 'wf_p0_4',
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b)',
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2,3) returns 5' }],
      activationMode: 'sparse',
      requiresIndependentAudit: true,
    })
    const execClaim = coord.claimRole({
      workflowId: 'wf_p0_4',
      handoffId: started.nextOffers[0].handoffId,
      entityId: 'exec_p4',
      signedAttestation: signer.signAttestation({ principalId: 'exec_p4', sessionId: 's_exec', distinctDomain: true, modelRoute: 'm-exec' }),
    })
    await coord.executeSandboxTool({
      workflowId: 'wf_p0_4',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      toolName: 'unitflow_edit',
      args: { filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' },
    })
    const t4 = await coord.executeSandboxTool({
      workflowId: 'wf_p0_4',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      toolName: 'unitflow_bash',
      args: { command: 'node --test test/math.test.mjs' },
    })
    const execSub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_4',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      submissionId: 'sub_exec_p4',
      result: {
        outcome: 'PASS',
        summary: 'Fixed add',
        criteriaClaims: [{ criterion: 'add works', result: 'pass', requirementId: 'req_add', status: 'VERIFIED', testCallIds: [t4.callId] }],
      },
    })
    assert.equal(execSub.accepted, true, `Unexpected reject: ${JSON.stringify(execSub)}`)
    assert.equal(execSub.nextRole.role, 'result_check')

    // Independent auditor discovers hidden defect and submits FAIL!
    const auditClaim = coord.claimRole({
      workflowId: 'wf_p0_4',
      handoffId: execSub.nextRole.handoffId,
      entityId: 'audit_p4',
      signedAttestation: signer.signAttestation({ principalId: 'audit_p4', sessionId: 's_audit', distinctDomain: true, modelRoute: 'm-audit' }),
    })
    const auditSub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_4',
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      submissionId: 'sub_audit_fail',
      result: {
        verdict: 'FAIL',
        reason: 'Confirmed critical edge-case defect on overflow input',
        issues: [{ reqId: 'req_add', summary: 'Confirmed defect', severity: 'critical' }],
      },
    })
    assert.equal(auditSub.accepted, true)
    assert.equal(auditSub.terminalGate.canDeliver, false, 'Disqualified candidate MUST NOT deliver!')
    assert.equal(auditSub.terminalGate.terminalState, 'FAILED')
    assert.equal(coord.workflows.get('wf_p0_4').candidatePool.bestCandidate, null, 'Defective candidate must be removed from S_best')
  } finally {
    coord.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('U-P0-5 & U-P0-7 & U-P0-8 (F7): Reviewer RETURN 2nd pass succeeds, contract rebaseline re-offers role, direct-remote lock & F7 hash spoofing blocked', async () => {
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-p0-sb5-'))
  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir })
  try {
    // U-P0-8 (F7): Spoofed old textSha256 with mutated text MUST be rejected!
    const c1 = createThreeLayerContract({
      immutableRequirements: [{ reqId: 'r1', text: 'Original strict contract requirement', mandatory: true }],
    })
    const spoofed = {
      ...c1,
      contractRev: 2,
      immutableRequirements: [
        { ...c1.immutableRequirements[0], text: 'Weakened silently mutated requirement!' }, // keeps old textSha256!
      ],
    }
    const checkF7 = validateNonWeakeningRebaseline(c1, spoofed)
    assert.equal(checkF7.valid, false)
    assert.ok(checkF7.violations.some(v => v.code === 'REBASELINE_REQUIREMENT_TEXT_MUTATED'))

    // U-P0-5a: Classic preplanning -> reviewer RETURN -> 2nd preplanning -> 2nd reviewer APPROVE (no sealed runId collision!)
    const started = coord.startWorkflow({
      workflowId: 'wf_p0_5',
      sourceRepoDir: repoDir,
      objective: 'Complex multi-step plan',
      activationMode: 'classic',
      requiresExplicitPlanning: true,
    })
    assert.equal(started.nextOffers[0].role, 'preplanning')
    const p1 = coord.claimRole({ workflowId: 'wf_p0_5', handoffId: started.nextOffers[0].handoffId, entityId: 'planner' })
    const p1Sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_5',
      leaseId: p1.lease.leaseId,
      generation: p1.lease.generation,
      submissionId: 'sub_p1',
      result: { plan: 'Draft 1' },
    })
    assert.equal(p1Sub.nextRole.role, 'reviewer')
    const rev1Id = p1Sub.nextRole.runId

    const r1 = coord.claimRole({ workflowId: 'wf_p0_5', handoffId: p1Sub.nextRole.handoffId, entityId: 'reviewer' })
    const r1Sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_5',
      leaseId: r1.lease.leaseId,
      generation: r1.lease.generation,
      submissionId: 'sub_r1',
      result: { verdict: 'RETURN', reason: 'Add edge-case tests' },
    })
    assert.equal(r1Sub.nextRole.role, 'preplanning')

    const p2 = coord.claimRole({ workflowId: 'wf_p0_5', handoffId: r1Sub.nextRole.handoffId, entityId: 'planner' })
    const p2Sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_5',
      leaseId: p2.lease.leaseId,
      generation: p2.lease.generation,
      submissionId: 'sub_p2',
      result: { plan: 'Draft 2 with edge-case tests' },
    })
    assert.equal(p2Sub.nextRole.role, 'reviewer')
    assert.notEqual(p2Sub.nextRole.runId, rev1Id, 'Second reviewer must get a distinct runId!')

    const r2 = coord.claimRole({ workflowId: 'wf_p0_5', handoffId: p2Sub.nextRole.handoffId, entityId: 'reviewer' })
    const r2Sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_p0_5',
      leaseId: r2.lease.leaseId,
      generation: r2.lease.generation,
      submissionId: 'sub_r2',
      result: { verdict: 'APPROVE', reason: 'Draft 2 looks complete' },
    })
    assert.equal(r2Sub.accepted, true)
    assert.equal(r2Sub.nextRole.role, 'unit_router')

    // U-P0-5b: Contract rebaseline revokes pending lease AND automatically re-offers replacement role!
    const wf = coord.workflows.get('wf_p0_5')
    const revOut = wf.contractHub.applyUserGuidanceUpdate({ note: 'Also handle negative ints', additionalRequirement: { reqId: 'req_neg', text: 'Handle negative ints' } })
    assert.equal(revOut.committed, true)
    const afterRebaselineRoles = coord.listAvailableRoles('wf_p0_5')
    assert.equal(afterRebaselineRoles.length, 1, 'Workflow must NEVER be stranded with zero available roles after rebaseline!')
    assert.equal(afterRebaselineRoles[0].contractRev, 2)

    // U-P0-7: direct-remote without explicit remoteHostIsolated=true reports strongIsolationAttested=false & blocks concurrent workflow!
    const dr1 = coord.startWorkflow({
      workflowId: 'wf_dr_1',
      sourceRepoDir: repoDir,
      objective: 'Remote direct 1',
      isolationMode: 'direct-remote',
    })
    assert.equal(dr1.strongIsolationAttested, false)
    assert.equal(dr1.isolationAttestation.storageIsolationVerified, false)
    assert.equal(dr1.isolationAttestation.externalHostIsolationDeclared, false)
    assert.throws(() => coord.startWorkflow({
      workflowId: 'wf_dr_2',
      sourceRepoDir: repoDir,
      objective: 'Concurrent direct 2',
      isolationMode: 'direct-remote',
    }), err => err.code === 'DIRECT_REMOTE_REPO_LOCKED')
  } finally {
    coord.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('S-P0-1..S-P0-5 & P1-1/P1-3/P1-5/P2-1: Strict mode fail-closed, confined manifest/export/FIFO denial, lease sub ownership, repo policy, persistent jti revocation, Streamable HTTP 2025-06-18 & SSE eviction', async () => {
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-p0-sec-'))
  const revDbPath = path.join(sandboxBaseDir, 'revocations.sqlite')
  const signingSecret = 'super-long-production-grade-signing-secret-2026-v4!'
  const registry = new StaticRepoRegistry({
    'strict-app': {
      rootPath: repoDir,
      allowDirectRemote: false,
      allowedIsolationModes: ['auto', 'private-precopy'],
      allowedRoMountDeps: ['node_modules'],
    },
  }).freeze()

  // S-P0-1: remote-http-strict MUST fail closed if ANY security invariant is missing!
  const incompleteMcp = new MProtoMcpServer({
    sandboxBaseDir,
    remoteStrictMode: false, // missing!
    requireOsSandbox: false, // missing!
    strictSandboxFileOps: false, // missing!
    repoRegistry: null, // missing!
  })
  const auth1 = new CapabilityTokenAuthority({ signingSecret, strictSecret: true, revocationDbPath: revDbPath })
  const incompleteApi = new MProtoControlApiServer({
    coordinator: incompleteMcp.coordinator,
    configManager: incompleteMcp.coordinator.configManager,
    mcpServer: incompleteMcp,
    tokenAuthority: auth1,
    deploymentMode: DEPLOYMENT_MODE.REMOTE_HTTP_STRICT,
    host: '127.0.0.1',
    port: 0,
  })
  await assert.rejects(() => incompleteApi.start(), err => err.code === 'REMOTE_STRICT_SECURITY_INCOMPLETE')
  await incompleteApi.stop()

  const noAuthApi = new MProtoControlApiServer({
    coordinator: incompleteMcp.coordinator,
    configManager: incompleteMcp.coordinator.configManager,
    mcpServer: incompleteMcp,
    tokenAuthority: null,
    deploymentMode: DEPLOYMENT_MODE.REMOTE_HTTP_STRICT,
    host: '127.0.0.1',
    port: 0,
  })
  await assert.rejects(() => noAuthApi.start(), err => err.code === 'REMOTE_STRICT_AUTH_REQUIRED')
  incompleteMcp.coordinator.closeAll()

  // Start fully compliant remote-http-strict server
  const mcpServer = new MProtoMcpServer({
    sandboxBaseDir,
    remoteStrictMode: true,
    requireOsSandbox: true,
    strictSandboxFileOps: true,
    repoRegistry: registry,
  })
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    tokenAuthority: auth1,
    deploymentMode: DEPLOYMENT_MODE.REMOTE_HTTP_STRICT,
    host: '127.0.0.1',
    port: 0,
  })
  const bound = await api.start()

  try {
    const adminTok = auth1.issueToken({ scope: TOKEN_SCOPE.ADMIN, sub: 'admin-ops' })
    const agentA = auth1.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'agent-alice', workflowIds: ['wf_sec_1'] })
    const agentB = auth1.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'agent-mallory', workflowIds: ['wf_sec_1'] })
    const uiTok = auth1.issueToken({ scope: TOKEN_SCOPE.UI_READONLY, sub: 'ui-viewer' })

    // P1-1: GET /mcp returns 405 Method Not Allowed with Allow: POST, OPTIONS
    const getMcp = await rawHttp({ port: bound.port, method: 'GET', reqPath: '/mcp', headers: { host: `127.0.0.1:${bound.port}` } })
    assert.equal(getMcp.status, 405)
    assert.match(String(getMcp.headers.allow), /POST/)

    // P1-1: POST /mcp initialize negotiates 2025-06-18 & echoes MCP-Protocol-Version & sets resources.subscribe=false
    const initResp = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: {
        host: `127.0.0.1:${bound.port}`,
        'content-type': 'application/json',
        'mcp-protocol-version': '2025-06-18',
        authorization: `Bearer ${adminTok.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
    })
    assert.equal(initResp.status, 200)
    assert.equal(initResp.json.result.protocolVersion, '2025-06-18')
    assert.equal(initResp.headers['mcp-protocol-version'], '2025-06-18')
    assert.equal(initResp.json.result.capabilities.resources.subscribe, false)

    // P2-2: /v1/capabilities returns real boolean cow.supported (never undefined)
    const caps = await rawHttp({
      port: bound.port,
      method: 'GET',
      reqPath: '/v1/capabilities',
      headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${uiTok.token}` },
    })
    assert.equal(caps.status, 200)
    assert.equal(typeof caps.json.cow.supported, 'boolean')
    assert.equal(typeof caps.json.cow.recommendedIsolationMode, 'string')

    // S-P0-5: Repo policy blocks direct-remote AND unauthorized roMountDeps!
    const badDirect = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${adminTok.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'unitflow_start', arguments: { workflowId: 'wf_bad_dr', repoId: 'strict-app', objective: 'x', isolationMode: 'direct-remote' } },
      }),
    })
    assert.equal(badDirect.json.error.data.errorCode, 'DIRECT_REMOTE_FORBIDDEN_BY_REPO_POLICY')

    const badDep = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${adminTok.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'unitflow_start', arguments: { workflowId: 'wf_bad_dep', repoId: 'strict-app', objective: 'x', roMountDeps: ['.venv'] } },
      }),
    })
    assert.equal(badDep.json.error.data.errorCode, 'RO_MOUNT_DEP_FORBIDDEN_BY_REPO_POLICY')

    if (!detectBwrap().available) {
      // On non-Linux (macOS/Windows) without Linux bwrap, remote-http-strict with requireOsSandbox=true
      // MUST still stay fail-closed when attempting confined execution; skip Linux bwrap-only tail.
      return
    }

    // Start valid workflow under strict-app
    const started = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${adminTok.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'unitflow_start', arguments: { workflowId: 'wf_sec_1', repoId: 'strict-app', objective: 'Fix add', activationMode: 'sparse', requiresIndependentAudit: false } },
      }),
    })
    const hoId = started.json.result.structuredContent.nextOffers[0].handoffId

    // S-P0-4: Agent Alice claims role -> Agent Mallory (different sub) tries to hijack Alice's leaseId -> REJECTED!
    const aliceClaim = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentA.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'unitflow_claim', arguments: { workflowId: 'wf_sec_1', handoffId: hoId, entityId: 'alice' } },
      }),
    })
    const lease = aliceClaim.json.result.structuredContent.lease
    assert.equal(lease.principalSub, 'agent-alice')

    const malloryHijack = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentB.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'unitflow_bash', arguments: { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation, command: 'echo pwned' } },
      }),
    })
    assert.equal(malloryHijack.json.result.isError, true)
    assert.equal(malloryHijack.json.result.structuredContent.errorCode, 'LEASE_PRINCIPAL_MISMATCH')

    // Also prove Mallory gets LEASE_PRINCIPAL_MISMATCH on renew, release, and submit (full 4-verb S-P0-4 coverage!)
    for (const [opId, opName, opArgs] of [
      [601, 'unitflow_renew', { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation, ttlMs: 60000 }],
      [602, 'unitflow_release', { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation }],
      [603, 'unitflow_role_submit', { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation, submissionId: 'sub_hijack', result: { outcome: 'PASS', summary: 'hijack' } }],
    ]) {
      const mResp = await rawHttp({
        port: bound.port,
        method: 'POST',
        reqPath: '/mcp',
        headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentB.token}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: opId, method: 'tools/call', params: { name: opName, arguments: opArgs } }),
      })
      assert.equal(mResp.json.result.isError, true, `Mallory ${opName} must fail`)
      assert.equal(mResp.json.result.structuredContent.errorCode, 'LEASE_PRINCIPAL_MISMATCH', `Mallory ${opName} must fail with LEASE_PRINCIPAL_MISMATCH`)
    }

    // S-P0-2: Confined manifest + diff_preview + FIFO rejection inside bwrap-emptyroot-netns!
    const wf = mcpServer.coordinator.workflows.get('wf_sec_1')
    const man = await wf.workspace.currentManifestAsync()
    assert.equal(man.provenanceValid, true)
    if (detectBwrap().available) {
      assert.equal(man.executedInsideSandbox, true, 'Manifest must execute inside bwrap-emptyroot-netns')
    }

    // Create a FIFO inside workDir -> confined manifest MUST reject SPECIAL_FILE_DENIED without hanging!
    const fifoPath = path.join(wf.workspace.workDir, 'evil_pipe')
    const mk = spawnSync('mkfifo', [fifoPath])
    if (mk.status === 0) {
      const fifoMan = await wf.workspace.currentManifestAsync()
      assert.equal(fifoMan.provenanceValid, false)
      assert.match(String(fifoMan.errorMessage), /SPECIAL_FILE_DENIED/)
      fs.unlinkSync(fifoPath)
    }

    // Alice fixes src/math.mjs, tests, submits, and admin exports via S-P0-3 confined exporter!
    await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentA.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'unitflow_edit', arguments: { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation, filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' } },
      }),
    })
    const diffRes = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentA.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: { name: 'unitflow_workspace_diff', arguments: { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation } },
      }),
    })
    assert.equal(diffRes.json.result.structuredContent.ok, true)
    if (detectBwrap().available) {
      assert.equal(diffRes.json.result.structuredContent.executedInsideSandbox, true)
    }

    const aliceTest = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentA.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: { name: 'unitflow_bash', arguments: { workflowId: 'wf_sec_1', leaseId: lease.leaseId, generation: lease.generation, command: 'node --test test/math.test.mjs' } },
      }),
    })
    const aliceSub = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${agentA.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'unitflow_role_submit',
          arguments: {
            workflowId: 'wf_sec_1',
            leaseId: lease.leaseId,
            generation: lease.generation,
            submissionId: 'sub_s_1',
            result: {
              outcome: 'PASS',
              summary: 'Fixed add',
              criteriaClaims: [{ criterion: 'add works', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [aliceTest.json.result.structuredContent.callId] }],
            },
          },
        },
      }),
    })
    assert.equal(aliceSub.json.result.structuredContent.accepted, true, `Alice submit rejected: ${JSON.stringify(aliceSub.json)}`)
    const expResp = await rawHttp({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: `127.0.0.1:${bound.port}`, 'content-type': 'application/json', authorization: `Bearer ${adminTok.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'unitflow_export', arguments: { workflowId: 'wf_sec_1' } },
      }),
    })
    assert.equal(expResp.json.result.structuredContent.exported, true)
    if (detectBwrap().available) {
      assert.equal(expResp.json.result.structuredContent.executedInsideSandbox, true, 'Export MUST execute inside bwrap-emptyroot-netns!')
    }
    assert.match(fs.readFileSync(path.join(repoDir, 'src/math.mjs'), 'utf8'), /a \+ b/)

    // P2-1: Emit >35 events and verify ui-snapshot recentEvents returns the LATEST 30 (tail slice)!
    for (let i = 1; i <= 35; i++) {
      mcpServer.coordinator.eventBus.emit('test.ping', { workflowId: 'wf_sec_1', payload: { idx: i } })
    }
    const uiSnap = await rawHttp({
      port: bound.port,
      method: 'GET',
      reqPath: '/v1/workflows/wf_sec_1/ui',
      headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${uiTok.token}` },
    })
    const recent = uiSnap.json.recentEvents
    assert.equal(recent.length, 30)
    assert.equal(recent.at(-1).payload.idx, 35, 'recentEvents MUST return the latest 30 events (tail slice)!')

    // P1-5 & P1-3: Live SSE stream immediately disconnects on revokeJti(), AND revocation persists in SQLite across authority reload!
    let sseClosed = false
    await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: bound.port,
        method: 'GET',
        path: '/v1/events/stream',
        headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${uiTok.token}` },
      }, res => {
        assert.equal(res.statusCode, 200)
        res.once('data', () => {
          // Revoke the active UI token while SSE is open!
          auth1.revokeJti(uiTok.payload.jti)
        })
        res.on('end', () => {
          sseClosed = true
          resolve()
        })
      })
      req.on('error', reject)
      req.end()
    })
    assert.equal(sseClosed, true, 'SSE stream MUST disconnect immediately when its token jti is revoked!')

    // Reload a fresh CapabilityTokenAuthority from the same SQLite revocation DB!
    const auth2 = new CapabilityTokenAuthority({ signingSecret, strictSecret: true, revocationDbPath: revDbPath })
    try {
      const verAfterRestart = auth2.verifyToken(uiTok.token)
      assert.equal(verAfterRestart.valid, false)
      assert.equal(verAfterRestart.errorCode, 'TOKEN_REVOKED')
    } finally {
      auth2.close()
    }
  } finally {
    await api.stop()
    mcpServer.coordinator.closeAll()
    auth1.close()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})


test('v4.1 Re-Audit Closures: Post-edit cold restart (barrierGeneration>0), failed probe repo test counting, identical 2nd draft, budget reservation & fission hydration, disqualified digest re-admission block, F7 empty-text check, and exportTargetRoot policy', async () => {
  const repoDir = makeRepo()
  const exportDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v41-sbx-'))
  const registry = new StaticRepoRegistry({
    'app-with-export-root': {
      rootPath: repoDir,
      exportTargetRoot: exportDir,
      allowDirectRemote: false,
      allowedIsolationModes: ['auto', 'private-precopy'],
      allowedRoMountDeps: ['node_modules'],
    },
  }).freeze()

  // 1. F7 empty-text check even when stale textSha256 is preserved
  const c1 = createThreeLayerContract({ immutableRequirements: [{ reqId: 'r1', text: 'Must never be emptied', mandatory: true }] })
  const emptied = { ...c1, contractRev: 2, immutableRequirements: [{ ...c1.immutableRequirements[0], text: '   ' }] }
  const f7Empty = validateNonWeakeningRebaseline(c1, emptied)
  assert.equal(f7Empty.valid, false)
  assert.ok(f7Empty.violations.some(v => v.code === 'REBASELINE_REQUIREMENT_TEXT_MISSING'))

  const hasBwrap = detectBwrap().available
  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir, requireOsSandbox: hasBwrap, strictSandboxFileOps: hasBwrap, remoteStrictMode: hasBwrap, repoRegistry: registry })
  try {
    // 2. Identical 2nd preplanning draft gets monotonic draftSeq -> distinct reviewer runId (never availableRoles=[])
    const sIdent = coord.startWorkflow({
      workflowId: 'wf_v41_ident',
      repoId: 'app-with-export-root',
      objective: 'Test identical 2nd draft',
      activationMode: 'classic',
      requiresExplicitPlanning: true,
    })
    const p1 = coord.claimRole({ workflowId: 'wf_v41_ident', handoffId: sIdent.nextOffers[0].handoffId, entityId: 'planner' })
    const p1s = await coord.submitRoleDeliverable({
      workflowId: 'wf_v41_ident', leaseId: p1.lease.leaseId, generation: p1.lease.generation, submissionId: 'id_p1', result: { plan: 'EXACT SAME DRAFT' },
    })
    const r1 = coord.claimRole({ workflowId: 'wf_v41_ident', handoffId: p1s.nextRole.handoffId, entityId: 'reviewer' })
    const r1s = await coord.submitRoleDeliverable({
      workflowId: 'wf_v41_ident', leaseId: r1.lease.leaseId, generation: r1.lease.generation, submissionId: 'id_r1', result: { verdict: 'RETURN', reason: 'Retry' },
    })
    const p2 = coord.claimRole({ workflowId: 'wf_v41_ident', handoffId: r1s.nextRole.handoffId, entityId: 'planner' })
    const p2s = await coord.submitRoleDeliverable({
      workflowId: 'wf_v41_ident', leaseId: p2.lease.leaseId, generation: p2.lease.generation, submissionId: 'id_p2', result: { plan: 'EXACT SAME DRAFT' },
    })
    assert.notEqual(p2s.nextRole.runId, p1s.nextRole.runId)
    assert.equal(coord.listAvailableRoles('wf_v41_ident').length, 1)

    // 3. Post-edit cold restart (barrierGeneration > 0) + budget reservation + fission rebaseline & hydration + failed probe repo test counting + exportTargetRoot!
    const started = coord.startWorkflow({
      workflowId: 'wf_v41_main',
      repoId: 'app-with-export-root',
      objective: 'Fix add(a, b)',
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2,3) returns 5' }],
      activationMode: 'sparse',
      requiresIndependentAudit: false,
    })
    const claim = coord.claimRole({
      workflowId: 'wf_v41_main',
      handoffId: started.nextOffers[0].handoffId,
      entityId: 'exec_v41',
      reserveBudgetUsd: 0.4,
    })
    assert.equal(claim.claimed, true)
    assert.ok(claim.budgetReservationId)

    // Record fission observation & trigger O3 rebaseline positional call (contractRev=2, accRev=1)
    const wfBefore = coord.workflows.get('wf_v41_main')
    const obs1 = wfBefore.fission.controller.recordObservation({ iteration: 1, contractRev: 1, accRev: 1, requirementResults: { req_add: 'FAIL' }, subsystemByReq: { req_add: 'math' } })
    assert.equal(obs1.recorded, true)
    wfBefore.fission.onContractRebaseline(2, 1)
    const obs2 = wfBefore.fission.controller.recordObservation({ iteration: 1, contractRev: 2, accRev: 1, requirementResults: { req_add: 'FAIL' }, subsystemByReq: { req_add: 'math' } })
    assert.equal(obs2.recorded, true, 'Positional onContractRebaseline(2, 1) must update controller revision cleanly')

    // Mutate workspace so barrierGeneration advances from 0 -> 1!
    const editRes = await coord.executeSandboxTool({
      workflowId: 'wf_v41_main',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_edit',
      args: { filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a * b' }, // still buggy!
    })
    assert.equal(editRes.ok, true)
    assert.ok(wfBefore.workspace.barrier.generation >= 1)

    // Run unitflow_probe with FAILING repo test (exit 1 -> repo_native_test_failed_or_empty)!
    const failedProbe = await coord.executeSandboxTool({
      workflowId: 'wf_v41_main',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_probe',
      args: { command: 'node --test test/math.test.mjs' },
    })
    assert.equal(failedProbe.ok, false)
    assert.equal(failedProbe.structuredVerification.kind, 'repo_native_test_failed_or_empty')
    // Verify compiler strictly counts repo_native_test_failed_or_empty as repoNativeTestsFailed = 1!
    const { compileAdapterExecutionReport } = await import('../src/evidence/compiler.mjs')
    const failComp = compileAdapterExecutionReport({
      claim: { outcome: 'FAILED', summary: 'Failing probe test', criteriaClaims: [] },
      serverToolReceipts: [failedProbe],
      diffManifest: await wfBefore.workspace.currentDiffAsync(),
      targetCandidateDigest: (await wfBefore.workspace.currentManifestAsync()).treeDigest,
    })
    assert.equal(failComp.mechanicalSummary.repoNativeTestsFailed, 1, 'Failed probe repo test must be counted in repoNativeTestsFailed!')

    // Save state and trigger FULL COLD RESTART WITH barrierGeneration >= 1!
    const reopened = await coord.reopenWorkflowAsync({ workflowId: 'wf_v41_main', repoId: 'app-with-export-root' })
    assert.equal(reopened.recovered, true)
    const wfAfter = coord.workflows.get('wf_v41_main')
    assert.ok(wfAfter.workspace.barrier.generation >= 1, 'Post-edit cold restart must restore barrier.generation cleanly without TypeError!')
    assert.equal(wfAfter.budget.guard.reservedUsd(), 0.4, 'Active 0.40 USD budget reservation must survive cold restart!')
    assert.equal(wfAfter.fission.controller.contractRev, 2, 'Fission controller revision & ledger must survive cold restart!')
    assert.equal(wfAfter.fission.controller.ledger.length, 1)

    // Disqualified digest MUST refuse re-admission!
    const buggyDigest = (await wfAfter.workspace.currentManifestAsync()).treeDigest
    wfAfter.candidatePool.markCandidateDefective(buggyDigest, 'CONFIRMED_BUG')
    const reAdmit = wfAfter.candidatePool.store.recordCandidate({
      snapshot: { ok: true, provenanceValid: true, id: 'dup', integrityDigest: buggyDigest },
      provenanceValid: true,
      provenanceTier: 'REPO_NATIVE_TEST',
      verifiedUntaintedCount: 1,
      untaintedRepoTestsPassed: 1,
      untaintedRepoTestsFailed: 0,
    })
    assert.equal(reAdmit.admitted, false)
    assert.equal(reAdmit.reason, 'CANDIDATE_DIGEST_DISQUALIFIED_BY_DEFECT')

    // Now fix src/math.mjs properly, verify with node --test, submit, and verify export lands in exportTargetRoot (exportDir)!
    await coord.executeSandboxTool({
      workflowId: 'wf_v41_main',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_edit',
      args: { filePath: 'src/math.mjs', oldString: 'return a * b', newString: 'return a + b' },
    })
    const passTest = await coord.executeSandboxTool({
      workflowId: 'wf_v41_main',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      toolName: 'unitflow_bash',
      args: { command: 'node --test test/math.test.mjs' },
    })
    assert.equal(passTest.ok, true)

    const sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_v41_main',
      leaseId: claim.lease.leaseId,
      generation: claim.lease.generation,
      submissionId: 'sub_v41_fix',
      budgetReservationId: claim.budgetReservationId,
      actualCostUsd: 0.08,
      result: {
        outcome: 'PASS',
        summary: 'Fixed add(a, b) after post-edit cold restart',
        criteriaClaims: [{ criterion: 'add works', result: 'pass', requirementId: 'req_add', status: 'VERIFIED', testCallIds: [passTest.callId] }],
      },
    })
    assert.equal(sub.accepted, true)
    assert.equal(sub.budgetSettlement.settled, true, 'Settling restored reservation after cold restart must succeed!')
    assert.equal(sub.terminalGate.terminalState, 'VERIFIED')

    const exp = await coord.exportWorkflow({ workflowId: 'wf_v41_main', callerRole: 'controller' })
    assert.equal(exp.exported, true)
    assert.match(fs.readFileSync(path.join(exportDir, 'src/math.mjs'), 'utf8'), /a \+ b/, 'Export must target repoPolicy.exportTargetRoot!')
    assert.match(fs.readFileSync(path.join(repoDir, 'src/math.mjs'), 'utf8'), /a - b/, 'Source repoDir must stay untouched when exportTargetRoot points elsewhere!')
  } finally {
    coord.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(exportDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('v4.3 Sign-Off Closures: Core-unified revalidationCommand & rebaseline re-offer & strict unit_router pre-validation, EROFS symmetry, terminal direct-remote lock release, cold-start workspace inheritance, crash-after-SUBMITTED budget durability, disqualified direct finalizeDelivery & fission activeSplits hydration', async () => {
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v43-sbx-'))
  try {
    // 1. EROFS symmetry in compiler.mjs WITH real verifiedByServer=true AND non-EROFS negative control!
    const { compileAdapterExecutionReport } = await import('../src/evidence/compiler.mjs')
    const baseDiff = { provenanceValid: true, baselineDigest: 'dig_base', currentDigest: 'dig_same', changedFileCount: 1, added: [], modified: ['src/math.mjs'], deleted: [], files: [{ path: 'src/math.mjs', status: 'modified' }] }
    const erofsNativeReceipt = {
      callId: 'call_erofs_native',
      verifiedByServer: true,
      ok: false,
      exitCode: 1,
      stdout: '',
      stderr: 'Error: EROFS: read-only file system, open /workspace/.cache',
      structuredVerification: {
        kind: 'repo_native_test_failed_or_empty',
        provenance: 'UNVERIFIED',
        passed: false,
        candidateDigest: 'dig_same',
      },
    }
    const erofsAnchoredReceipt = {
      callId: 'call_erofs_anchored',
      verifiedByServer: true,
      ok: false,
      exitCode: 1,
      stdout: '',
      stderr: 'Error: EROFS: read-only file system',
      structuredVerification: {
        kind: 'repo_anchored_probe',
        provenance: 'REPO_ANCHORED_PROBE',
        anchored: true,
        passed: false,
        candidateDigest: 'dig_same',
      },
    }
    const erofsCompiled = compileAdapterExecutionReport({
      claim: { outcome: 'PASS', summary: 'EROFS probe excluded', criteriaClaims: [] },
      serverToolReceipts: [erofsNativeReceipt, erofsAnchoredReceipt],
      diffManifest: baseDiff,
      targetCandidateDigest: 'dig_same',
    })
    assert.equal(erofsCompiled.mechanicalSummary.repoNativeTestsFailed, 0, 'Verified EROFS native block must not count as repoNativeTestsFailed')
    assert.equal(erofsCompiled.mechanicalSummary.repoAnchoredProbesFailed, 0, 'Verified EROFS anchored block must not count as repoAnchoredProbesFailed')
    // Non-EROFS control: exact same receipts with normal assertion failure MUST count as 1 each!
    const realFailCompiled = compileAdapterExecutionReport({
      claim: { outcome: 'FAILED', summary: 'Real test failures', criteriaClaims: [] },
      serverToolReceipts: [
        { ...erofsNativeReceipt, callId: 'call_real_native', stderr: 'AssertionError: 1 !== 2' },
        { ...erofsAnchoredReceipt, callId: 'call_real_anchored', stderr: 'AssertionError: probe failed' },
      ],
      diffManifest: baseDiff,
      targetCandidateDigest: 'dig_same',
    })
    assert.equal(realFailCompiled.mechanicalSummary.repoNativeTestsFailed, 1, 'Non-EROFS native failure MUST count as 1')
    assert.equal(realFailCompiled.mechanicalSummary.repoAnchoredProbesFailed, 1, 'Non-EROFS anchored failure MUST count as 1')

    // 2. Direct finalizeDelivery MUST deliver VERIFIED for clean REPO_NATIVE_TEST digest AND refuse VERIFIED on a disqualified digest!
    const { CandidateSnapshotStore } = await import('unitflow-core/engine/runtime/candidate-snapshot-store.mjs')
    const snapStore = new CandidateSnapshotStore({ contractRev: 1, accRev: 1 })
    const cleanDirectGate = await snapStore.finalizeDelivery({
      provenanceValid: true,
      hasConfirmedDefect: false,
      provenanceTier: 'REPO_NATIVE_TEST',
      verificationRows: [{ requirementId: 'req_1', status: 'VERIFIED' }],
      untaintedRepoTestsPassed: 1,
      untaintedRepoTestsFailed: 0,
      currentCandidateDigest: 'dig_clean_direct',
    })
    assert.equal(cleanDirectGate.canDeliver, true, 'Clean REPO_NATIVE_TEST digest must deliver VERIFIED')
    assert.equal(cleanDirectGate.terminalState, 'VERIFIED')
    snapStore.markCandidateDefective('dig_bad_direct', 'CONFIRMED_DEFECT')
    const directGate = await snapStore.finalizeDelivery({
      provenanceValid: true,
      hasConfirmedDefect: false,
      provenanceTier: 'REPO_NATIVE_TEST',
      verificationRows: [{ requirementId: 'req_1', status: 'VERIFIED' }],
      untaintedRepoTestsPassed: 1,
      untaintedRepoTestsFailed: 0,
      currentCandidateDigest: 'dig_bad_direct',
    })
    assert.equal(directGate.canDeliver, false, 'Disqualified digest must never deliver via direct finalizeDelivery!')
    assert.equal(directGate.terminalState, 'FAILED')

    // 3. Fission subgraph persists non-default maxSplits=1 (controller.maxWorkflowSplits!), activeSplits & rebaselineBarrierActive across hydrateState!
    const { VersionedFissionCoordinator } = await import('../src/protocol/fission-subgraph.mjs')
    const fis1 = new VersionedFissionCoordinator({ maxSplits: 1, maxChildrenPerSplit: 3 })
    const sp1 = fis1.proposeSuccessorSubgraph({
      startedLeafId: 'leaf_root',
      frozenLeafFacts: { a: 1 },
      preSplitCandidateDigest: 'dig_pre_1',
      contractRev: 1,
      accRev: 1,
      childrenSpecs: [
        { unitId: 'c1', subsystem: 'a', allowedPaths: ['src/a.mjs'], reqIds: ['r1'] },
        { unitId: 'c2', subsystem: 'b', allowedPaths: ['src/b.mjs'], reqIds: ['r2'] },
      ],
    })
    assert.equal(sp1.created, true)
    fis1.controller.activeSplits.set('split_1', { splitId: 'split_1', children: ['c1', 'c2'] })
    fis1.controller.rebaselineBarrierActive = true
    const exportedFis = fis1.serializeState()
    const fis2 = new VersionedFissionCoordinator() // default maxSplits=2 before hydrate!
    fis2.hydrateState(exportedFis)
    assert.equal(fis2.maxSplits, 1)
    assert.equal(fis2.controller.maxWorkflowSplits, 1, 'Hydrate MUST restore controller.maxWorkflowSplits=1!')
    assert.equal(fis2.maxChildrenPerSplit, 3)
    assert.equal(fis2.controller.activeSplits.size, 1)
    assert.equal(fis2.controller.activeSplits.get('split_1').splitId, 'split_1')
    assert.equal(fis2.controller.rebaselineBarrierActive, true)
    const sp2AfterHydrate = fis2.proposeSuccessorSubgraph({
      startedLeafId: 'leaf_root_2',
      frozenLeafFacts: { a: 2 },
      preSplitCandidateDigest: 'dig_pre_2',
      contractRev: 1,
      accRev: 1,
      childrenSpecs: [
        { unitId: 'c3', subsystem: 'c', allowedPaths: ['src/c.mjs'], reqIds: ['r3'] },
        { unitId: 'c4', subsystem: 'd', allowedPaths: ['src/d.mjs'], reqIds: ['r4'] },
      ],
    })
    assert.equal(sp2AfterHydrate.created, false, 'Second split MUST be rejected after hydrating maxSplits=1!')
    assert.equal(sp2AfterHydrate.errorCode, 'FISSION_SPLIT_CAP_REACHED')

    // 3b. candidate-pool driver.revalidateCandidate MUST reject exitCode=0 when structuredVerification.passed === false!
    const { PrivateAuthoritativeWorkspace } = await import('../src/sandbox/private-workspace.mjs')
    const { PersistentCandidatePool } = await import('../src/sandbox/candidate-pool.mjs')
    const revalWs = new PrivateAuthoritativeWorkspace({ workflowId: 'wf_v43_reval_struct', sourceRepoDir: repoDir, sandboxBaseDir })
    revalWs.init()
    const revalPool = new PersistentCandidatePool({ workspace: revalWs, contractRev: 1, accRev: 1 })
    const revalManifest = await revalWs.currentManifestAsync()
    const revalFail = await revalPool.createDriver().revalidateCandidate({
      integrityDigest: revalManifest.treeDigest,
      revalidationCommand: 'node --test --help', // exits 0 (ok:true), but zero genuine test output -> structuredVerification.passed=false!
    })
    assert.equal(revalFail.ok, false, 'revalidateCandidate MUST reject exitCode=0 with structuredVerification.passed=false!')
    assert.equal(revalFail.code, 'CANDIDATE_REVALIDATION_TEST_FAILED')
    assert.equal(revalFail.exitCode, 0)

    // 4. Crash-after-SUBMITTED preserves settled budget ($0.20 spent, $0 reserved) across cold restart!
    const coordBudget = new MProtoWorkflowCoordinator({ sandboxBaseDir })
    const sb = coordBudget.startWorkflow({
      workflowId: 'wf_v43_budget',
      sourceRepoDir: repoDir,
      objective: 'Test crash-after-SUBMITTED budget durability',
      activationMode: 'sparse',
      requiresIndependentAudit: false,
      taskBudgetUsd: 1.0,
      finalRevalidationReserveUsd: 0.2,
    })
    const cb = coordBudget.claimRole({
      workflowId: 'wf_v43_budget',
      handoffId: sb.nextOffers[0].handoffId,
      entityId: 'exec_b',
      reserveBudgetUsd: 0.3,
    })
    await coordBudget.executeSandboxTool({
      workflowId: 'wf_v43_budget', leaseId: cb.lease.leaseId, generation: cb.lease.generation,
      toolName: 'unitflow_edit', args: { filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' },
    })
    const tb = await coordBudget.executeSandboxTool({
      workflowId: 'wf_v43_budget', leaseId: cb.lease.leaseId, generation: cb.lease.generation,
      toolName: 'unitflow_bash', args: { command: 'node --test test/math.test.mjs' },
    })
    const crashedSub = await coordBudget.submitRoleDeliverable({
      workflowId: 'wf_v43_budget',
      leaseId: cb.lease.leaseId,
      generation: cb.lease.generation,
      submissionId: 'sub_crash_budget',
      budgetReservationId: cb.budgetReservationId,
      actualCostUsd: 0.2,
      simulateCrashAfterSubmitBeforeCommit: true,
      result: {
        outcome: 'PASS',
        summary: 'Fixed add before simulated crash',
        criteriaClaims: [{ criterion: 'add works', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [tb.callId] }],
      },
    })
    assert.equal(crashedSub.simulatedCrashAfterSubmit, true)
    await coordBudget.reopenWorkflowAsync({ workflowId: 'wf_v43_budget', sourceRepoDir: repoDir })
    const wfBudgetAfter = coordBudget.workflows.get('wf_v43_budget')
    assert.equal(wfBudgetAfter.budget.guard.spentUsd, 0.2, 'Settled $0.20 spend MUST survive crash-after-SUBMITTED!')
    assert.equal(wfBudgetAfter.budget.guard.reservedUsd(), 0, 'Settled reservation MUST stay cleared after crash-after-SUBMITTED!')
    coordBudget.closeAll()

    // 5. Terminal direct-remote workflow cold reopen MUST NOT re-acquire directRemoteRepoLocks, AND unitflow_start cold recovery inherits isolationMode/roMountDeps!
    const coordDr = new MProtoWorkflowCoordinator({ sandboxBaseDir })
    const sDr = coordDr.startWorkflow({
      workflowId: 'wf_v43_dr_done',
      sourceRepoDir: repoDir,
      objective: 'Terminal direct-remote lock check',
      isolationMode: 'direct-remote',
      roMountDeps: ['node_modules'],
      activationMode: 'sparse',
      requiresIndependentAudit: false,
    })
    const cDr = coordDr.claimRole({ workflowId: 'wf_v43_dr_done', handoffId: sDr.nextOffers[0].handoffId, entityId: 'dr_exec' })
    const tDr = await coordDr.executeSandboxTool({
      workflowId: 'wf_v43_dr_done', leaseId: cDr.lease.leaseId, generation: cDr.lease.generation,
      toolName: 'unitflow_bash', args: { command: 'node --test test/math.test.mjs' },
    })
    await coordDr.submitRoleDeliverable({
      workflowId: 'wf_v43_dr_done', leaseId: cDr.lease.leaseId, generation: cDr.lease.generation, submissionId: 'sub_dr_1',
      result: { outcome: 'FAILED', summary: 'Done terminal', criteriaClaims: [{ criterion: 'x', result: 'fail', requirementId: 'req_primary', status: 'FAILED', testCallIds: [tDr.callId] }] },
    })
    assert.equal(coordDr.workflows.get('wf_v43_dr_done').phase, 'TERMINATED_NO_DELIVERY')
    // In-process repeated startWorkflow on ALREADY-LOADED terminal direct-remote workflow MUST NOT re-lock repo!
    const inProcRepeat = coordDr.startWorkflow({ workflowId: 'wf_v43_dr_done', sourceRepoDir: repoDir, objective: 'In-proc inspect terminal', isolationMode: 'direct-remote' })
    assert.equal(inProcRepeat.phase, 'TERMINATED_NO_DELIVERY')
    assert.equal(coordDr.directRemoteRepoLocks.has(fs.realpathSync(repoDir)), false, 'In-process repeated startWorkflow on terminal workflow must NOT re-lock directRemoteRepoLocks!')
    coordDr.closeAll()
    // Reopen via cold startWorkflow (without passing isolationMode/roMountDeps!) -> inherits persisted direct-remote & roMountDeps, AND does NOT lock repo!
    const coldReopened = coordDr.startWorkflow({ workflowId: 'wf_v43_dr_done', sourceRepoDir: repoDir, objective: 'Inspect terminal' })
    assert.equal(coldReopened.recovered, true)
    assert.equal(coldReopened.isolationMode, 'direct-remote', 'Cold startWorkflow must inherit persisted isolationMode!')
    assert.deepEqual(coordDr.workflows.get('wf_v43_dr_done').workspace.roMountDeps, ['node_modules'], 'Cold startWorkflow must inherit persisted roMountDeps!')
    // A brand new direct-remote workflow on the SAME repo MUST succeed (not blocked by terminal wf_v43_dr_done)!
    const sDr2 = coordDr.startWorkflow({
      workflowId: 'wf_v43_dr_new',
      sourceRepoDir: repoDir,
      objective: 'Second direct-remote after first is terminal',
      isolationMode: 'direct-remote',
    })
    assert.equal(sDr2.isolationMode, 'direct-remote')
    coordDr.closeAll()

    // 5b. MCP unitflow_start awaits async recovery and surfaces recoveryError cleanly when crash-after-SUBMITTED consumption fails!
    const errServer = new MProtoMcpServer({ sandboxBaseDir })
    const errCall = async (id, name, args) => {
      const r = await errServer.handleMessage({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })
      assert.ok(!r.error, `Unexpected RPC error on ${name}: ${JSON.stringify(r.error)}`)
      return r.result.structuredContent
    }
    const es1 = await errCall(100, 'unitflow_start', { workflowId: 'wf_v43_rec_err', sourceRepoDir: repoDir, objective: 'Test async recoveryError surfacing', activationMode: 'sparse', requiresIndependentAudit: false })
    const ec1 = await errCall(101, 'unitflow_claim', { workflowId: 'wf_v43_rec_err', handoffId: es1.nextOffers[0].handoffId, entityId: 'err_exec' })
    await errCall(102, 'unitflow_edit', { workflowId: 'wf_v43_rec_err', leaseId: ec1.lease.leaseId, generation: ec1.lease.generation, filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' })
    const eb1 = await errCall(103, 'unitflow_bash', { workflowId: 'wf_v43_rec_err', leaseId: ec1.lease.leaseId, generation: ec1.lease.generation, command: 'node --test test/math.test.mjs' })
    const crashSub = await errServer.coordinator.submitRoleDeliverable({
      workflowId: 'wf_v43_rec_err',
      leaseId: ec1.lease.leaseId,
      generation: ec1.lease.generation,
      submissionId: 'sub_rec_err',
      simulateCrashAfterSubmitBeforeCommit: true,
      result: { outcome: 'PASS', summary: 'Fixed before crash', criteriaClaims: [{ criterion: 'add', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [eb1.callId] }] },
    })
    assert.equal(crashSub.simulatedCrashAfterSubmit, true)
    // Corrupt the staged submission's proof field in SQLite so async recovery throws cleanly during consumption!
    const errWf = errServer.coordinator.workflows.get('wf_v43_rec_err')
    errWf.store.db.prepare("UPDATE submissions SET response_json = ? WHERE submission_id = 'sub_rec_err'")
      .run(JSON.stringify({ accepted: true, staged: true, stagedDeliverable: { canonicalResult: null, proof: null, serverTools: null }, leaseMeta: null }))
    errServer.coordinator.closeAll()
    const errStartRecovered = await errCall(104, 'unitflow_start', { workflowId: 'wf_v43_rec_err', sourceRepoDir: repoDir, objective: 'Recover corrupted staged submit' })
    assert.equal(errStartRecovered.recovered, true)
    assert.equal(typeof errStartRecovered.recoveryError, 'string', 'unitflow_start MUST await recovery and surface recoveryError!')
    assert.ok(errStartRecovered.recoveryError.length > 0)
    errServer.coordinator.closeAll()

    // 6. Core-unified strict unit_router pre-validation (no lease burn on missing reason / ESCALATE) + Core-unified unitflow_revise_contract re-offers non-STALE handoff + Core-unified revalidationCommand populated!
    const coreServer = new MProtoMcpServer({ sandboxBaseDir })
    const callTool = async (id, name, args) => {
      const r = await coreServer.handleMessage({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })
      assert.ok(!r.error, `Unexpected RPC error on ${name}: ${JSON.stringify(r.error)}`)
      return r.result.structuredContent
    }
    const coreStart = await callTool(1, 'unitflow_start', {
      workflowId: 'wf_v43_core',
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/math.mjs',
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2,3) returns 5' }],
      engineMode: 'core-unified',
    })
    // Rebaseline while preplanning is OFFERED -> old handoff becomes STALE, driver.advance() MUST re-offer it as OFFERED (NOT stuck with availableRoles=[])!
    const wfCore = coreServer.coordinator.workflows.get('wf_v43_core')
    const nextContract = {
      ...wfCore.contractHub.current,
      contractRev: 2,
      revisableHypotheses: [{ id: 'h1', text: 'Use integer addition' }],
    }
    const revCore = await callTool(2, 'unitflow_revise_contract', {
      workflowId: 'wf_v43_core',
      nextContract,
      reason: 'Add hypothesis',
    })
    assert.equal(revCore.committed, true)
    assert.equal(revCore.nextOffers.length, 1, 'Core-unified contract rebaseline MUST re-offer an active OFFERED role (never availableRoles=[])!')
    assert.equal(revCore.nextOffers[0].state, 'OFFERED')
    assert.equal(revCore.nextOffers[0].contractRev, 2)

    // Claim preplanning, submit invalid shallow/empty-array payloads first (MUST be rejected by Core proposalSchema WITHOUT burning lease!), then valid proposal!
    const pClaim = await callTool(3, 'unitflow_claim', { workflowId: 'wf_v43_core', handoffId: revCore.nextOffers[0].handoffId, entityId: 'p1' })
    const badPre = await callTool(4, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'bad_pre', result: { plan: 'missing taskGraph' },
    })
    assert.equal(badPre.accepted, false)
    assert.equal(badPre.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    const badPreArray = await callTool(401, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'bad_pre_arr',
      result: { planningReport: {}, taskGraph: [], contextGraph: {} },
    })
    assert.equal(badPreArray.accepted, false, 'Empty-object / array taskGraph MUST fail proposalSchema BEFORE burning lease!')
    assert.equal(badPreArray.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    assert.equal(badPreArray.recoverable, true)
    // Also reject valid proposalSchema missing planningReport or planningReport.verification (checkPlanningAcceptance) WITHOUT burning lease!
    const validProposal = {
      planningReport: {
        understanding: 'Fix add', assumptions: [], design: 'Return a + b', acceptanceStrategy: 'node --test',
        verification: { version: 1, requirements: [{ id: 'req_add', origin: 'USER', statement: 'add(2,3) returns 5', source: 'User', verification: 'node --test test/math.test.mjs', required: true }], deliveryRequired: false },
      },
      taskGraph: { title: 'Fix add', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 3 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix add' }], edges: [] },
      contextGraph: {
        nodes: [{ key: 'f1', content: 'src/math.mjs returns a - b', parents: [] }],
        bindings: [{ task: 'root', instruction: 'Fix add', baseline: { conditions: ['sandbox'], objective: 'Fix add', executionCriteria: ['Edit'], acceptanceCriteria: ['node --test passes'], facts: ['f1'] }, contexts: ['f1'], inheritReports: [], tools: ['unitflow_edit', 'unitflow_bash'], completion: { kind: 'report' } }],
      },
    }
    const { planningReport: _omitPr, ...noPlanningReport } = validProposal
    const badNoPr = await callTool(402, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'bad_no_pr', result: noPlanningReport,
    })
    assert.equal(badNoPr.accepted, false, 'Missing planningReport MUST fail checkPlanningAcceptance BEFORE burning lease!')
    assert.equal(badNoPr.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    const { verification: _omitVer, ...prWithoutVer } = validProposal.planningReport
    const badNoVer = await callTool(403, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'bad_no_ver',
      result: { ...validProposal, planningReport: prWithoutVer },
    })
    assert.equal(badNoVer.accepted, false, 'Missing planningReport.verification MUST fail checkPlanningAcceptance BEFORE burning lease!')
    assert.equal(badNoVer.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    const validPre = await callTool(5, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'good_pre',
      result: validProposal,
    })
    assert.equal(validPre.accepted, true)
    const rClaim = await callTool(6, 'unitflow_claim', { workflowId: 'wf_v43_core', handoffId: validPre.nextOffers[0].handoffId, entityId: 'r1' })
    const rSub = await callTool(7, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: rClaim.lease.leaseId, generation: rClaim.lease.generation, submissionId: 'r_ok',
      result: { verdict: 'APPROVE', reason: 'Looks solid' },
    })
    assert.equal(rSub.nextOffers[0].role, 'unit_router')

    // unit_router: reject ESCALATE and missing reason WITHOUT burning lease, then accept EXECUTE + reason!
    const uClaim = await callTool(8, 'unitflow_claim', { workflowId: 'wf_v43_core', handoffId: rSub.nextOffers[0].handoffId, entityId: 'u1' })
    const badEsc = await callTool(9, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: uClaim.lease.leaseId, generation: uClaim.lease.generation, submissionId: 'u_bad_esc',
      result: { action: 'ESCALATE', reason: 'not allowed in Core' },
    })
    assert.equal(badEsc.accepted, false)
    assert.equal(badEsc.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    const badReason = await callTool(10, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: uClaim.lease.leaseId, generation: uClaim.lease.generation, submissionId: 'u_bad_reason',
      result: { action: 'EXECUTE' },
    })
    assert.equal(badReason.accepted, false)
    assert.equal(badReason.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    const goodRoute = await callTool(11, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: uClaim.lease.leaseId, generation: uClaim.lease.generation, submissionId: 'u_ok',
      result: { action: 'EXECUTE', reason: 'Single focused unit' },
    })
    assert.equal(goodRoute.accepted, true)
    assert.equal(goodRoute.nextOffers[0].role, 'executor')

    // Complete executor + result_check -> verify bestCandidate.revalidationCommand is ACTUALLY populated from ev.args.command!
    const eClaim = await callTool(12, 'unitflow_claim', { workflowId: 'wf_v43_core', handoffId: goodRoute.nextOffers[0].handoffId, entityId: 'e1' })
    await callTool(13, 'unitflow_edit', { workflowId: 'wf_v43_core', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation, filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' })
    const eBash = await callTool(14, 'unitflow_bash', { workflowId: 'wf_v43_core', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation, command: 'node --test test/math.test.mjs' })
    assert.equal(eBash.ok, true)
    const qLine = eBash.stdout.split('\n').find(l => l.includes('pass') || l.includes('ok')) || 'pass 1'
    const eSub = await callTool(15, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation, submissionId: 'e_ok',
      result: {
        outcome: 'PASS', summary: 'Fixed add', artifacts: [],
        executionReport: {
          workHistory: ['Fixed add'], results: [{ criterion: 'node --test passes', result: qLine, artifactRefs: [], testIds: ['t1'] }], directories: [],
          tests: [{ id: 't1', criterion: 'node --test passes', status: 'PASS', expected: '0 failures', observed: qLine, callId: eBash.callId, quote: qLine }],
          limitations: [], verification: [{ requirementId: 'req_add', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'test/math.test.mjs', environment: 'sandbox', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    assert.equal(eSub.nextOffers[0].role, 'result_check')
    const aClaim = await callTool(16, 'unitflow_claim', { workflowId: 'wf_v43_core', handoffId: eSub.nextOffers[0].handoffId, entityId: 'a1' })
    await callTool(17, 'unitflow_probe', { workflowId: 'wf_v43_core', leaseId: aClaim.lease.leaseId, generation: aClaim.lease.generation, command: 'node --test test/math.test.mjs' })
    const aSub = await callTool(18, 'unitflow_role_submit', {
      workflowId: 'wf_v43_core', leaseId: aClaim.lease.leaseId, generation: aClaim.lease.generation, submissionId: 'a_ok',
      result: { verdict: 'ACCEPT', reason: 'Verified independently', issues: [] },
    })
    assert.equal(aSub.coreStatus.corePhase, 'COMPLETE')
    assert.equal(
      coreServer.coordinator.workflows.get('wf_v43_core').candidatePool.bestCandidate.snapshot.revalidationCommand,
      'node --test test/math.test.mjs',
      'Core-unified candidate admission MUST preserve real ev.args.command as snapshot.revalidationCommand!',
    )
    // In-process repeated unitflow_start on ALREADY-COMPLETE core-unified workflow MUST rebuild driver cleanly (NEVER throw database is not open)!
    const repeatCoreStart = await callTool(19, 'unitflow_start', {
      workflowId: 'wf_v43_core',
      sourceRepoDir: repoDir,
      objective: 'Repeat start on completed core-unified workflow',
      engineMode: 'core-unified',
    })
    assert.equal(repeatCoreStart.recovered, true)
    assert.equal(repeatCoreStart.coreStatus.corePhase, 'COMPLETE')
    coreServer.coordinator.closeAll()

    // 7. Field Fix #1: Mixed test command (new tainted test + unmodified baseline repo test) earns REPO_NATIVE_TEST while pure tainted self-test stays EXECUTOR_SELF_TEST!
    const { classifyProbeProvenance } = await import('../src/evidence/provenance.mjs')
    const baseMan = { files: [{ path: 'src/math.mjs' }, { path: 'test/math.test.mjs' }] }
    const diffMan = { changedFiles: [{ path: 'src/math.mjs', status: 'M' }, { path: 'test/new_extra.test.mjs', status: 'A' }] }
    const pureSelf = classifyProbeProvenance({
      command: 'node --test test/new_extra.test.mjs',
      baselineManifest: baseMan,
      diffManifest: diffMan,
      exitCode: 0,
      stdout: 'ℹ pass 2\n',
    })
    assert.equal(pureSelf.tier, 'EXECUTOR_SELF_TEST', 'Pure newly-added test must stay EXECUTOR_SELF_TEST')
    const mixedNative = classifyProbeProvenance({
      command: 'node --test test/new_extra.test.mjs test/math.test.mjs',
      baselineManifest: baseMan,
      diffManifest: diffMan,
      exitCode: 0,
      stdout: 'ℹ pass 3\n',
    })
    assert.equal(mixedNative.tier, 'REPO_NATIVE_TEST', 'Mixed command running unmodified baseline repo test must earn REPO_NATIVE_TEST')
    assert.equal(mixedNative.mixedWithSelfTests, true)

    // 8. Field Fix #2: Superseded inline probeScript failure in result_check followed by passing REPO_ANCHORED_PROBE on SAME digest succeeds (while un-superseded fails closed)!
    const supCoord = new MProtoWorkflowCoordinator({ sandboxBaseDir })
    const sSup = supCoord.startWorkflow({
      workflowId: 'wf_v46_superseded_probe',
      sourceRepoDir: repoDir,
      objective: 'Test superseded inline probeScript recovery',
      activationMode: 'sparse',
      requiresIndependentAudit: true,
    })
    const cSup = supCoord.claimRole({ workflowId: 'wf_v46_superseded_probe', handoffId: sSup.nextOffers[0].handoffId, entityId: 'exec_sup' })
    await supCoord.executeSandboxTool({
      workflowId: 'wf_v46_superseded_probe', leaseId: cSup.lease.leaseId, generation: cSup.lease.generation,
      toolName: 'unitflow_edit', args: { filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' },
    })
    const bSup = await supCoord.executeSandboxTool({
      workflowId: 'wf_v46_superseded_probe', leaseId: cSup.lease.leaseId, generation: cSup.lease.generation,
      toolName: 'unitflow_bash', args: { command: 'node --test test/math.test.mjs' },
    })
    const eSup = await supCoord.submitRoleDeliverable({
      workflowId: 'wf_v46_superseded_probe', leaseId: cSup.lease.leaseId, generation: cSup.lease.generation, submissionId: 'sub_sup_exec',
      result: { outcome: 'PASS', summary: 'Fixed', criteriaClaims: [{ criterion: 'add', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [bSup.callId] }] },
    })
    assert.equal(eSup.nextRole.role, 'result_check')
    const aSup = supCoord.claimRole({ workflowId: 'wf_v46_superseded_probe', handoffId: eSup.nextRole.handoffId, entityId: 'aud_sup' })
    // Auditor inline probe #1: script typo -> fails!
    const badInline = await supCoord.executeSandboxTool({
      workflowId: 'wf_v46_superseded_probe', leaseId: aSup.lease.leaseId, generation: aSup.lease.generation,
      toolName: 'unitflow_probe', args: { interpreter: 'node', probeScript: "import './src/math.mjs'; import './test/math.test.mjs'; throw new Error('auditor_script_typo')" },
    })
    assert.equal(badInline.ok, false)
    // Auditor inline probe #2: fixed inline script on SAME candidateDigest -> passes!
    const goodInline = await supCoord.executeSandboxTool({
      workflowId: 'wf_v46_superseded_probe', leaseId: aSup.lease.leaseId, generation: aSup.lease.generation,
      toolName: 'unitflow_probe', args: { interpreter: 'node', probeScript: "import { add } from './src/math.mjs'; import './test/math.test.mjs'; if (add(2,3) !== 5) process.exit(1); console.log('ok 1')" },
    })
    assert.equal(goodInline.ok, true)
    assert.equal(goodInline.structuredVerification.provenance, 'REPO_ANCHORED_PROBE')
    const aSubSup = await supCoord.submitRoleDeliverable({
      workflowId: 'wf_v46_superseded_probe', leaseId: aSup.lease.leaseId, generation: aSup.lease.generation, submissionId: 'sub_sup_aud',
      result: { verdict: 'ACCEPT', reason: 'Verified after fixing probe script typo', issues: [] },
    })
    assert.equal(aSubSup.accepted, true)
    assert.equal(aSubSup.terminalGate.terminalState, 'VERIFIED', 'Superseded exploratory inline probeScript typo must NOT poison VERIFIED delivery!')
    supCoord.closeAll()
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('V47-1: Configurable sandbox tree limits (maxTreeBytes/maxTreeFiles/maxTreeDepth) enforced consistently across config, baseline, confined manifest, and export', async () => {
  const { computeFullTreeManifest, DEFAULT_MAX_TREE_BYTES, DEFAULT_MAX_TREE_FILES, DEFAULT_MAX_TREE_DEPTH } = await import('../src/sandbox/snapshot.mjs')
  const { runConfinedFileOp } = await import('../src/sandbox/confined-file-ops.mjs')
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v47-limits-sbx-'))
  try {
    // 1. Add a 1.5 MiB blob file + ignored .pytest_cache/.cache directories to verify consistent limit & ignore behavior
    fs.writeFileSync(path.join(repoDir, 'blob.bin'), Buffer.alloc(1536 * 1024, 0x41))
    fs.mkdirSync(path.join(repoDir, '.pytest_cache', 'v'), { recursive: true })
    fs.writeFileSync(path.join(repoDir, '.pytest_cache', 'v', 'cache.bin'), Buffer.alloc(2 * 1024 * 1024, 0x42))
    fs.mkdirSync(path.join(repoDir, '.cache'), { recursive: true })
    fs.writeFileSync(path.join(repoDir, '.cache', 'tmp.bin'), Buffer.alloc(2 * 1024 * 1024, 0x43))

    const server = new MProtoMcpServer({ sandboxBaseDir, strictSandboxFileOps: true })
    const callTool = async (id, name, args) => {
      const r = await server.handleMessage({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })
      assert.ok(!r.error, `Unexpected RPC error on ${name}: ${JSON.stringify(r.error)}`)
      return r.result.structuredContent
    }

    // 2. Verify raised defaults (2 GiB / 100k files / depth 48)
    const cfg0 = await callTool(1, 'unitflow_config_get', {})
    assert.equal(cfg0.maxTreeBytes, DEFAULT_MAX_TREE_BYTES)
    assert.equal(cfg0.maxTreeBytes, 2 * 1024 * 1024 * 1024)
    assert.equal(cfg0.maxTreeFiles, DEFAULT_MAX_TREE_FILES)
    assert.equal(cfg0.maxTreeFiles, 100000)
    assert.equal(cfg0.maxTreeDepth, DEFAULT_MAX_TREE_DEPTH)
    assert.equal(cfg0.maxTreeDepth, 48)

    // 3. Reject out-of-range limits and non-admin callers
    const badRange = await callTool(2, 'unitflow_config_patch', {
      callerRole: 'controller',
      patch: { maxTreeBytes: 128 },
    })
    assert.equal(badRange.updated, false)
    assert.equal(badRange.errorCode, 'CONFIG_VALUE_OUT_OF_RANGE')

    const nonAdmin = await callTool(3, 'unitflow_config_patch', {
      callerRole: 'executor',
      patch: { maxTreeBytes: 4 * 1024 * 1024 },
    })
    assert.equal(nonAdmin.updated, false)
    assert.equal(nonAdmin.errorCode, 'CONFIG_ADMIN_ONLY')

    // 4. Patch tight 1 MiB limit -> BOTH host baseline manifest AND confined manifest reject the 1.5 MiB repo identically!
    const tightPatch = await callTool(4, 'unitflow_config_patch', {
      callerRole: 'controller',
      patch: { maxTreeBytes: 1024 * 1024, maxTreeFiles: 500, maxTreeDepth: 16 },
    })
    assert.equal(tightPatch.updated, true)
    assert.equal(tightPatch.config.maxTreeBytes, 1024 * 1024)

    const hostTight = computeFullTreeManifest(repoDir, { maxTreeBytes: 1024 * 1024 })
    assert.equal(hostTight.provenanceValid, false)
    assert.match(hostTight.errorMessage, /TREE_BYTE_LIMIT_EXCEEDED: 1048576/)

    const confinedTight = await runConfinedFileOp({
      workspaceRoot: repoDir,
      op: 'manifest',
      limits: { maxTreeBytes: 1024 * 1024 },
    })
    assert.equal(confinedTight.provenanceValid, false)
    assert.match(confinedTight.errorMessage, /TREE_BYTE_LIMIT_EXCEEDED: 1048576/)

    const tightStartResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'unitflow_start', arguments: { workflowId: 'wf_v47_tight', sourceRepoDir: repoDir, objective: 'Should fail fast on baseline limit' } },
    })
    assert.ok(tightStartResp.error || tightStartResp.result?.isError, 'unitflow_start MUST fail fast when repo exceeds configured maxTreeBytes')

    // 5. Raise limit to 4 MiB -> .pytest_cache (2 MiB) & .cache (2 MiB) are ignored, so 1.5 MiB repo starts & scans cleanly!
    const okPatch = await callTool(6, 'unitflow_config_patch', {
      callerRole: 'controller',
      patch: { maxTreeBytes: 4 * 1024 * 1024, maxTreeFiles: 2000, maxTreeDepth: 32 },
    })
    assert.equal(okPatch.updated, true)

    const started = await callTool(7, 'unitflow_start', {
      workflowId: 'wf_v47_ok',
      sourceRepoDir: repoDir,
      objective: 'Verify configurable limits pass cleanly',
      activationMode: 'sparse',
      requiresIndependentAudit: false,
    })
    assert.deepEqual(started.treeLimits, { maxTreeBytes: 4 * 1024 * 1024, maxTreeFiles: 2000, maxTreeDepth: 32 })
    const wf = server.coordinator.workflows.get('wf_v47_ok')
    const curManifest = await wf.workspace.currentManifestAsync()
    assert.equal(curManifest.provenanceValid, true)
    assert.equal(curManifest.treeDigest, wf.workspace.baselineManifest.treeDigest)
    assert.ok(!curManifest.files.some(f => f.path.startsWith('.pytest_cache/') || f.path.startsWith('.cache/')))
    server.coordinator.closeAll()
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('V48-1: Path-prefixed/directory/wildcard runners, ephemeral /tmp probe & non-test invocation superseding (never real assertion failures), and pre-seal recoverable result_check(ACCEPT) gate', async () => {
  const {
    classifyProbeProvenance,
    aggregateDigestReceipts,
    hasRealTestFailureOutput,
    PROVENANCE_TIER,
  } = await import('../src/evidence/provenance.mjs')

  // 1. 246-class: path-prefixed runner (`../../node_modules/.bin/jest`) + `cd` directory scope with mixed unmodified & modified suites -> REPO_NATIVE_TEST, while single modified test stays EXECUTOR_SELF_TEST!
  const base246 = {
    files: [
      { path: 'packages/components/containers/contacts/email/ContactEmailSettingsModal.test.tsx' },
      { path: 'packages/components/containers/contacts/edit/ContactEditModal.test.tsx' },
      { path: 'packages/components/containers/contacts/import/ContactImportModal.test.tsx' },
      { path: 'packages/shared/lib/contacts/vcard.ts' },
    ],
  }
  const diff246 = {
    changedFiles: [
      { path: 'packages/components/containers/contacts/email/ContactEmailSettingsModal.test.tsx', status: 'M' },
      { path: 'packages/shared/lib/contacts/vcard.ts', status: 'M' },
    ],
  }
  const dirJest = classifyProbeProvenance({
    command: 'cd packages/components && ../../node_modules/.bin/jest containers/contacts/ --runInBand --ci --coverage=false --cacheDirectory=/tmp/jest_cache',
    baselineManifest: base246,
    diffManifest: diff246,
    exitCode: 0,
    stderr: 'PASS containers/contacts/edit/ContactEditModal.test.tsx\nTest Suites: 2 passed, 2 total\nTests: 14 passed, 14 total\n',
  })
  assert.equal(dirJest.tier, PROVENANCE_TIER.REPO_NATIVE_TEST)
  assert.equal(dirJest.passed, true)
  assert.equal(dirJest.mixedWithSelfTests, true)

  const singleTaintedJest = classifyProbeProvenance({
    command: 'cd packages/components && ../../node_modules/.bin/jest containers/contacts/email/ContactEmailSettingsModal.test.tsx --runInBand',
    baselineManifest: base246,
    diffManifest: diff246,
    exitCode: 0,
    stderr: 'PASS containers/contacts/email/ContactEmailSettingsModal.test.tsx\nTests: 5 passed, 5 total\n',
  })
  assert.equal(singleTaintedJest.tier, PROVENANCE_TIER.EXECUTOR_SELF_TEST)

  // 2. 221-class: `go test ./... && ... && sha256sum models/packages_test.go` (segment-scoped taint!) -> REPO_NATIVE_TEST!
  const base221 = {
    files: [
      { path: 'models/packages.go' },
      { path: 'models/packages_test.go' },
      { path: 'cache/cache_test.go' },
      { path: 'util/util_test.go' },
    ],
  }
  const diff221 = {
    changedFiles: [
      { path: 'models/packages.go', status: 'M' },
      { path: 'models/packages_test.go', status: 'M' },
    ],
  }
  const goWildcard = classifyProbeProvenance({
    command: 'GOCACHE=/var/tmp/go-build go test ./... && sha256sum models/packages.go models/packages_test.go',
    baselineManifest: base221,
    diffManifest: diff221,
    exitCode: 0,
    stdout: 'ok  \tgithub.com/future-architect/vuls/cache\t0.009s\nok  \tgithub.com/future-architect/vuls/util\t0.003s\n',
  })
  assert.equal(goWildcard.tier, PROVENANCE_TIER.REPO_NATIVE_TEST)
  assert.equal(goWildcard.passed, true)

  // 3. 196-class & 221-class superseding rules:
  //    (a) Failed ephemeral /tmp probe script superseded by later passing untainted verification -> totalFailed === 0
  //    (b) Non-test-assertion compound error (`go: build output "scanner" already exists`) superseded by later passing `go test` -> totalFailed === 0
  //    (c) Real test assertion failure (`--- FAIL: TestFoo`) is NEVER superseded on the same candidateDigest -> totalFailed === 1!
  const ephFail = classifyProbeProvenance({
    command: "mkdir -p /tmp/audit_probe && cat <<'EOF' > /tmp/audit_probe/audit.test.tsx\nimport x from '/workspace/bad';\nEOF\ncd applications/mail && npx jest /tmp/audit_probe/audit.test.tsx",
    baselineManifest: base246,
    diffManifest: diff246,
    exitCode: 1,
    stderr: "Cannot find module '/workspace/bad'",
  })
  assert.equal(ephFail.kind, 'ephemeral_probe_script')
  assert.equal(ephFail.ephemeralTmpScript, true)
  assert.equal(ephFail.passed, false)

  const dig = 'deadbeef1234'
  assert.equal(hasRealTestFailureOutput('ok\tvuls/util\t0.01s\n', 'go: build output "scanner" already exists and is a directory\n'), false)
  assert.equal(hasRealTestFailureOutput('--- FAIL: TestKernel (0.01s)\nFAIL\tvuls/scanner\t0.10s\n', ''), true)

  const supersededAgg = aggregateDigestReceipts([
    {
      callId: 'c1', handoffId: 'h_aud', verifiedByServer: true,
      stdout: '', stderr: "Cannot find module '/workspace/bad'",
      structuredVerification: { kind: 'ephemeral_probe_script', provenance: 'UNVERIFIED', ephemeralTmpScript: true, runner: 'jest', passed: false, candidateDigest: dig },
    },
    {
      callId: 'c2', handoffId: 'h_aud', verifiedByServer: true,
      stdout: 'ok  \tvuls/util\t0.003s\n', stderr: 'go: build output "scanner" already exists and is a directory\n',
      structuredVerification: { kind: 'repo_native_test_failed_or_empty', provenance: 'UNVERIFIED', runner: 'go test', passed: false, candidateDigest: dig },
    },
    {
      callId: 'c3', handoffId: 'h_aud', verifiedByServer: true,
      stdout: 'ok  \tvuls/util\t0.003s\n', stderr: '',
      structuredVerification: { kind: 'repo_native_test', provenance: 'REPO_NATIVE_TEST', runner: 'go test', passed: true, candidateDigest: dig },
    },
  ], { candidateDigest: dig })
  assert.equal(supersededAgg.nativePassed, 1)
  assert.equal(supersededAgg.totalFailed, 0, 'Ephemeral /tmp typo and non-test-assertion build error MUST be superseded by later passing same-runner REPO_NATIVE_TEST!')

  const realFailAgg = aggregateDigestReceipts([
    {
      callId: 'c_real_fail', handoffId: 'h_aud', verifiedByServer: true,
      stdout: '--- FAIL: TestKernel (0.01s)\nFAIL\tvuls/scanner\t0.10s\n', stderr: '',
      structuredVerification: { kind: 'repo_native_test_failed_or_empty', provenance: 'UNVERIFIED', runner: 'go test', passed: false, candidateDigest: dig },
    },
    {
      callId: 'c_later_pass', handoffId: 'h_aud', verifiedByServer: true,
      stdout: 'ok  \tvuls/util\t0.003s\n', stderr: '',
      structuredVerification: { kind: 'repo_native_test', provenance: 'REPO_NATIVE_TEST', runner: 'go test', passed: true, candidateDigest: dig },
    },
  ], { candidateDigest: dig })
  assert.equal(realFailAgg.totalFailed, 1, 'Genuine test assertion failure MUST NEVER be superseded on the same candidateDigest!')
  assert.deepEqual(realFailAgg.failingCallIds, ['c_real_fail'])

  // 4. Live core-unified pre-seal recoverable gate on result_check(ACCEPT):
  //    Attempting ACCEPT with zero untainted receipts on final candidateDigest MUST reject with
  //    DELIVERABLE_VALIDATION_FAILED (recoverable: true) while preserving active lease, allowing
  //    the auditor to run an unmodified repo test and re-submit ACCEPT cleanly!
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v48-core-sbx-'))
  const server = new MProtoMcpServer({ sandboxBaseDir, strictSandboxFileOps: detectBwrap().available })
  try {
    const callTool = async (id, name, args) => {
      const r = await server.handleMessage({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })
      assert.ok(!r.error, `Unexpected RPC error on ${name}: ${JSON.stringify(r.error)}`)
      return r.result.structuredContent
    }
    const st = await callTool(1, 'unitflow_start', {
      workflowId: 'wf_v48_preseal',
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b)',
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2,3) returns 5' }],
      engineMode: 'core-unified',
    })
    const pClaim = await callTool(2, 'unitflow_claim', { workflowId: 'wf_v48_preseal', handoffId: st.nextOffers[0].handoffId, entityId: 'p1' })
    const pSub = await callTool(3, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: pClaim.lease.leaseId, generation: pClaim.lease.generation, submissionId: 'p_ok',
      result: {
        planningReport: {
          understanding: 'Fix add', assumptions: [], design: 'Return a + b', acceptanceStrategy: 'node --test',
          verification: { version: 1, requirements: [{ id: 'req_add', origin: 'USER', statement: 'add(2,3) returns 5', source: 'User', verification: 'node --test test/math.test.mjs', required: true }], deliveryRequired: false },
        },
        taskGraph: { title: 'Fix add', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 3 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix add' }], edges: [] },
        contextGraph: {
          nodes: [{ key: 'f1', content: 'src/math.mjs returns a - b', parents: [] }],
          bindings: [{ task: 'root', instruction: 'Fix add', baseline: { conditions: ['sandbox'], objective: 'Fix add', executionCriteria: ['Edit'], acceptanceCriteria: ['node --test passes'], facts: ['f1'] }, contexts: ['f1'], inheritReports: [], tools: ['unitflow_edit', 'unitflow_bash'], completion: { kind: 'report' } }],
        },
      },
    })
    const rClaim = await callTool(4, 'unitflow_claim', { workflowId: 'wf_v48_preseal', handoffId: pSub.nextOffers[0].handoffId, entityId: 'r1' })
    const rSub = await callTool(5, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: rClaim.lease.leaseId, generation: rClaim.lease.generation, submissionId: 'r_ok',
      result: { verdict: 'APPROVE', reason: 'Plan covers req_add' },
    })
    const uClaim = await callTool(6, 'unitflow_claim', { workflowId: 'wf_v48_preseal', handoffId: rSub.nextOffers[0].handoffId, entityId: 'u1' })
    const uSub = await callTool(7, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: uClaim.lease.leaseId, generation: uClaim.lease.generation, submissionId: 'u_ok',
      result: { action: 'EXECUTE', reason: 'Single-leaf fix' },
    })
    const eClaim = await callTool(8, 'unitflow_claim', { workflowId: 'wf_v48_preseal', handoffId: uSub.nextOffers[0].handoffId, entityId: 'e1' })
    await callTool(9, 'unitflow_edit', { workflowId: 'wf_v48_preseal', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation, filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' })
    // Executor writes & runs ONLY a new tainted self-test (no unmodified baseline repo test yet!)
    await callTool(10, 'unitflow_write', {
      workflowId: 'wf_v48_preseal', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation,
      filePath: 'test/self_only.test.mjs',
      content: "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { add } from '../src/math.mjs'\ntest('self', () => { assert.equal(add(2,3), 5) })\n",
    })
    const selfBash = await callTool(11, 'unitflow_bash', {
      workflowId: 'wf_v48_preseal', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation,
      command: 'node --test test/self_only.test.mjs',
    })
    assert.equal(selfBash.structuredVerification.provenance, 'EXECUTOR_SELF_TEST')
    const qLine = selfBash.stdout.split('\n').find(l => l.includes('pass') || l.includes('ok')) || 'pass 1'
    const eSub = await callTool(12, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: eClaim.lease.leaseId, generation: eClaim.lease.generation, submissionId: 'e_ok',
      result: {
        outcome: 'PASS', summary: 'Fixed add', artifacts: [],
        executionReport: {
          workHistory: ['Fixed add'], results: [{ criterion: 'add works', result: qLine, artifactRefs: [], testIds: ['t1'] }], directories: [],
          tests: [{ id: 't1', criterion: 'add works', status: 'PASS', expected: 'pass', observed: qLine, callId: selfBash.callId, quote: qLine }],
          limitations: [], verification: [{ requirementId: 'req_add', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'test/self_only.test.mjs', environment: 'sandbox', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    assert.equal(eSub.nextOffers[0].role, 'result_check')

    // Auditor tries ACCEPT before running any unmodified baseline test -> MUST be recoverably rejected WITHOUT burning lease!
    const aClaim = await callTool(13, 'unitflow_claim', { workflowId: 'wf_v48_preseal', handoffId: eSub.nextOffers[0].handoffId, entityId: 'a1' })
    const prematureAccept = await callTool(14, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: aClaim.lease.leaseId, generation: aClaim.lease.generation, submissionId: 'a_premature',
      result: { verdict: 'ACCEPT', reason: 'Looks good without unmodified test', issues: [] },
    })
    assert.equal(prematureAccept.accepted, false)
    assert.equal(prematureAccept.recoverable, true)
    assert.equal(prematureAccept.errorCode, 'DELIVERABLE_VALIDATION_FAILED')
    assert.match(prematureAccept.reason, /UNRESOLVED\/ALL_LIMITED/)

    // Using the SAME preserved lease, auditor runs unmodified baseline repo test and re-submits ACCEPT -> VERIFIED!
    const realProbe = await callTool(15, 'unitflow_probe', {
      workflowId: 'wf_v48_preseal', leaseId: aClaim.lease.leaseId, generation: aClaim.lease.generation,
      command: 'node --test test/math.test.mjs',
    })
    assert.equal(realProbe.ok, true)
    assert.equal(realProbe.structuredVerification.provenance, 'REPO_NATIVE_TEST')
    const recoveredAccept = await callTool(16, 'unitflow_role_submit', {
      workflowId: 'wf_v48_preseal', leaseId: aClaim.lease.leaseId, generation: aClaim.lease.generation, submissionId: 'a_recovered',
      result: { verdict: 'ACCEPT', reason: 'Verified via unmodified repo test after recoverable pre-seal guidance', issues: [] },
    })
    assert.equal(recoveredAccept.accepted, true)
    assert.equal(recoveredAccept.coreStatus.corePhase, 'COMPLETE')
    const finalSt = await callTool(17, 'unitflow_status', { workflowId: 'wf_v48_preseal' })
    assert.equal(finalSt.phase, 'COMPLETE')
    assert.equal(finalSt.terminalGate.terminalState, 'VERIFIED')
  } finally {
    try { server.coordinator.closeAll() } catch {}
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('V48-2: Safe sandbox GC (unitflow_cleanup), roToolchainPaths bwrap allowlist & remote-strict lock, and self-contained 0.4.8 plugin launcher', async () => {
  const { validateRoToolchainPath } = await import('../src/sandbox/os-confinement.mjs')
  const repoDir = makeRepo()
  const sandboxBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v48-gc-sbx-'))
  const tcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v48-toolchain-'))
  const foreignDir = path.join(sandboxBaseDir, 'not_a_unitflow_dir')
  const escapeLink = path.join(sandboxBaseDir, 'symlink_escape_wf')
  try {
    // 1. roToolchainPaths validation: reject system/root/home/sensitive dotdirs, allow clean dedicated toolchain dir!
    assert.equal(validateRoToolchainPath('/').valid, false)
    assert.equal(validateRoToolchainPath('/etc').valid, false)
    assert.equal(validateRoToolchainPath(os.homedir()).valid, false)
    assert.equal(validateRoToolchainPath(path.join(os.homedir(), '.ssh')).valid, false)
    assert.equal(validateRoToolchainPath(path.join(os.homedir(), '.gemini')).valid, false)
    assert.equal(validateRoToolchainPath('relative/bin').valid, false)

    fs.mkdirSync(path.join(tcDir, 'bin'), { recursive: true })
    const customBin = path.join(tcDir, 'bin', 'uf-mock-toolchain')
    fs.writeFileSync(customBin, '#!/bin/sh\necho "TOOLCHAIN_V48_OK"\n', { mode: 0o755 })
    if (process.platform === 'win32') {
      fs.writeFileSync(path.join(tcDir, 'bin', 'uf-mock-toolchain.cmd'), '@echo TOOLCHAIN_V48_OK\r\n')
    }
    assert.equal(validateRoToolchainPath(tcDir).valid, true)

    // Remote strict mode MUST hard-lock roToolchainPaths to []!
    const strictServer = new MProtoMcpServer({
      sandboxBaseDir,
      remoteStrictMode: true,
      requireOsSandbox: true,
      strictSandboxFileOps: true,
      initialConfig: { roToolchainPaths: [tcDir] },
    })
    assert.deepEqual(strictServer.coordinator.configManager.config.roToolchainPaths, [], 'remoteStrictMode MUST ignore initial roToolchainPaths')
    const lockedPatch = strictServer.coordinator.configManager.patchConfig(
      { roToolchainPaths: [tcDir] },
      { callerRole: 'controller' },
    )
    assert.equal(lockedPatch.updated, false)
    assert.equal(lockedPatch.errorCode, 'CONFIG_REMOTE_STRICT_LOCKED')
    strictServer.coordinator.closeAll()

    // 2. Local mode: patch roToolchainPaths -> bwrap-emptyroot-netns exposes ONLY that dir read-only on PATH (writes fail with EROFS, /home stays empty!)
    const server = new MProtoMcpServer({
      sandboxBaseDir,
      requireOsSandbox: detectBwrap().available,
      strictSandboxFileOps: detectBwrap().available,
    })
    const callTool = async (id, name, args, authCtx = null) => {
      const r = await server.handleMessage({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }, authCtx)
      assert.ok(!r.error, `Unexpected RPC error on ${name}: ${JSON.stringify(r.error)}`)
      return r.result.structuredContent
    }

    const tcPatch = await callTool(1, 'unitflow_config_patch', {
      callerRole: 'controller',
      patch: { roToolchainPaths: [tcDir], maxRetainedSandboxes: 1, autoPruneTerminalSandboxes: false },
    })
    assert.equal(tcPatch.updated, true)
    assert.deepEqual(tcPatch.config.roToolchainPaths, [fs.realpathSync(tcDir)])

    // Start an ACTIVE workflow and verify: (a) custom toolchain runs read-only inside bwrap; (b) unitflow_cleanup refuses active workflow!
    const sActive = await callTool(2, 'unitflow_start', {
      workflowId: 'wf_v48_active',
      sourceRepoDir: repoDir,
      objective: 'Test toolchain mount and active GC guard',
      activationMode: 'sparse',
      requiresIndependentAudit: false,
    })
    const cActive = await callTool(3, 'unitflow_claim', { workflowId: 'wf_v48_active', handoffId: sActive.nextOffers[0].handoffId, entityId: 'e_act' })
    const tcRun = await callTool(4, 'unitflow_bash', {
      workflowId: 'wf_v48_active',
      leaseId: cActive.lease.leaseId,
      generation: cActive.lease.generation,
      command: process.platform === 'win32'
        ? 'uf-mock-toolchain'
        : `uf-mock-toolchain && (touch "${tcDir}/bin/evil" 2>&1 || echo "RO_BLOCKED")`,
    })
    assert.match(tcRun.stdout, /TOOLCHAIN_V48_OK/)
    if (detectBwrap().available) {
      assert.match(tcRun.stdout, /RO_BLOCKED|Read-only file system/i)
      assert.equal(fs.existsSync(path.join(tcDir, 'bin', 'evil')), false, 'roToolchainPaths MUST be mounted strictly read-only!')
    }

    // Refuse cleanup on ACTIVE workflow AND refuse non-admin caller!
    const nonAdminClean = await callTool(5, 'unitflow_cleanup', { callerRole: 'executor', workflowId: 'wf_v48_active' })
    assert.equal(nonAdminClean.ok, false)
    assert.equal(nonAdminClean.errorCode, 'CLEANUP_ADMIN_ONLY')

    const activeClean = await callTool(6, 'unitflow_cleanup', { callerRole: 'controller', workflowId: 'wf_v48_active' })
    assert.equal(activeClean.ok, false)
    assert.equal(activeClean.errorCode, 'CLEANUP_ACTIVE_WORKFLOW_DENIED')

    // 3. Complete a second workflow to terminal COMPLETE, add a foreign non-UnitFlow dir + symlink in sandboxBaseDir, and verify safe GC!
    fs.mkdirSync(foreignDir, { recursive: true })
    fs.writeFileSync(path.join(foreignDir, 'keep.txt'), 'precious')
    fs.symlinkSync(tcDir, escapeLink, process.platform === 'win32' ? 'junction' : 'dir')

    const sDone = await callTool(7, 'unitflow_start', {
      workflowId: 'wf_v48_done',
      sourceRepoDir: repoDir,
      objective: 'Complete and clean up safely',
      activationMode: 'sparse',
      requiresIndependentAudit: false,
    })
    const cDone = await callTool(8, 'unitflow_claim', { workflowId: 'wf_v48_done', handoffId: sDone.nextOffers[0].handoffId, entityId: 'e_done' })
    await callTool(9, 'unitflow_edit', { workflowId: 'wf_v48_done', leaseId: cDone.lease.leaseId, generation: cDone.lease.generation, filePath: 'src/math.mjs', oldString: 'return a - b', newString: 'return a + b' })
    const bDone = await callTool(10, 'unitflow_bash', { workflowId: 'wf_v48_done', leaseId: cDone.lease.leaseId, generation: cDone.lease.generation, command: 'node --test test/math.test.mjs' })
    const subDone = await callTool(11, 'unitflow_role_submit', {
      workflowId: 'wf_v48_done', leaseId: cDone.lease.leaseId, generation: cDone.lease.generation, submissionId: 'sub_done',
      result: { outcome: 'PASS', summary: 'Fixed', criteriaClaims: [{ criterion: 'add', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [bDone.callId] }] },
    })
    assert.equal(subDone.accepted, true)
    assert.equal(subDone.terminalGate.terminalState, 'VERIFIED')

    // CapabilityTokenAuthority: agent & ui_readonly scopes MUST be forbidden from unitflow_cleanup; pinned admin forbidden from pruneExpired!
    const auth = new CapabilityTokenAuthority({ signingSecret: 'v48-test-secret-key-length-sufficient-32+' })
    const agentClaims = auth.verifyToken(auth.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'a' }).token).claims
    assert.equal(auth.authorizeMcpTool(agentClaims, 'unitflow_cleanup', { workflowId: 'wf_v48_done' }).allowed, false)
    const uiClaims = auth.verifyToken(auth.issueToken({ scope: TOKEN_SCOPE.UI_READONLY, sub: 'u' }).token).claims
    assert.equal(auth.authorizeMcpTool(uiClaims, 'unitflow_cleanup', { workflowId: 'wf_v48_done' }).allowed, false)
    const pinnedAdmin = auth.verifyToken(auth.issueToken({ scope: TOKEN_SCOPE.ADMIN, sub: 'adm', workflowIds: ['wf_v48_done'] }).token).claims
    assert.equal(auth.authorizeMcpTool(pinnedAdmin, 'unitflow_cleanup', { workflowId: 'wf_v48_done', pruneExpired: true }).allowed, false)
    assert.equal(auth.authorizeMcpTool(pinnedAdmin, 'unitflow_cleanup', { workflowId: 'wf_v48_done', retainAuditTrail: true }).allowed, true)

    // Audit-preserving cleanup: removes baseline_w0/work_candidate/candidates/probes, keeps control/protocol.sqlite, untouched active & foreign dirs!
    const cleanAudit = await callTool(12, 'unitflow_cleanup', { callerRole: 'controller', workflowId: 'wf_v48_done', retainAuditTrail: true })
    assert.equal(cleanAudit.ok, true)
    assert.equal(cleanAudit.cleaned.length, 1)
    assert.ok(cleanAudit.reclaimedBytes > 0)
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_done', 'work_candidate')), false)
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_done', 'baseline_w0')), false)
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_done', 'control', 'protocol.sqlite')), true, 'retainAuditTrail=true MUST preserve control/protocol.sqlite!')
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_active', 'work_candidate')), true, 'Active workflow MUST remain untouched!')
    assert.equal(fs.existsSync(path.join(foreignDir, 'keep.txt')), true, 'Foreign non-UnitFlow directory MUST remain untouched!')

    // Full removal (retainAuditTrail=false) removes terminal sandbox completely while still skipping foreign/symlink/active dirs!
    const cleanFull = await callTool(13, 'unitflow_cleanup', { callerRole: 'controller', workflowId: 'wf_v48_done', retainAuditTrail: false, pruneExpired: true })
    assert.equal(cleanFull.ok, true)
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_done')), false)
    assert.equal(fs.existsSync(path.join(foreignDir, 'keep.txt')), true)
    assert.equal(fs.existsSync(path.join(tcDir, 'bin', 'uf-mock-toolchain')), true, 'Symlink target MUST NEVER be deleted!')
    assert.equal(fs.existsSync(path.join(sandboxBaseDir, 'wf_v48_active', 'work_candidate')), true)

    server.coordinator.closeAll()
    auth.close()

    // 4. Self-contained 0.4.8 plugin launcher smoke check (zero hardcoded env vars, running from /tmp!) + P1/P2 audit closures
    const { runConfinedFileOp } = await import('../src/sandbox/confined-file-ops.mjs')
    const { runConfinedProcess } = await import('../src/sandbox/os-confinement.mjs')
    const { PrivateAuthoritativeWorkspace } = await import('../src/sandbox/private-workspace.mjs')
    const truncManifest = await runConfinedFileOp({ workspaceRoot: repoDir, op: 'manifest', maxOutputBytes: 64 })
    assert.equal(truncManifest.ok, false, 'Truncated manifest output MUST fail closed!')
    assert.equal(truncManifest.provenanceValid, false)
    assert.equal(truncManifest.errorCode, 'MANIFEST_OUTPUT_TRUNCATED')
    const truncStderr = await runConfinedProcess({
      argv: [process.execPath, '-e', 'process.stderr.write("x".repeat(256))'],
      workspaceRoot: repoDir,
      mode: 'read-only',
      maxOutputBytes: 64,
    })
    assert.equal(truncStderr.truncated, true, 'Single-chunk stderr overflow MUST set truncated=true!')
    const globCapDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-v48-glob-cap-'))
    try {
      fs.mkdirSync(path.join(globCapDir, 'sub'), { recursive: true })
      for (let i = 0; i < 105; i++) {
        fs.writeFileSync(path.join(globCapDir, i % 2 === 0 ? `f${i}.txt` : `sub/f${i}.txt`), 'x')
      }
      const cappedGlob = await runConfinedFileOp({ workspaceRoot: globCapDir, op: 'glob', args: { pattern: '**/*', maxResults: 500 }, limits: { maxFiles: 100 } })
      assert.equal(cappedGlob.ok, true)
      assert.equal(cappedGlob.files.length, 100, 'walkFiles MUST enforce configured maxFiles ceiling (100 < 105)!')
      const confinedMjs = await runConfinedFileOp({ workspaceRoot: repoDir, op: 'glob', args: { pattern: '**/*.mjs' } })
      assert.equal(confinedMjs.ok, true)
      assert.deepEqual(confinedMjs.files.sort(), ['src/math.mjs', 'test/math.test.mjs'], 'Confined glob **/*.mjs MUST match nested .mjs files!')
      const nulCollisionConfined = await runConfinedFileOp({ workspaceRoot: globCapDir, op: 'glob', args: { pattern: '\u0000DS\u0000' } })
      assert.equal(nulCollisionConfined.files.length, 0, 'Confined glob MUST NOT suffer NUL placeholder collision!')
      const nonStrictWs = new PrivateAuthoritativeWorkspace({ workflowId: 'wf_v48_nonstrict_glob', sourceRepoDir: repoDir, sandboxBaseDir, strictSandboxFileOps: false })
      nonStrictWs.init()
      fs.writeFileSync(path.join(nonStrictWs.workDir, 'root.txt'), 'root')
      const nsStarStar = await nonStrictWs.glob('**/*')
      assert.deepEqual(nsStarStar.files.sort(), ['root.txt', 'src/math.mjs', 'test/math.test.mjs'], 'Non-strict glob **/* MUST match root and nested files!')
      const nsMjs = await nonStrictWs.glob('**/*.mjs')
      assert.deepEqual(nsMjs.files.sort(), ['src/math.mjs', 'test/math.test.mjs'])
      const nsNul = await nonStrictWs.glob('\u0000DS\u0000')
      assert.equal(nsNul.files.length, 0, 'Non-strict glob MUST NOT suffer placeholder collision!')
    } finally {
      fs.rmSync(globCapDir, { recursive: true, force: true })
    }

    const testDir = path.dirname(fileURLToPath(import.meta.url))
    const pluginCandidates = [
      path.resolve(testDir, '../../antigravity-unitflow/unitflow-mproto'),
      path.resolve(testDir, '../../client-plugins/antigravity/unitflow-mproto'),
    ]
    const pluginDir = pluginCandidates.find(d => fs.existsSync(path.join(d, 'vendor', 'mcp-unitflow', 'bin', 'mcp-unitflow-server.mjs')))
    let launcherPath = path.resolve(testDir, '../bin/mcp-unitflow-server.mjs')
    if (pluginDir) {
      const mcpConfigText = fs.readFileSync(path.join(pluginDir, 'mcp_config.json'), 'utf8')
      assert.doesNotMatch(mcpConfigText, /\/run\/media\/|\/home\/[^/]+\//, 'mcp_config.json MUST have zero hardcoded host paths!')
      launcherPath = path.join(pluginDir, 'bin', 'launch-mcp-unitflow.mjs')
    }
    const smokeEnv = process.platform === 'win32'
      ? { ...process.env, UNITFLOW_MPROTO_SANDBOX_DIR: sandboxBaseDir }
      : { PATH: process.env.PATH, HOME: os.homedir(), UNITFLOW_MPROTO_SANDBOX_DIR: sandboxBaseDir }
    const smokeOut = spawnSync(process.execPath, [launcherPath], {
      cwd: os.tmpdir(),
      env: smokeEnv,
      input: [
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'v48-smoke', version: '1.0' } } }),
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
        '',
      ].join('\n'),
      encoding: 'utf8',
      timeout: 15000,
    })
    assert.equal(smokeOut.status, 0, `Self-contained launcher failed: ${smokeOut.stderr}`)
    const rpcLines = smokeOut.stdout.trim().split('\n').map(l => JSON.parse(l))
    assert.equal(rpcLines.length, 2, 'Launcher MUST emit zero stray stdout lines!')
    const toolNames = rpcLines[1].result.tools.map(t => t.name)
    assert.ok(toolNames.includes('unitflow_cleanup'), 'Bundled 0.4.8 server MUST expose unitflow_cleanup!')
    assert.equal(toolNames.length, 25)
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
    fs.rmSync(tcDir, { recursive: true, force: true })
  }
})
