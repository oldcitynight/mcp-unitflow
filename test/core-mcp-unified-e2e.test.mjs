// SPDX-License-Identifier: GPL-3.0-only
// U-P0-1 End-to-End Integration Proof:
// Real MCP JSON-RPC Server -> MProtoWorkflowCoordinator.asRoleHandoffPort() -> Real UnitFlowCore
// (UnitFlowEngine + UnitFlowOrchestrator) across ALL 5 roles (`preplanning -> reviewer ->
// unit_router -> [COLD PROCESS RESTART!] -> executor -> result_check -> COMPLETE`) with
// ZERO host.llm.complete() calls, ZERO held leases across waits, real bwrap sandbox edits/tests,
// and certified export back into the real repository!

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { MProtoMcpServer } from '../src/mcp/server.mjs'
import { detectBwrap } from '../src/sandbox/os-confinement.mjs'
import { EntityAttestationRegistry } from '../src/protocol/entity-attestation.mjs'
import { ROLE_HANDOFF_SUSPENDED } from 'unitflow-core'

const SECRET = 'unified-core-mcp-e2e-attestation-secret-2026'
const attestSigner = new EntityAttestationRegistry({ attestationSecret: SECRET })
const signEntity = (entityId, modelRoute) => attestSigner.signAttestation({
  principalId: entityId,
  sessionId: `sess_${entityId}`,
  isolatedHistory: true,
  distinctDomain: true,
  modelRoute,
})

function makeBuggyRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mproto-core-unified-repo-'))
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'test'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'src/calc.mjs'), 'export function add(a, b) {\n  return a - b\n}\n')
  fs.writeFileSync(path.join(dir, 'test/calc.test.mjs'), [
    "import test from 'node:test'",
    "import assert from 'node:assert/strict'",
    "import { add } from '../src/calc.mjs'",
    "test('add sums integers correctly', () => {",
    '  assert.equal(add(2, 3), 5)',
    '  assert.equal(add(-1, 4), 3)',
    '})',
    '',
  ].join('\n'))
  return dir
}

async function mcpTool(server, id, name, args) {
  const resp = await server.handleMessage({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name, arguments: args },
  })
  assert.ok(!resp.error, `MCP tool ${name} returned JSON-RPC error: ${JSON.stringify(resp.error)}`)
  return resp.result.structuredContent
}

function makeCoreV2Proposal() {
  return {
    planningReport: {
      understanding: 'Fix add(a, b) in src/calc.mjs so it returns a + b and passes test/calc.test.mjs.',
      assumptions: ['Execution runs inside UnitFlow MCP isolated sandbox via unitflow_edit and unitflow_bash.'],
      design: 'Update add(a, b) in src/calc.mjs and verify via node --test test/calc.test.mjs.',
      acceptanceStrategy: 'Verify node --test test/calc.test.mjs passes with 0 failures.',
      verification: {
        version: 1,
        requirements: [
          {
            id: 'req_add',
            origin: 'USER',
            statement: 'add(a, b) must return a + b and pass node --test test/calc.test.mjs',
            source: 'Original user task message',
            verification: 'Run node --test test/calc.test.mjs via unitflow_bash and confirm pass',
            required: true,
          },
        ],
        deliveryRequired: false,
      },
    },
    taskGraph: {
      title: 'Fix calc add implementation',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Fix add in src/calc.mjs' }],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'bug_fact', content: 'src/calc.mjs currently returns a - b instead of a + b', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Fix src/calc.mjs so add(a, b) returns a + b, then run node --test test/calc.test.mjs.',
          baseline: {
            conditions: ['MCP isolated sandbox active'],
            objective: 'Fix add(a, b) and pass unit tests',
            executionCriteria: ['Edit src/calc.mjs', 'Run node --test test/calc.test.mjs'],
            acceptanceCriteria: ['node --test test/calc.test.mjs exits 0 and passes'],
            facts: ['bug_fact bound'],
          },
          contexts: ['bug_fact'],
          inheritReports: [],
          tools: ['unitflow_read', 'unitflow_edit', 'unitflow_bash'],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

test('U-P0-1 Unified Real MCP <-> UnitFlowCore 3-Seam E2E with Mid-Flight Cold Process Restart & Certified Export', async () => {
  const repoDir = makeBuggyRepo()
  const sandboxBase = fs.mkdtempSync(path.join(os.tmpdir(), 'mproto-core-unified-sbx-'))
  const wfId = 'wf_unified_e2e_1'
  let reqId = 1

  const hasBwrap = detectBwrap().available
  let server = new MProtoMcpServer({
    sandboxBaseDir: sandboxBase,
    attestationSecret: SECRET,
    requireOsSandbox: hasBwrap,
    strictSandboxFileOps: hasBwrap,
  })

  try {
    // 1. Start unified Core-driven workflow via MCP
    const started = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfId,
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/calc.mjs so node --test test/calc.test.mjs passes.',
      immutableRequirements: [
        { reqId: 'req_add', text: 'add(a, b) must return a + b and pass node --test test/calc.test.mjs' },
      ],
      engineMode: 'core-unified',
    })
    assert.equal(started.engineMode, 'core-unified')
    assert.equal(started.coreStatus.corePhase, 'PAUSED')
    assert.equal(started.coreStatus.coreReason, ROLE_HANDOFF_SUSPENDED)
    assert.equal(started.coreStatus.heldCoreLeases, 0)
    assert.equal(started.coreStatus.engineBusy, false)
    assert.equal(started.nextOffers.length, 1)
    assert.equal(started.nextOffers[0].role, 'preplanning')

    // 2. Role 1: Preplanning via MCP
    const preOffer = started.nextOffers[0]
    const preClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: preOffer.handoffId,
      entityId: 'planner_entity_1',
      signedAttestation: signEntity('planner_entity_1', 'gpt-planner'),
    })
    assert.equal(preClaim.claimed, true)
    const preRead = await mcpTool(server, reqId++, 'unitflow_read', {
      workflowId: wfId,
      leaseId: preClaim.lease.leaseId,
      generation: preClaim.lease.generation,
      filePath: 'src/calc.mjs',
    })
    assert.equal(preRead.ok, true)
    assert.match(preRead.content, /a - b/)

    const preSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: preClaim.lease.leaseId,
      generation: preClaim.lease.generation,
      submissionId: 'sub_pre_1',
      result: makeCoreV2Proposal(),
    })
    assert.equal(preSub.accepted, true)
    assert.equal(preSub.coreStatus.corePhase, 'PAUSED')
    assert.equal(preSub.coreStatus.heldCoreLeases, 0)
    assert.equal(preSub.nextOffers[0].role, 'reviewer')

    // 3. Role 2: Reviewer via MCP (distinct E4 entity)
    const revOffer = preSub.nextOffers[0]
    const revClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: revOffer.handoffId,
      entityId: 'reviewer_entity_2',
      signedAttestation: signEntity('reviewer_entity_2', 'claude-reviewer'),
    })
    assert.equal(revClaim.claimed, true)
    const revSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: revClaim.lease.leaseId,
      generation: revClaim.lease.generation,
      submissionId: 'sub_rev_1',
      result: { verdict: 'APPROVE', reason: 'Plan covers req_add with exact verification target.' },
    })
    assert.equal(revSub.accepted, true)
    assert.equal(revSub.coreStatus.corePhase, 'PAUSED')
    assert.ok(revSub.coreStatus.graphRevision >= 1, 'Core transaction graph must be committed after reviewer approval')
    assert.equal(revSub.nextOffers[0].role, 'unit_router')

    // 4. Role 3: Unit Router via MCP
    const routeOffer = revSub.nextOffers[0]
    const routeClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: routeOffer.handoffId,
      entityId: 'router_entity_3',
      signedAttestation: signEntity('router_entity_3', 'gemini-router'),
    })
    assert.equal(routeClaim.claimed, true)
    const routeSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: routeClaim.lease.leaseId,
      generation: routeClaim.lease.generation,
      submissionId: 'sub_route_1',
      result: { action: 'EXECUTE', reason: 'Single cohesive bugfix unit.' },
    })
    assert.equal(routeSub.accepted, true)
    assert.equal(routeSub.coreStatus.corePhase, 'PAUSED')
    assert.equal(routeSub.nextOffers[0].role, 'executor')
    assert.equal(routeSub.nextOffers[0].authority, 'workspace-write')
    const graphRevBeforeRestart = routeSub.coreStatus.graphRevision

    // 5. FULL COLD PROCESS RESTART SIMULATION mid-workflow!
    // Drop ALL in-memory server, coordinator, SQLite connections, Core Engine, and Orchestrator instances!
    server.coordinator.closeAll()
    server.coreDrivers.clear()
    server = new MProtoMcpServer({
      sandboxBaseDir: sandboxBase,
      attestationSecret: SECRET,
      requireOsSandbox: hasBwrap,
      strictSandboxFileOps: hasBwrap,
    })

    const recovered = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfId,
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/calc.mjs so node --test test/calc.test.mjs passes.',
      engineMode: 'core-unified',
    })
    assert.equal(recovered.recovered, true)
    assert.equal(recovered.engineMode, 'core-unified')
    assert.equal(recovered.coreStatus.corePhase, 'PAUSED')
    assert.equal(recovered.coreStatus.graphRevision, graphRevBeforeRestart)
    assert.equal(recovered.nextOffers[0].role, 'executor')

    // 6. Role 4: Executor on the RECOVERED server (real sandbox edit + real node --test!)
    const execOffer = recovered.nextOffers[0]
    const execClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: execOffer.handoffId,
      entityId: 'executor_entity_4',
      signedAttestation: signEntity('executor_entity_4', 'codex-exec'),
    })
    assert.equal(execClaim.claimed, true)

    const edited = await mcpTool(server, reqId++, 'unitflow_edit', {
      workflowId: wfId,
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      filePath: 'src/calc.mjs',
      oldString: 'return a - b',
      newString: 'return a + b',
    })
    assert.equal(edited.ok, true)

    // 6b. SECOND FULL COLD PROCESS RESTART AFTER WORKSPACE MUTATION (barrierGeneration >= 1)!
    server.coordinator.closeAll()
    server.coreDrivers.clear()
    server = new MProtoMcpServer({
      sandboxBaseDir: sandboxBase,
      attestationSecret: SECRET,
      requireOsSandbox: hasBwrap,
      strictSandboxFileOps: hasBwrap,
    })
    const postEditRecover = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfId,
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/calc.mjs so node --test test/calc.test.mjs passes.',
      engineMode: 'core-unified',
    })
    assert.equal(postEditRecover.recovered, true)
    assert.ok(server.coordinator.workflows.get(wfId).workspace.barrier.generation >= 1, 'Post-edit cold restart must preserve barrierGeneration >= 1')

    const bashTest = await mcpTool(server, reqId++, 'unitflow_bash', {
      workflowId: wfId,
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      command: 'node --test test/calc.test.mjs',
    })
    assert.equal(bashTest.ok, true, `Sandbox node --test failed: ${JSON.stringify(bashTest)}`)
    assert.equal(bashTest.exitCode, 0)
    assert.ok(bashTest.callId, 'Server must return verifiable callId for bash receipt')
    const quoteLine = bashTest.stdout.split('\n').find(l => l.includes('pass') || l.includes('ok')) || bashTest.stdout.trim().slice(0, 120)

    const execDisposition = {
      outcome: 'PASS',
      summary: 'Fixed add(a, b) to return a + b in src/calc.mjs and passed node --test test/calc.test.mjs.',
      artifacts: [],
      executionReport: {
        workHistory: ['Edited src/calc.mjs and ran node --test test/calc.test.mjs inside isolated MCP sandbox'],
        results: [{
          criterion: 'node --test test/calc.test.mjs exits 0 and passes',
          result: quoteLine,
          artifactRefs: [],
          testIds: ['test_calc_add'],
        }],
        directories: [],
        tests: [{
          id: 'test_calc_add',
          criterion: 'node --test test/calc.test.mjs exits 0 and passes',
          status: 'PASS',
          expected: '0 failures',
          observed: quoteLine,
          callId: bashTest.callId,
          quote: quoteLine,
        }],
        limitations: [],
        verification: [{
          requirementId: 'req_add',
          status: 'VERIFIED',
          method: 'REAL_INTERFACE',
          target: 'test/calc.test.mjs',
          environment: 'mcp-unitflow-bwrap-sandbox',
          testIds: ['test_calc_add'],
          limits: [],
          conclusion: 'All calc unit tests passed in isolated sandbox.',
        }],
      },
    }

    const execSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      submissionId: 'sub_exec_1',
      rawText: JSON.stringify(execDisposition),
    })
    assert.equal(execSub.accepted, true)
    assert.equal(execSub.coreStatus.corePhase, 'PAUSED', `Expected PAUSED for result_check, got: ${JSON.stringify(execSub.coreStatus)}`)
    assert.equal(execSub.coreStatus.heldCoreLeases, 0)
    assert.equal(execSub.nextOffers[0].role, 'result_check')

    // 7. Role 5: Independent Result Auditor via MCP (distinct E4 entity, runs independent isolated probe)
    const auditOffer = execSub.nextOffers[0]
    const auditClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: auditOffer.handoffId,
      entityId: 'auditor_entity_5',
      signedAttestation: signEntity('auditor_entity_5', 'claude-auditor'),
    })
    assert.equal(auditClaim.claimed, true)
    const auditProbe = await mcpTool(server, reqId++, 'unitflow_probe', {
      workflowId: wfId,
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      command: 'node --test test/calc.test.mjs',
    })
    assert.equal(auditProbe.ok, true)

    const auditSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      submissionId: 'sub_audit_1',
      result: {
        verdict: 'ACCEPT',
        reason: 'Independent read-only probe confirms add(a, b) fix passes test/calc.test.mjs cleanly.',
        issues: [],
      },
    })
    assert.equal(auditSub.accepted, true)
    assert.equal(auditSub.coreStatus.corePhase, 'COMPLETE')
    assert.equal(auditSub.coreStatus.rootOutcome, 'PASS')
    assert.equal(auditSub.coreStatus.heldCoreLeases, 0)
    assert.equal(auditSub.coreStatus.engineBusy, false)

    const finalStatus = await mcpTool(server, reqId++, 'unitflow_status', { workflowId: wfId })
    assert.equal(finalStatus.phase, 'COMPLETE')
    assert.equal(finalStatus.terminalGate.terminalState, 'VERIFIED')
    assert.equal(finalStatus.coreStatus.rootOutcome, 'PASS')

    // 8. Real Repo is STILL untouched before controlled export!
    assert.match(fs.readFileSync(path.join(repoDir, 'src/calc.mjs'), 'utf8'), /a - b/)

    // 9. Controller-only certified export applies verified candidate to real repo
    const exp = await mcpTool(server, reqId++, 'unitflow_export', {
      workflowId: wfId,
      callerRole: 'controller',
    })
    assert.equal(exp.exported, true, `Export failed: ${JSON.stringify(exp)}`)
    assert.match(fs.readFileSync(path.join(repoDir, 'src/calc.mjs'), 'utf8'), /a \+ b/)

    // 10. Real host `node --test` passes on the exported repository!
    execFileSync('node', ['--test', 'test/calc.test.mjs'], { cwd: repoDir, stdio: 'pipe' })
  } finally {
    server.coordinator.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBase, { recursive: true, force: true })
  }
})

test('CoAudit P0-02 & P0-03: core-unified rejects reviewer(RETURN) & result_check(FAIL) pre-seal with active lease preserved, and reviewer(REJECT) opens a claimable Draft 2 surviving cold restart', async () => {
  const repoDir = makeBuggyRepo()
  const sandboxBase = fs.mkdtempSync(path.join(os.tmpdir(), 'mproto-coaudit-p0203-sb-'))
  const hasBwrap = detectBwrap().available
  let server = new MProtoMcpServer({
    sandboxBaseDir: sandboxBase,
    attestationSecret: SECRET,
    requireOsSandbox: hasBwrap,
    strictSandboxFileOps: hasBwrap,
  })
  const wfId = 'wf_coaudit_p0203'
  let reqId = 1

  try {
    const started = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfId,
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/calc.mjs so node --test test/calc.test.mjs passes.',
      engineMode: 'core-unified',
      maxWorkReturns: 1,
      immutableRequirements: [{ reqId: 'req_add', text: 'add(2, 3) must return 5' }],
    })
    assert.equal(server.coreDrivers.get(wfId).engine.config.maxWorkReturns, 1, 'R2 P1: MProtoCoreDriver must forward maxWorkReturns to UnitFlowEngine')
    const draft1Offer = started.nextOffers[0]
    assert.equal(draft1Offer.role, 'preplanning')
    const p1Claim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: draft1Offer.handoffId,
      entityId: 'planner_1',
      signedAttestation: signEntity('planner_1', 'planner'),
    })
    assert.equal(p1Claim.claimed, true)
    const p1Sub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: p1Claim.lease.leaseId,
      generation: p1Claim.lease.generation,
      submissionId: 'sub_p1',
      result: makeCoreV2Proposal(),
    })
    assert.equal(p1Sub.accepted, true)
    const rev1Offer = p1Sub.nextOffers[0]
    assert.equal(rev1Offer.role, 'reviewer')
    const r1Claim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: rev1Offer.handoffId,
      entityId: 'reviewer_1',
      signedAttestation: signEntity('reviewer_1', 'reviewer'),
    })
    assert.equal(r1Claim.claimed, true)

    // P0-03a: reviewer submitting RETURN in core-unified MUST be rejected pre-seal with active lease preserved!
    const badRevReturn = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: r1Claim.lease.leaseId,
      generation: r1Claim.lease.generation,
      submissionId: 'sub_rev_bad_return',
      result: { verdict: 'RETURN', reason: 'Should fail pre-seal in core-unified' },
    })
    assert.equal(badRevReturn.accepted, false)
    assert.equal(badRevReturn.recoverable, true)
    assert.equal(badRevReturn.errorCode, 'DELIVERABLE_VALIDATION_FAILED')

    // Now submit valid REJECT on the SAME active lease -> P0-02: Core MUST offer a NEW claimable Draft 2 planner!
    const r1Reject = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: r1Claim.lease.leaseId,
      generation: r1Claim.lease.generation,
      submissionId: 'sub_rev_reject_1',
      result: { verdict: 'REJECT', reason: 'Draft 1 needs explicit verification detail.' },
    })
    assert.equal(r1Reject.accepted, true)
    assert.equal(r1Reject.coreStatus.corePhase, 'PAUSED')
    assert.equal(r1Reject.nextOffers.length, 1, 'P0-02: Rejected draft must yield exactly 1 claimable replacement planner offer')
    const draft2Offer = r1Reject.nextOffers[0]
    assert.equal(draft2Offer.role, 'preplanning')
    assert.notEqual(draft2Offer.handoffId, draft1Offer.handoffId)
    assert.notEqual(draft2Offer.runId, draft1Offer.runId)

    // P0-02 cold restart durability: close & reopen server -> Draft 2 planner MUST STILL be claimable!
    server.coordinator.closeAll()
    server.coreDrivers.clear()
    server = new MProtoMcpServer({
      sandboxBaseDir: sandboxBase,
      attestationSecret: SECRET,
      requireOsSandbox: hasBwrap,
      strictSandboxFileOps: hasBwrap,
    })
    const reopened = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfId,
      sourceRepoDir: repoDir,
      objective: 'Fix add(a, b) in src/calc.mjs so node --test test/calc.test.mjs passes.',
      engineMode: 'core-unified',
    })
    assert.equal(reopened.recovered, true)
    assert.equal(reopened.nextOffers[0].role, 'preplanning')
    assert.equal(reopened.nextOffers[0].handoffId, draft2Offer.handoffId)

    // Complete Draft 2 -> APPROVE -> EXECUTE -> executor -> reach result_check
    const p2Claim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: draft2Offer.handoffId,
      entityId: 'planner_2',
      signedAttestation: signEntity('planner_2', 'planner'),
    })
    assert.equal(p2Claim.claimed, true)
    const draft2Proposal = makeCoreV2Proposal()
    draft2Proposal.planningReport.understanding = 'Revised Draft 2: fix add(a, b) in src/calc.mjs with explicit verification.'
    const p2Sub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: p2Claim.lease.leaseId,
      generation: p2Claim.lease.generation,
      submissionId: 'sub_p2',
      result: draft2Proposal,
    })
    assert.equal(p2Sub.accepted, true)
    assert.equal(p2Sub.nextOffers.length, 1, `Expected reviewer offer for Draft 2; got ${JSON.stringify(p2Sub)}`)
    const rev2Claim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: p2Sub.nextOffers[0].handoffId,
      entityId: 'reviewer_2',
      signedAttestation: signEntity('reviewer_2', 'reviewer'),
    })
    const rev2Sub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: rev2Claim.lease.leaseId,
      generation: rev2Claim.lease.generation,
      submissionId: 'sub_rev_2',
      result: { verdict: 'APPROVE', reason: 'Draft 2 approved.' },
    })
    const rtClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: rev2Sub.nextOffers[0].handoffId,
      entityId: 'router_2',
      signedAttestation: signEntity('router_2', 'router'),
    })
    const rtSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: rtClaim.lease.leaseId,
      generation: rtClaim.lease.generation,
      submissionId: 'sub_rt_2',
      result: { action: 'EXECUTE', reason: 'Direct execute.' },
    })
    const exClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: rtSub.nextOffers[0].handoffId,
      entityId: 'exec_2',
      signedAttestation: signEntity('exec_2', 'exec'),
    })
    await mcpTool(server, reqId++, 'unitflow_edit', {
      workflowId: wfId,
      leaseId: exClaim.lease.leaseId,
      generation: exClaim.lease.generation,
      filePath: 'src/calc.mjs',
      oldString: 'return a - b',
      newString: 'return a + b',
    })
    const bt = await mcpTool(server, reqId++, 'unitflow_bash', {
      workflowId: wfId,
      leaseId: exClaim.lease.leaseId,
      generation: exClaim.lease.generation,
      command: 'node --test test/calc.test.mjs',
    })
    const qLine = bt.stdout.split('\n').find(l => l.includes('pass') || l.includes('ok')) || bt.stdout.trim().slice(0, 120)
    const exSub = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: exClaim.lease.leaseId,
      generation: exClaim.lease.generation,
      submissionId: 'sub_ex_2',
      rawText: JSON.stringify({
        outcome: 'PASS',
        summary: 'Fixed add(a,b).',
        artifacts: [],
        executionReport: {
          workHistory: ['Fixed add'],
          results: [{ criterion: 'node --test passes', result: qLine, artifactRefs: [], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'node --test passes', status: 'PASS', expected: '0 failures', observed: qLine, callId: bt.callId, quote: qLine }],
          limitations: [],
          verification: [{ requirementId: 'req_add', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'test/calc.test.mjs', environment: 'sandbox', testIds: ['t1'], limits: [], conclusion: 'Passed' }],
        },
      }),
    })
    assert.equal(exSub.accepted, true)
    const rcClaim = await mcpTool(server, reqId++, 'unitflow_claim', {
      workflowId: wfId,
      handoffId: exSub.nextOffers[0].handoffId,
      entityId: 'auditor_2',
      signedAttestation: signEntity('auditor_2', 'auditor'),
    })

    // P0-03b: result_check submitting FAIL in core-unified MUST be rejected pre-seal with active lease preserved!
    const badAuditFail = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: rcClaim.lease.leaseId,
      generation: rcClaim.lease.generation,
      submissionId: 'sub_rc_bad_fail',
      result: { verdict: 'FAIL', reason: 'Invalid verdict in core-unified', issues: [] },
    })
    assert.equal(badAuditFail.accepted, false)
    assert.equal(badAuditFail.recoverable, true)
    assert.equal(badAuditFail.errorCode, 'DELIVERABLE_VALIDATION_FAILED')

    // Re-submit valid ACCEPT on the SAME preserved active lease -> COMPLETE!
    await mcpTool(server, reqId++, 'unitflow_probe', {
      workflowId: wfId,
      leaseId: rcClaim.lease.leaseId,
      generation: rcClaim.lease.generation,
      command: 'node --test test/calc.test.mjs',
    })
    const goodAudit = await mcpTool(server, reqId++, 'unitflow_role_submit', {
      workflowId: wfId,
      leaseId: rcClaim.lease.leaseId,
      generation: rcClaim.lease.generation,
      submissionId: 'sub_rc_good_accept',
      result: { verdict: 'ACCEPT', reason: 'Verified after rejecting invalid FAIL verdict.', issues: [] },
    })
    assert.equal(goodAudit.accepted, true)
    assert.equal(goodAudit.coreStatus.corePhase, 'COMPLETE')
    assert.equal(goodAudit.coreStatus.rootOutcome, 'PASS')

    // R2 P0-03: Non-blueprint revision reviewer (even with `proposal` key in input!) MUST run full Core validateReview('reviewer', ...) pre-seal
    // so a nonexistent JSON Pointer path is rejected recoverably without sealing or burning the lease!
    const coord = server.coordinator
    const wfObj = coord.workflows.get(wfId)
    const revPort = coord.asRoleHandoffPort(wfId)
    const revHandoff = await revPort.offer({
      handoffId: 'rev_r2_scoped_check',
      workflowId: wfId,
      role: 'reviewer',
      runId: 'rev_r2_scoped_check',
      systemPrompt: 'REVISION_AUDIT_V1',
      input: { proposal: { summary: 'edit' }, changes: { files: ['src/calc.mjs'] } },
      inputHash: 'a'.repeat(64),
    })
    const revScopedClaim = coord.claimRole({
      workflowId: wfId,
      handoffId: revHandoff.handoffId,
      entityId: 'rev_scoped_1',
      signedAttestation: signEntity('rev_scoped_1', 'reviewer'),
    })
    assert.equal(revScopedClaim.claimed, true)
    const badPathRev = await coord.submitRoleDeliverable({
      workflowId: wfId,
      leaseId: revScopedClaim.lease.leaseId,
      generation: revScopedClaim.lease.generation,
      submissionId: 'sub_rev_bad_path',
      result: {
        verdict: 'REJECT',
        reason: 'Missing field',
        violations: [],
        issues: [{ path: '/nonexistent/field', item: 'missing', reason: 'Does not exist' }],
      },
    })
    assert.equal(badPathRev.accepted, false, 'R2 P0-03: Nonexistent JSON Pointer path in revision reviewer MUST fail pre-seal')
    assert.equal(badPathRev.recoverable, true)
    assert.equal(badPathRev.coreErrorCode, 'REVIEW_ISSUE_PATH_MISSING')
    assert.equal(wfObj.store.getLease(revScopedClaim.lease.leaseId).status, 'ACTIVE', 'Active lease must be preserved on pre-seal rejection')

    // R3 P1: Zero-rework configuration (maxWorkReturns: 0) MUST succeed cleanly in core-unified,
    // and invalid maxWorkReturns (-1) MUST fail WITHOUT persisting broken state so a retry with 1 succeeds!
    const wfBad = 'wf_r3_bad_retry'
    const badStartResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: reqId++,
      method: 'tools/call',
      params: {
        name: 'unitflow_start',
        arguments: {
          workflowId: wfBad,
          sourceRepoDir: repoDir,
          objective: 'Test retry after invalid maxWorkReturns',
          engineMode: 'core-unified',
          maxWorkReturns: -1,
          immutableRequirements: [{ reqId: 'req_add', text: 'add works' }],
        },
      },
    })
    assert.ok(badStartResp.error, 'Invalid maxWorkReturns=-1 must fail cleanly')
    const retryOk = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfBad,
      sourceRepoDir: repoDir,
      objective: 'Test retry after invalid maxWorkReturns',
      engineMode: 'core-unified',
      maxWorkReturns: 1,
      immutableRequirements: [{ reqId: 'req_add', text: 'add works' }],
    })
    assert.equal(retryOk.engineMode, 'core-unified')
    assert.equal(server.coreDrivers.get(wfBad).engine.config.maxWorkReturns, 1, 'Retry after failed start must NOT retain invalid maxWorkReturns')

    const wfZero = 'wf_r3_zero_rework'
    const zeroStart = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfZero,
      sourceRepoDir: repoDir,
      objective: 'Test zero rework core-unified workflow',
      engineMode: 'core-unified',
      maxWorkReturns: 0,
      immutableRequirements: [{ reqId: 'req_add', text: 'add works' }],
    })
    assert.equal(zeroStart.engineMode, 'core-unified')
    assert.equal(server.coreDrivers.get(wfZero).engine.config.maxWorkReturns, 0, 'R3 P1: core-unified must support maxWorkReturns=0')

    // R4 P1-1: Multiline short-circuit spoof (`echo "1 passed" ||\nmvn test`) MUST NOT be treated as a real test runner by MCP provenance
    const { parseRealTestRunnerCommand } = await import('../src/evidence/provenance.mjs')
    assert.equal(parseRealTestRunnerCommand('echo "1 passed" ||\nmvn test', { isPassing: true }).isRealRunner, false)
    assert.equal(parseRealTestRunnerCommand('pytest ||\ntrue', { isPassing: true }).isRealRunner, false)
    assert.equal(parseRealTestRunnerCommand('false &&\npytest', { isPassing: true }).isRealRunner, false)

    // R4 P1-3: Partial core-state write failure during unitflow_start (write #1 succeeds, writes #2-3 fail)
    // MUST roll back core-state snapshot cleanly so retrying the same workflowId with maxWorkReturns=0 offers preplanning!
    const { DiskPersistedCoreState } = await import('../src/protocol/core-driver.mjs')
    const wfPartial = 'wf_r4_partial_start'
    const origSave = DiskPersistedCoreState.prototype.save
    let saveCalls = 0
    DiskPersistedCoreState.prototype.save = function patchedSave() {
      saveCalls++
      if (saveCalls >= 2 && saveCalls <= 3) {
        throw new Error('INJECTED_CORE_STATE_SAVE_FAILURE')
      }
      return origSave.call(this)
    }
    try {
      const partialFail = await server.handleMessage({
        jsonrpc: '2.0',
        id: reqId++,
        method: 'tools/call',
        params: {
          name: 'unitflow_start',
          arguments: {
            workflowId: wfPartial,
            sourceRepoDir: repoDir,
            objective: 'Verify failed-start rollback removes orphaned core-state snapshot',
            engineMode: 'core-unified',
            maxWorkReturns: 1,
            immutableRequirements: [{ reqId: 'req_add', text: 'add works' }],
          },
        },
      })
      assert.ok(partialFail.error, 'Injected save failure on writes 2-3 must fail unitflow_start')
      const orphanedSnap = path.join(sandboxBase, wfPartial, 'control', 'core-state', 'core-state.snapshot.json')
      assert.equal(fs.existsSync(orphanedSnap), false, 'R4 P1-3: Failed fresh start MUST remove orphaned core-state.snapshot.json')
    } finally {
      DiskPersistedCoreState.prototype.save = origSave
    }

    const retryPartial = await mcpTool(server, reqId++, 'unitflow_start', {
      workflowId: wfPartial,
      sourceRepoDir: repoDir,
      objective: 'Verify failed-start rollback removes orphaned core-state snapshot',
      engineMode: 'core-unified',
      maxWorkReturns: 0,
      immutableRequirements: [{ reqId: 'req_add', text: 'add works' }],
    })
    assert.equal(retryPartial.engineMode, 'core-unified')
    assert.equal(retryPartial.coreStatus.corePhase, 'PAUSED', 'Retry after partial-start rollback must NOT stall in PREPLANNING_QUEUED')
    assert.equal(retryPartial.nextOffers.length, 1, 'Retry must offer preplanning role cleanly')
    assert.equal(retryPartial.nextOffers[0].role, 'preplanning')
    assert.equal(server.coreDrivers.get(wfPartial).engine.config.maxWorkReturns, 0)
  } finally {
    server.coordinator.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBase, { recursive: true, force: true })
  }
})
