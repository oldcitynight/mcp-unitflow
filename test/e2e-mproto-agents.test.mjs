// SPDX-License-Identifier: GPL-3.0-only
// End-to-End Multi-Entity M-Proto Verification using REAL Stdio MCP JSON-RPC 2.0 Agents!

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { StdioMcpClient, SimulatedExternalAgent } from './sim-mcp-client.mjs'
import { EntityAttestationRegistry } from '../src/protocol/entity-attestation.mjs'
import { MProtoWorkflowCoordinator } from '../src/protocol/handoff-coordinator.mjs'

function makeSampleRepo(rootDir) {
  fs.mkdirSync(path.join(rootDir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(rootDir, 'test'), { recursive: true })
  fs.writeFileSync(
    path.join(rootDir, 'src/calc.mjs'),
    'export function addTax(amount, rate = 0.1) {\n  // BUG: subtracts tax instead of adding\n  return Number((amount * (1 - rate)).toFixed(2))\n}\n',
    'utf8',
  )
  fs.writeFileSync(
    path.join(rootDir, 'test/calc.test.mjs'),
    "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { addTax } from '../src/calc.mjs'\n\ntest('addTax adds positive tax correctly', () => {\n  assert.equal(addTax(100, 0.1), 110)\n  assert.equal(addTax(200, 0.25), 250)\n})\n",
    'utf8',
  )
}

test('E2E-1 (Live Stdio MCP): Multi-Entity E3 Executor + E4 Blind-First Auditor fix real repo bug, verify under OS sandbox, and export cleanly', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mproto-e2e1-'))
  const repoDir = path.join(tmp, 'user_repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeSampleRepo(repoDir)

  const secret = 'e2e-trusted-broker-secret-2026'
  const signer = new EntityAttestationRegistry({ attestationSecret: secret })
  const execAttest = signer.signAttestation({ principalId: 'agent_exec_host', sessionId: 'sess_exec_1', isolatedHistory: true, distinctDomain: true })
  const auditAttest = signer.signAttestation({ principalId: 'agent_audit_host', sessionId: 'sess_audit_1', isolatedHistory: true, distinctDomain: true, modelRoute: 'hetero-critic-v1' })

  const client = new StdioMcpClient({ sandboxBaseDir: sandboxDir, attestationSecret: secret })
  try {
    const init = await client.connect()
    assert.equal(init.serverInfo.name, 'mcp-unitflow')
    const { tools } = await client.listTools()
    assert.ok(tools.length >= 19, `Expected >= 19 MCP tools, got ${tools.length}`)
    const { prompts } = await client.listPrompts()
    assert.ok(prompts.some(p => p.name === 'unitflow/executor'))
    const execPrompt = await client.getPrompt('unitflow/executor', { workflowId: 'wf_e2e1' })
    assert.ok(execPrompt.messages[0].content.text.includes('unitflow_*'))

    // 1. Controller starts workflow in recommended M-Proto Sparse mode
    const started = await client.callTool('unitflow_start', {
      workflowId: 'wf_e2e1',
      sourceRepoDir: repoDir,
      objective: 'Fix addTax in src/calc.mjs so it adds tax instead of subtracting it.',
      immutableRequirements: [
        { reqId: 'req_add_tax', text: 'addTax(amount, rate) must return amount * (1 + rate) rounded to 2 decimals.', mandatory: true, predicateStrength: 'STRICT' },
      ],
      activationMode: 'sparse',
      requiresIndependentAudit: true,
    })
    assert.equal(started.strongIsolationAttested, true)
    assert.equal(started.entryRole, 'executor')
    assert.equal(started.workflowLockHeld, false, 'Workflow lock MUST be released while SUSPENDED_AWAITING_ROLE')

    // 2. Independent External Executor Agent (with uncontrolled Markdown-wrapping host prompt!)
    const execAgent = new SimulatedExternalAgent({
      client,
      entityId: 'ext_codex_executor',
      connectionId: 'conn_exec',
      signedAttestation: execAttest,
    })
    const execClaim = await execAgent.claimNext('wf_e2e1', 'executor')
    assert.equal(execClaim.claimed, true)
    assert.equal(execClaim.attestation.tier, 'E3')

    const readRes = await client.callTool('unitflow_read', {
      workflowId: 'wf_e2e1',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      filePath: 'src/calc.mjs',
    })
    assert.equal(readRes.ok, true)
    assert.ok(readRes.content.includes('1 - rate'))

    // Fix the bug inside private authoritative sandbox (user_repo is STILL untouched!)
    const editRes = await client.callTool('unitflow_edit', {
      workflowId: 'wf_e2e1',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      filePath: 'src/calc.mjs',
      oldString: 'amount * (1 - rate)',
      newString: 'amount * (1 + rate)',
    })
    assert.equal(editRes.ok, true)
    assert.ok(fs.readFileSync(path.join(repoDir, 'src/calc.mjs'), 'utf8').includes('1 - rate'), 'User live repo MUST remain untouched before controlled export')

    // Run real unmodified repo test suite inside adapter OS sandbox!
    const testRes = await client.callTool('unitflow_bash', {
      workflowId: 'wf_e2e1',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      command: 'node --test test/calc.test.mjs',
    })
    assert.equal(testRes.ok, true)
    assert.equal(testRes.structuredVerification.provenance, 'REPO_NATIVE_TEST')
    assert.equal(testRes.structuredVerification.passed, true)

    // Submit deliverable wrapped in uncontrolled host Markdown commentary (MP-09!)
    const execSub = await client.callTool('unitflow_role_submit', {
      workflowId: 'wf_e2e1',
      leaseId: execClaim.lease.leaseId,
      generation: execClaim.lease.generation,
      submissionId: 'sub_exec_1',
      rawText: execAgent.wrapOutputLikeUncontrolledHost({
        outcome: 'PASS',
        summary: 'Fixed sign bug in src/calc.mjs and passed unmodified test/calc.test.mjs.',
        criteriaClaims: [{
          criterion: 'addTax adds positive tax',
          result: 'Passed 1/1 unmodified repo test',
          requirementId: 'req_add_tax',
          status: 'VERIFIED',
          artifactPaths: ['src/calc.mjs'],
          testCallIds: [testRes.callId],
        }],
      }),
    })
    assert.equal(execSub.accepted, true)
    assert.equal(execSub.markdownRepaired, true)
    assert.equal(execSub.proofType, 'external-role-v1')
    assert.equal(execSub.candidateAdmission.admitted, true, 'S_best MUST be captured on first valid mechanical evidence')
    assert.equal(execSub.nextRole.role, 'result_check')

    // 3. Independent External Auditor Agent (E4 heterogeneous!) connects & verifies Blind-First!
    const auditAgent = new SimulatedExternalAgent({
      client,
      entityId: 'ext_claude_auditor',
      connectionId: 'conn_audit',
      signedAttestation: auditAttest,
    })
    const auditClaim = await auditAgent.claimNext('wf_e2e1', 'result_check')
    assert.equal(auditClaim.claimed, true)
    assert.equal(auditClaim.attestation.tier, 'E4')
    assert.equal(auditClaim.handoff.handoff.material.auditStage, 'blind_initial')
    assert.equal(auditClaim.handoff.handoff.material.executorRationaleWithheld, true)

    // Auditor CANNOT mutate workspace (hard server boundary!)
    const illegalWrite = await client.callTool('unitflow_write', {
      workflowId: 'wf_e2e1',
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      filePath: 'src/calc.mjs',
      content: 'tampered',
    })
    assert.equal(illegalWrite.authorized, false)
    assert.equal(illegalWrite.errorCode, 'ROLE_TOOL_UNAUTHORIZED')

    // Auditor runs isolated positive repo-anchored probe on immutable snapshot copy!
    const probeRes = await client.callTool('unitflow_probe', {
      workflowId: 'wf_e2e1',
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      interpreter: 'node',
      probeScript: "import assert from 'node:assert/strict'\nimport { addTax } from './src/calc.mjs'\nassert.equal(addTax(50, 0.2), 60)\nconsole.log('ANCHORED_PROBE_OK')\n",
    })
    assert.equal(probeRes.ok, true)
    assert.equal(probeRes.snapshotUntouched, true)
    assert.equal(probeRes.classification.tier, 'REPO_ANCHORED_PROBE')
    assert.equal(probeRes.classification.anchored, true)

    const auditSub = await client.callTool('unitflow_role_submit', {
      workflowId: 'wf_e2e1',
      leaseId: auditClaim.lease.leaseId,
      generation: auditClaim.lease.generation,
      submissionId: 'sub_audit_1',
      result: { verdict: 'ACCEPT', reason: 'Verified via unmodified repo test and isolated repo-anchored probe.', issues: [] },
    })
    assert.equal(auditSub.accepted, true)
    assert.equal(auditSub.terminalGate.terminalState, 'VERIFIED')
    assert.equal(auditSub.terminalGate.canDeliver, true)
    assert.equal(auditSub.terminalGate.auditIndependence.entityTier, 'E4')

    // 4. Inspect authenticated MCP Resources & run controller-only controlled export!
    const { resources } = await client.listResources()
    assert.ok(resources.some(r => r.uri === 'unitflow://workflow/wf_e2e1/status'))
    const statusRes = await client.readResource('unitflow://workflow/wf_e2e1/status')
    assert.equal(statusRes.phase, 'COMPLETE')

    const expRes = await client.callTool('unitflow_export', { workflowId: 'wf_e2e1', callerRole: 'controller' })
    assert.equal(expRes.exported, true)
    assert.equal(expRes.terminalState, 'VERIFIED')

    // Verify user's real repo now passes `node --test`!
    const liveTest = spawnSync(process.execPath, ['--test', 'test/calc.test.mjs'], { cwd: repoDir, encoding: 'utf8' })
    assert.equal(liveTest.status, 0, liveTest.stderr)
  } finally {
    await client.close()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('E2E-2: Pre-rework S_best survives destructive rework & restores atomically with full revalidation', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mproto-e2e2-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeSampleRepo(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    const start = coord.startWorkflow({
      workflowId: 'wf_e2e2',
      sourceRepoDir: repoDir,
      objective: 'Fix addTax and handle zero rate',
      immutableRequirements: [{ reqId: 'req_tax', text: 'addTax computes positive tax', mandatory: true }],
      maxWorkReturns: 1,
    })
    const ho1 = start.nextOffers[0]
    const c1 = coord.claimRole({ workflowId: 'wf_e2e2', handoffId: ho1.handoffId, entityId: 'exec_1', connectionId: 'c1' })
    await coord.executeSandboxTool({ workflowId: 'wf_e2e2', leaseId: c1.lease.leaseId, generation: c1.lease.generation, toolName: 'unitflow_edit', args: { filePath: 'src/calc.mjs', oldString: '1 - rate', newString: '1 + rate' } })
    const t1 = await coord.executeSandboxTool({ workflowId: 'wf_e2e2', leaseId: c1.lease.leaseId, generation: c1.lease.generation, toolName: 'unitflow_bash', args: { command: 'node --test test/calc.test.mjs' } })
    const s1 = await coord.submitRoleDeliverable({
      workflowId: 'wf_e2e2',
      leaseId: c1.lease.leaseId,
      generation: c1.lease.generation,
      submissionId: 's1',
      result: { outcome: 'PASS', summary: 'Fixed addTax', criteriaClaims: [{ criterion: 'addTax', result: 'ok', requirementId: 'req_tax', status: 'VERIFIED', artifactPaths: ['src/calc.mjs'], testCallIds: [t1.callId] }] },
    })
    const goodDigest = s1.candidateAdmission.integrityDigest
    assert.ok(goodDigest)

    // Auditor returns for rework on an edge case
    const c2 = coord.claimRole({ workflowId: 'wf_e2e2', handoffId: s1.nextRole.handoffId, entityId: 'auditor_1', connectionId: 'c2' })
    const s2 = await coord.submitRoleDeliverable({
      workflowId: 'wf_e2e2',
      leaseId: c2.lease.leaseId,
      generation: c2.lease.generation,
      submissionId: 's2',
      result: { verdict: 'RETURN', reason: 'Add edge case check for negative rate', issues: [{ reqId: 'req_tax', item: 'negative_rate', reason: 'Handle negative rate cleanly' }] },
    })
    assert.equal(s2.nextRole.role, 'result_work')

    // Rework BREAKS src/calc.mjs!
    const c3 = coord.claimRole({ workflowId: 'wf_e2e2', handoffId: s2.nextRole.handoffId, entityId: 'exec_rework', connectionId: 'c3' })
    await coord.executeSandboxTool({ workflowId: 'wf_e2e2', leaseId: c3.lease.leaseId, generation: c3.lease.generation, toolName: 'unitflow_write', args: { filePath: 'src/calc.mjs', content: 'export function addTax() { throw new Error("BROKEN_REWORK") }\n' } })
    const s3 = await coord.submitRoleDeliverable({
      workflowId: 'wf_e2e2',
      leaseId: c3.lease.leaseId,
      generation: c3.lease.generation,
      submissionId: 's3',
      result: { outcome: 'FAILED', summary: 'Broke calc during rework' },
    })

    // Second audit sees broken rework & hits maxWorkReturns -> finalize MUST restore S_best atomically!
    const c4 = coord.claimRole({ workflowId: 'wf_e2e2', handoffId: s3.nextRole.handoffId, entityId: 'auditor_2', connectionId: 'c4' })
    const s4 = await coord.submitRoleDeliverable({
      workflowId: 'wf_e2e2',
      leaseId: c4.lease.leaseId,
      generation: c4.lease.generation,
      submissionId: 's4',
      result: { verdict: 'RETURN', reason: 'Rework broke addTax', issues: [{ reqId: 'req_tax', item: 'broken', reason: 'Throws error' }] },
    })
    assert.equal(s4.terminalGate.canDeliver, true)
    assert.equal(s4.terminalGate.deliveredCandidate.snapshot.integrityDigest, goodDigest)
    const statusAfter = coord.getStatus('wf_e2e2')
    assert.equal(statusAfter.currentCandidateDigest, goodDigest, 'Working tree MUST be atomically restored to S_best!')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('E2E-3: Classic chain preplanning 3-state cold restart recovery + O2 versioned successor fission preserving STARTED_TASK_IMMUTABLE', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mproto-e2e3-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeSampleRepo(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    const start = coord.startWorkflow({
      workflowId: 'wf_e2e3',
      sourceRepoDir: repoDir,
      objective: 'Plan and fix addTax',
      activationMode: 'classic',
    })
    assert.equal(start.entryRole, 'preplanning')
    const cPre = coord.claimRole({ workflowId: 'wf_e2e3', handoffId: start.nextOffers[0].handoffId, entityId: 'planner_1', connectionId: 'cp' })
    const sPre = await coord.submitRoleDeliverable({
      workflowId: 'wf_e2e3',
      leaseId: cPre.lease.leaseId,
      generation: cPre.lease.generation,
      submissionId: 'sub_pre',
      result: { proposal: 'Fix src/calc.mjs', leaves: ['root'] },
    })
    assert.equal(sPre.nextRole.role, 'reviewer')

    // Cold restart BEFORE reviewer runs (MP-23!): MUST preserve draftReceived & resume reviewer without re-planning!
    const reopened = coord.reopenWorkflow({ workflowId: 'wf_e2e3', sourceRepoDir: repoDir })
    assert.equal(reopened.recovered, true)
    assert.equal(reopened.nextOffers.length, 1)
    assert.equal(reopened.nextOffers[0].role, 'reviewer')

    // Test O2 versioned successor repair subgraph preserving STARTED_TASK_IMMUTABLE (F16)
    const wf = coord.workflows.get('wf_e2e3')
    const splitRes = wf.fission.proposeSuccessorSubgraph({
      startedLeafId: 'leaf_root',
      frozenLeafFacts: { attempts: 2, regression: 'cross-module' },
      preSplitCandidateDigest: wf.workspace.baselineManifest.treeDigest,
      contractRev: 1,
      accRev: 1,
      inheritedReqIds: ['req_primary'],
      inheritedRepoAnchors: ['test/calc.test.mjs'],
      childrenSpecs: [
        { unitId: 'sub_parser', subsystem: 'parser', allowedPaths: ['src/parser'] },
        { unitId: 'sub_calc', subsystem: 'calc', allowedPaths: ['src/calc.mjs'] },
      ],
    })
    assert.equal(splitRes.created, true)
    assert.equal(splitRes.preservedStartedLeafImmutable, true)
    assert.equal(splitRes.subgraph.autoEscalateChildren, false, 'O2xO7: children must not auto-escalate')

    // Overlapping write scopes MUST be rejected to prevent residual coupling L leakage!
    const overlapRes = wf.fission.proposeSuccessorSubgraph({
      startedLeafId: 'leaf_root_2',
      frozenLeafFacts: {},
      preSplitCandidateDigest: wf.workspace.baselineManifest.treeDigest,
      contractRev: 1,
      accRev: 1,
      childrenSpecs: [
        { unitId: 'sub_a', subsystem: 'a', allowedPaths: ['src/calc.mjs'] },
        { unitId: 'sub_b', subsystem: 'b', allowedPaths: ['src/calc.mjs'] },
      ],
    })
    assert.equal(overlapRes.created, false)
    assert.equal(overlapRes.errorCode, 'FISSION_OVERLAPPING_WRITE_SCOPES')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
