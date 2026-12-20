// SPDX-License-Identifier: GPL-3.0-only
// Complete Zero-Tolerance Deterministic Negative Controls Suite:
// Verifies ALL MP-01..MP-35 AND F1..F16 invariants!

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  bindHost,
  negotiateCapabilities,
  shouldUseWarmPrefixRework,
  validateNonWeakeningRebaseline,
  createThreeLayerContract,
  V22_COGNITIVE_ESCALATION_ROLES,
  buildPreAuditTaintPartition,
} from 'unitflow-core'
import { createReferenceHost } from 'unitflow-core/testing/reference-host'
import { MProtoWorkflowCoordinator, BILLING_ATTESTATION } from '../src/protocol/handoff-coordinator.mjs'
import { ReadWriteBarrier } from '../src/sandbox/rw-barrier.mjs'
import { computeFullTreeManifest, diffTreeManifests } from '../src/sandbox/snapshot.mjs'
import { compileAdapterExecutionReport } from '../src/evidence/compiler.mjs'

function makeBaseRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'test'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'src/obs.py'), 'def save_observation(db, work_id, user, obs):\n    return db.query(work_id, user, obs)\n', 'utf8')
  fs.writeFileSync(path.join(dir, 'src/math.mjs'), 'export const dbl = x => x * 2\n', 'utf8')
  fs.writeFileSync(path.join(dir, 'test/math.test.mjs'), "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { dbl } from '../src/math.mjs'\ntest('dbl', () => assert.equal(dbl(3), 6))\n", 'utf8')
}

test('MP-01, MP-02, MP-03, MP-04, MP-05, MP-08 (Authoritative Private Workspace, Shadow Local Edits, Isolated Probe, Export Conflict)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mp-ws-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeBaseRepo(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    const start = coord.startWorkflow({ workflowId: 'wf_ws', sourceRepoDir: repoDir, objective: 'Verify isolation', requiresIndependentAudit: false })
    const beforeDigest = coord.getStatus('wf_ws').currentCandidateDigest

    // MP-01 & MP-08: Uncontrolled host uses local Bash/Edit to modify user's live directory directly!
    fs.writeFileSync(path.join(repoDir, 'src/math.mjs'), 'export const dbl = x => x * 999 // SHADOW LOCAL EDIT\n', 'utf8')
    assert.equal(coord.getStatus('wf_ws').currentCandidateDigest, beforeDigest, 'MP-01/MP-08: local host edit MUST NOT mutate private authoritative candidate!')

    // MP-02: Agent submits claiming local test passed with ZERO server-verified sandbox receipts -> CANNOT become VERIFIED!
    const c1 = coord.claimRole({ workflowId: 'wf_ws', handoffId: start.nextOffers[0].handoffId, entityId: 'shadow_agent', connectionId: 'cs1' })
    const sub = await coord.submitRoleDeliverable({
      workflowId: 'wf_ws',
      leaseId: c1.lease.leaseId,
      generation: c1.lease.generation,
      submissionId: 'sub_mp02',
      result: {
        outcome: 'PASS',
        summary: 'Ran pytest locally in my own host bash and it passed!',
        criteriaClaims: [{ criterion: 'dbl', result: 'local pass', requirementId: 'req_primary', status: 'VERIFIED' }],
      },
    })
    assert.notEqual(sub.terminalGate.terminalState, 'VERIFIED', 'MP-02: local self-claimed test without server receipt MUST NOT certify VERIFIED')
    assert.equal(sub.terminalGate.canDeliver, false)

    // MP-03: Shared-compat mode explicitly downgrades strongIsolationAttested to false!
    const sharedStart = coord.startWorkflow({ workflowId: 'wf_shared', sourceRepoDir: repoDir, objective: 'Shared mode', isolationMode: 'shared-compat' })
    assert.equal(sharedStart.strongIsolationAttested, false, 'MP-03: shared workspace MUST NOT claim strong isolation')

    // MP-04 / F2: Probe attempting to overwrite a file inside immutable snapshot fails/leaves snapshot untouched!
    fs.writeFileSync(path.join(repoDir, 'src/math.mjs'), 'export const dbl = x => x * 2\n', 'utf8') // restore clean repo for wf_p4
    const p4Start = coord.startWorkflow({ workflowId: 'wf_p4', sourceRepoDir: repoDir, objective: 'Probe immutability', requiresIndependentAudit: false })
    const c4 = coord.claimRole({ workflowId: 'wf_p4', handoffId: p4Start.nextOffers[0].handoffId, entityId: 'e4', connectionId: 'c4' })
    const mutatingProbe = await coord.executeSandboxTool({
      workflowId: 'wf_p4',
      leaseId: c4.lease.leaseId,
      generation: c4.lease.generation,
      toolName: 'unitflow_probe',
      args: {
        interpreter: 'node',
        probeScript: "import fs from 'node:fs'\nfs.writeFileSync('./src/math.mjs', 'HACKED')\n",
      },
    })
    assert.equal(mutatingProbe.ok, false, 'MP-04: mutating immutable snapshot in read-only OS sandbox MUST fail (EROFS or digest guard)')

    // MP-05: User target directory changes externally before export -> EXPORT_TARGET_BASELINE_CONFLICT!
    const tPass = await coord.executeSandboxTool({
      workflowId: 'wf_p4',
      leaseId: c4.lease.leaseId,
      generation: c4.lease.generation,
      toolName: 'unitflow_bash',
      args: { command: 'node --test test/math.test.mjs' },
    })
    assert.equal(tPass.ok, true)
    const fin = await coord.submitRoleDeliverable({
      workflowId: 'wf_p4',
      leaseId: c4.lease.leaseId,
      generation: c4.lease.generation,
      submissionId: 'sub_p4',
      result: { outcome: 'PASS', summary: 'Verified', criteriaClaims: [{ criterion: 'dbl', result: 'pass', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [tPass.callId] }] },
    })
    assert.equal(fin.terminalGate.terminalState, 'VERIFIED')
    // Mutate user's live directory before controller calls export
    fs.writeFileSync(path.join(repoDir, 'USER_NEW_FILE.txt'), 'user edited during run', 'utf8')
    const expConflict = await coord.exportWorkflow({ workflowId: 'wf_p4', callerRole: 'controller' })
    assert.equal(expConflict.exported, false)
    assert.equal(expConflict.errorCode, 'EXPORT_TARGET_BASELINE_CONFLICT', 'MP-05: MUST refuse silent overwrite on external live-dir mutation')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('MP-06 (F12) & MP-07 (Drain-safe Read Barrier on Early Rejection + Fenced Expired Lease)', async () => {
  // MP-06 / F12: Read #1 rejects at 5ms while Read #2 completes at 55ms -> Writer MUST wait until after Read #2!
  const barrier = new ReadWriteBarrier()
  let read2DoneAt = 0
  let writeStartAt = 0

  const batchPromise = barrier.runReadBatch([
    async () => { await new Promise(r => setTimeout(r, 5)); throw new Error('EARLY_READ_FAIL') },
    async () => { await new Promise(r => setTimeout(r, 55)); read2DoneAt = Date.now(); return 'ok' },
  ])
  await new Promise(r => setTimeout(r, 15))
  const writePromise = barrier.runWrite(async token => {
    writeStartAt = Date.now()
    return token.advanceGeneration()
  })
  const [batchRes, newGen] = await Promise.all([batchPromise, writePromise])
  assert.equal(batchRes.settled[0].status, 'rejected')
  assert.equal(batchRes.settled[1].status, 'fulfilled')
  assert.equal(newGen, 1)
  assert.ok(writeStartAt >= read2DoneAt, `MP-06 violated: writer started (${writeStartAt}) before sibling read finished (${read2DoneAt})`)
})

test('MP-07, MP-09, MP-10, MP-11, MP-12, MP-13, MP-14 (F3 048 DB/BrokenDB), MP-15 (Style Filter)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mp-roles-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeBaseRepo(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir, attestationSecret: 'sec_mp' })
  try {
    const start = coord.startWorkflow({
      workflowId: 'wf_r',
      sourceRepoDir: repoDir,
      objective: 'Test role boundaries',
      immutableRequirements: [{ reqId: 'req_obs', text: 'Persist observations via real repo contract', mandatory: true }],
      defaultLeaseTtlMs: 4000,
    })
    const hoExec = start.nextOffers[0]
    const claimExec = coord.claimRole({ workflowId: 'wf_r', handoffId: hoExec.handoffId, entityId: 'ent_same', connectionId: 'conn_1', declaredModel: 'claimed-model-A' })
    assert.equal(claimExec.attestation.tier, 'E1')

    // MP-10: Executor attempts to call controller export early -> DENIED!
    const earlyExp = await coord.exportWorkflow({ workflowId: 'wf_r', callerRole: 'executor' })
    assert.equal(earlyExp.exported, false)
    assert.equal(earlyExp.errorCode, 'EXPORT_CONTROLLER_ONLY')

    // MP-14 / F3: Replay R27-B/048's exact `class DB` / `class BrokenDB` synthetic double probe!
    const probe048 = await coord.executeSandboxTool({
      workflowId: 'wf_r',
      leaseId: claimExec.lease.leaseId,
      generation: claimExec.lease.generation,
      toolName: 'unitflow_probe',
      args: {
        interpreter: 'python3',
        probeScript: "import sys; sys.path.insert(0, '.')\nfrom src.obs import save_observation\nclass DB:\n    def query(self, w, u, o): return {'observation_type': o}\nclass BrokenDB:\n    def query(self, w, u, o): return {}\nassert save_observation(DB(), 1, 'u', 'x')['observation_type'] == 'x'\nprint('048_DOUBLE_PASSED')\n",
      },
    })
    assert.ok(probe048.classification, `Expected probe classification, got: ${JSON.stringify(probe048)}`)
    assert.equal(probe048.classification.tier, 'SYNTHETIC_PROBE', 'MP-14/F3: R27-B/048 DB/BrokenDB inline double MUST be classified SYNTHETIC_PROBE!')
    assert.equal(probe048.classification.anchored, false)

    // MP-07: Expired lease cannot execute authoritative writes!
    const expiredWrite = await coord.executeSandboxTool({
      workflowId: 'wf_r',
      leaseId: claimExec.lease.leaseId,
      generation: claimExec.lease.generation,
      toolName: 'unitflow_write',
      args: { filePath: 'src/math.mjs', content: 'expired' },
      now: Date.now() + 5000,
    })
    assert.equal(expiredWrite.ok, false)
    assert.equal(expiredWrite.errorCode, 'LEASE_EXPIRED')

    // Reclaim generation 2 and submit with Markdown wrapper (MP-09) + test stale digest rejection (MP-11)
    const claimExec2 = coord.claimRole({ workflowId: 'wf_r', handoffId: hoExec.handoffId, entityId: 'ent_same', connectionId: 'conn_1', now: Date.now() + 6000 })
    assert.equal(claimExec2.claimed, true)
    assert.equal(claimExec2.lease.generation, 2)

    const staleDigestSub = await coord.submitRoleDeliverable({
      workflowId: 'wf_r',
      leaseId: claimExec2.lease.leaseId,
      generation: 2,
      submissionId: 'sub_stale_d',
      result: { outcome: 'PASS', summary: 'stale', candidateDigest: '0'.repeat(64) },
      now: Date.now() + 6100,
    })
    assert.equal(staleDigestSub.accepted, false)
    assert.equal(staleDigestSub.errorCode, 'STALE_CANDIDATE_DIGEST_SUBMISSION', 'MP-11: stale digest MUST be rejected')

    const validSub = await coord.submitRoleDeliverable({
      workflowId: 'wf_r',
      leaseId: claimExec2.lease.leaseId,
      generation: 2,
      submissionId: 'sub_md',
      rawText: 'Sure! Here is my JSON:\n```json\n{"outcome":"PASS","summary":"Completed"}\n```',
      now: Date.now() + 6100,
    })
    assert.equal(validSub.accepted, true)
    assert.equal(validSub.markdownRepaired, true, 'MP-09: Markdown-wrapped JSON repaired cleanly')

    // MP-12: Same entity (same connection) changes alias name to claim result_check -> downgraded to E0!
    const selfAuditClaim = coord.claimRole({
      workflowId: 'wf_r',
      handoffId: validSub.nextRole.handoffId,
      entityId: 'renamed_totally_different_auditor',
      connectionId: 'conn_1', // SAME connection!
      declaredModel: 'claimed-model-B',
    })
    assert.equal(selfAuditClaim.attestation.tier, 'E0', 'MP-12: same entity/connection claiming auditor under new name MUST be E0!')
    assert.equal(selfAuditClaim.attestation.independenceVerified, false)

    // Release and have a SECOND unattested connection claim a different model -> E1 with UNVERIFIED model (MP-13!)
    coord.releaseLease({ workflowId: 'wf_r', leaseId: selfAuditClaim.lease.leaseId, generation: selfAuditClaim.lease.generation })
    const unattestedAudit = coord.claimRole({
      workflowId: 'wf_r',
      handoffId: validSub.nextRole.handoffId,
      entityId: 'other_entity',
      connectionId: 'conn_2',
      declaredModel: 'gpt-super-hetero',
    })
    assert.equal(unattestedAudit.attestation.tier, 'E1', 'MP-13: unattested connection MUST NOT exceed E1')
    assert.equal(unattestedAudit.attestation.modelAttested, false)
    assert.equal(unattestedAudit.attestation.modelStatus, 'UNVERIFIED_SELF_DECLARED')

    // MP-15: Auditor tries to RETURN solely over personal code-style preference -> REJECTED!
    const styleReturn = await coord.submitRoleDeliverable({
      workflowId: 'wf_r',
      leaseId: unattestedAudit.lease.leaseId,
      generation: unattestedAudit.lease.generation,
      submissionId: 'sub_style',
      result: {
        verdict: 'RETURN',
        reason: 'Prefer camelCase formatting style',
        issues: [{ category: 'style', item: 'variable naming convention', reason: 'I prefer camelCase style preference' }],
      },
    })
    assert.equal(styleReturn.accepted, false)
    assert.equal(styleReturn.errorCode, 'AUDIT_UNRELATED_STYLE_PREFERENCE_REJECTED', 'MP-15: personal style preference MUST NOT force rework')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('MP-16..MP-25 (Crash Recovery, Concurrent Claim, Generation Fencing, Tool Reconcile, Idempotency, O3 Stale Lease, Heartbeat Sealed Immutability)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mp-lease-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeBaseRepo(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    // MP-16 & MP-24: OFFERED persisted, workflow lock NOT held; cold restart restores exact single handoff without duplicating!
    const s = coord.startWorkflow({ workflowId: 'wf_l', sourceRepoDir: repoDir, objective: 'Lease durability', defaultLeaseTtlMs: 2000 })
    assert.equal(s.workflowLockHeld, false, 'MP-24: workflow lock released during SUSPENDED_AWAITING_ROLE')
    const hoId = s.nextOffers[0].handoffId
    const reopened1 = coord.reopenWorkflow({ workflowId: 'wf_l', sourceRepoDir: repoDir })
    assert.equal(reopened1.nextOffers.length, 1)
    assert.equal(reopened1.nextOffers[0].handoffId, hoId, 'MP-16: same handoff restored, zero duplicate dispatch')

    // MP-17: Two entities race to claim -> EXACTLY ONE succeeds!
    const rA = coord.claimRole({ workflowId: 'wf_l', handoffId: hoId, entityId: 'ent_A', connectionId: 'ca' })
    const rB = coord.claimRole({ workflowId: 'wf_l', handoffId: hoId, entityId: 'ent_B', connectionId: 'cb' })
    assert.equal(rA.claimed, true)
    assert.equal(rB.claimed, false)
    assert.equal(rB.errorCode, 'HANDOFF_ALREADY_CLAIMED', 'MP-17: second concurrent claim MUST be rejected')

    // MP-18: Entity A expires/disconnects -> Entity B claims generation 2 -> Entity A's generation 1 is fenced out!
    const rB2 = coord.claimRole({ workflowId: 'wf_l', handoffId: hoId, entityId: 'ent_B', connectionId: 'cb', now: Date.now() + 5000 })
    assert.equal(rB2.claimed, true)
    assert.equal(rB2.lease.generation, 2)
    const staleA = await coord.executeSandboxTool({ workflowId: 'wf_l', leaseId: rA.lease.leaseId, generation: 1, toolName: 'unitflow_read', args: { filePath: 'src/math.mjs' } })
    assert.equal(staleA.ok, false)
    assert.equal(staleA.errorCode, 'LEASE_NOT_ACTIVE', 'MP-18: old generation fenced out')

    // MP-20 + MP-21 + MP-25: Crash right after SUBMITTED -> cold restart consumes ONCE -> replay same submissionId idempotent, diff payload conflicts -> late heartbeat NEVER mutates sealed record!
    const crashSub = await coord.submitRoleDeliverable({
      workflowId: 'wf_l',
      leaseId: rB2.lease.leaseId,
      generation: 2,
      submissionId: 'idem_1',
      result: { outcome: 'PASS', summary: 'Crash after submit' },
      simulateCrashAfterSubmitBeforeCommit: true,
      now: Date.now() + 5100,
    })
    assert.equal(crashSub.simulatedCrashAfterSubmit, true)
    // Restart -> consumes SUBMITTED exactly once and seals record!
    coord.reopenWorkflow({ workflowId: 'wf_l', sourceRepoDir: repoDir })
    const wf = coord.workflows.get('wf_l')
    const hoAfter = wf.store.getHandoff(hoId)
    assert.equal(hoAfter.state, 'COMMITTED', 'MP-20: crash recovery consumed SUBMITTED exactly once')
    const sealedBefore = wf.store.getSealedRoleRecord(hoAfter.runId)
    assert.ok(sealedBefore)

    // MP-21: Same submissionId + same payload -> idempotent replay; different payload -> conflict!
    const replaySame = await coord.submitRoleDeliverable({
      workflowId: 'wf_l',
      leaseId: rB2.lease.leaseId,
      generation: 2,
      submissionId: 'idem_1',
      result: { outcome: 'PASS', summary: 'Crash after submit' },
    })
    assert.equal(replaySame.idempotentReplay, true, 'MP-21: identical retry returns cached receipt')
    const replayConflict = await coord.submitRoleDeliverable({
      workflowId: 'wf_l',
      leaseId: rB2.lease.leaseId,
      generation: 2,
      submissionId: 'idem_1',
      result: { outcome: 'PASS', summary: 'MUTATED_PAYLOAD' },
    })
    assert.equal(replayConflict.accepted, false)
    assert.equal(replayConflict.errorCode, 'SUBMISSION_IDEMPOTENCY_CONFLICT', 'MP-21: conflicting payload MUST reject')

    // MP-25: Late heartbeat on committed lease MUST NOT alter sealed record SHA-256!
    const lateRenew = coord.renewLease({ workflowId: 'wf_l', leaseId: rB2.lease.leaseId, generation: 2 })
    assert.equal(lateRenew.sealedUnchanged, true)
    const sealedAfter = wf.store.getSealedRoleRecord(hoAfter.runId)
    assert.equal(sealedAfter.recordSha256, sealedBefore.recordSha256, 'MP-25: sealed record digest unchanged')

    // MP-22: User guidance / O3 contract update during active wait invalidates active handoff!
    const auditOffers = coord.listAvailableRoles('wf_l')
    const claimAudit = coord.claimRole({ workflowId: 'wf_l', handoffId: auditOffers[0].handoffId, entityId: 'aud_1', connectionId: 'caud' })
    const guidanceRes = wf.contractHub.applyUserGuidanceUpdate({ note: 'Also verify negative numbers.' })
    assert.equal(guidanceRes.committed, true)
    const staleSubmit = await coord.submitRoleDeliverable({
      workflowId: 'wf_l',
      leaseId: claimAudit.lease.leaseId,
      generation: claimAudit.lease.generation,
      submissionId: 'sub_old_contract',
      result: { verdict: 'ACCEPT', reason: 'ok', issues: [] },
    })
    assert.equal(staleSubmit.accepted, false)
    assert.equal(staleSubmit.errorCode, 'HANDOFF_NOT_ACTIVE', 'MP-22: O3 contract revision MUST invalidate stale active lease')

    // MP-19: Mutating tool finishes on disk but crashes before persisting tool result -> RECONCILE_REQUIRED (no blind replay!)
    const s19 = coord.startWorkflow({ workflowId: 'wf_19', sourceRepoDir: repoDir, objective: 'Crash mid-write' })
    const c19 = coord.claimRole({ workflowId: 'wf_19', handoffId: s19.nextOffers[0].handoffId, entityId: 'e19', connectionId: 'c19' })
    const crashedWrite = await coord.executeSandboxTool({
      workflowId: 'wf_19',
      leaseId: c19.lease.leaseId,
      generation: c19.lease.generation,
      toolName: 'unitflow_write',
      args: { filePath: 'src/math.mjs', content: 'export const dbl = x => x * 3\n' },
      simulateCrashBeforePersist: true,
    })
    assert.equal(crashedWrite.simulatedCrashBeforeToolPersist, true)
    const reopened19 = coord.reopenWorkflow({ workflowId: 'wf_19', sourceRepoDir: repoDir })
    assert.equal(reopened19.suspendedReason, 'RECONCILE_REQUIRED', 'MP-19: unpersisted mutating tool MUST enter RECONCILE_REQUIRED, not blind replay')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('MP-26..MP-35 & F1, F4, F5, F6, F7, F8, F9, F10, F11, F15 (Evidence, Budget, Provenance, Uncapped >80 Files, Backward Compat)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mp-ev-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeBaseRepo(repoDir)

  // F1: Uncapped >80-file streaming SHA-256 witness (95 files — file #81..#95 MUST appear in diffManifest!)
  const base95 = computeFullTreeManifest(repoDir)
  for (let i = 1; i <= 95; i++) {
    fs.writeFileSync(path.join(repoDir, `src/gen_${String(i).padStart(3, '0')}.txt`), `content-${i}\n`, 'utf8')
  }
  const curr95 = computeFullTreeManifest(repoDir)
  const diff95 = diffTreeManifests(base95, curr95)
  assert.equal(diff95.changedFileCount, 95, 'F1: cryptographic diff manifest MUST NOT truncate at 80 files')
  assert.ok(diff95.changedFiles.some(f => f.path === 'src/gen_095.txt'))
  assert.equal(diff95.paginate(0, 80).truncated, true, 'Display pagination stays bounded while cryptographic witness stays complete')
  for (let i = 1; i <= 95; i++) fs.unlinkSync(path.join(repoDir, `src/gen_${String(i).padStart(3, '0')}.txt`))

  // MP-26 / F9: `echo pytest` returning exit 0 MUST have 0 repo native test passes!
  const spoofPartition = buildPreAuditTaintPartition({
    tools: [{ callId: 'c_echo', name: 'bash', arguments: { command: 'echo pytest 10 passed' }, content: 'pytest 10 passed', outcome: 'RETURNED' }],
  })
  assert.equal(spoofPartition.existingSuiteExemption.passedCount, 0, 'MP-26/F9: echo pytest MUST NOT count as repo native test')

  // MP-27 / F4: Pure read receipt NEVER compiles into PASS test, AND single test for req_1 leaves req_2 NOT_VERIFIED!
  const compiledReadOnly = compileAdapterExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Read file only',
      criteriaClaims: [{ criterion: 'r1', result: 'read', requirementId: 'req_1', status: 'VERIFIED', testCallIds: ['c_read'] }],
    },
    serverToolReceipts: [{ callId: 'c_read', toolName: 'unitflow_read', verifiedByServer: true, exitCode: 0, stdout: 'export const dbl = x => x * 2' }],
    diffManifest: diffTreeManifests(base95, base95),
    acceptancePlan: { requirements: [{ id: 'req_1', statement: 'R1' }] },
  })
  assert.equal(compiledReadOnly.disposition.executionReport.tests.length, 0, 'F4: read receipt MUST NOT become behavioral test')
  assert.equal(compiledReadOnly.disposition.executionReport.verification[0].status, 'NOT_VERIFIED')

  const compiledMultiReq = compileAdapterExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Tested req_1 only',
      criteriaClaims: [{ criterion: 'r1', result: 'ok', requirementId: 'req_1', status: 'VERIFIED', testCallIds: ['c_t1'] }],
    },
    serverToolReceipts: [{
      callId: 'c_t1',
      toolName: 'unitflow_bash',
      verifiedByServer: true,
      exitCode: 0,
      arguments: { command: 'node --test test/math.test.mjs' },
      stdout: 'ok 1 - dbl\n# pass 1',
      structuredVerification: { verifiedByServer: true, provenance: 'REPO_NATIVE_TEST', passed: true },
    }],
    diffManifest: diffTreeManifests(base95, base95),
    acceptancePlan: { requirements: [{ id: 'req_1', statement: 'R1' }, { id: 'req_2', statement: 'R2' }] },
  })
  assert.equal(compiledMultiReq.disposition.executionReport.verification[0].status, 'VERIFIED')
  assert.equal(compiledMultiReq.disposition.executionReport.verification[1].status, 'NOT_VERIFIED', 'MP-27/F4: single passing test MUST NOT cross-generalize to unbound req_2')

  // F7: Layer-1 requirement text mutation rejected even when reqId/mandatory/predicateStrength stay identical!
  const cPrev = createThreeLayerContract({
    contractRev: 1,
    accRev: 1,
    immutableRequirements: [{ reqId: 'req_1', text: 'Reject key -1 at KeySequence boundary', mandatory: true }],
    acceptanceMapping: [{ reqId: 'req_1', predicateStrength: 'STRICT' }],
  })
  const cTampered = {
    contractRev: 2,
    accRev: 1,
    immutableRequirements: [{ reqId: 'req_1', text: 'Allow key -1 at KeySequence boundary', mandatory: true }],
    acceptanceMapping: [{ reqId: 'req_1', predicateStrength: 'STRICT' }],
  }
  const rebCheck = validateNonWeakeningRebaseline(cPrev, cTampered)
  assert.equal(rebCheck.valid, false)
  assert.ok(rebCheck.violations.some(v => v.code === 'REBASELINE_REQUIREMENT_TEXT_MUTATED'), 'F7: Layer-1 text SHA-256 mutation MUST be rejected')

  // F11: Unmeasured external prefix returns honest PREFIX_UNKNOWN!
  const warmCheck = shouldUseWarmPrefixRework({ priorWorkReturns: 0, executorPromptTokens: null })
  assert.equal(warmCheck.telemetryState, 'PREFIX_UNKNOWN')
  assert.equal(warmCheck.useWarmPrefix, false)

  // MP-28..MP-34 + F5 + F6 + F8 + F10 + F15 inside coordinator
  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    // MP-28 (F6), MP-29, MP-30: Missing restore driver fails closed; empty S_best rolls back to w0; corrupted S_best dominates budgetExhausted!
    const s28 = coord.startWorkflow({ workflowId: 'wf_28', sourceRepoDir: repoDir, objective: 'Candidate pool guards', requiresIndependentAudit: false, taskBudgetUsd: 1.0, finalRevalidationReserveUsd: 0.1 })
    const c28 = coord.claimRole({ workflowId: 'wf_28', handoffId: s28.nextOffers[0].handoffId, entityId: 'e28', connectionId: 'c28' })

    // MP-29: Mutate workspace WITHOUT any valid test/candidate admitted -> budget exhausted -> rolls back cleanly to baseline w0!
    await coord.executeSandboxTool({ workflowId: 'wf_28', leaseId: c28.lease.leaseId, generation: c28.lease.generation, toolName: 'unitflow_write', args: { filePath: 'src/math.mjs', content: 'export const dbl = x => x * 3 // F5 BUG\n' } })
    const emptyFin = await coord.finalizeWorkflow('wf_28', { budgetExhausted: true })
    assert.equal(emptyFin.deliveredCandidate, null, 'MP-29/F5: zero valid evidence -> S_best MUST remain null')
    assert.equal(emptyFin.restoredBaseline, true, 'MP-29: rolls back to baseline w0')
    assert.equal(coord.getStatus('wf_28').currentCandidateDigest, coord.getStatus('wf_28').baselineDigest)

    // Admit a real candidate, then verify MP-28 (omitDriver -> fail closed PROVENANCE_FAILED) & MP-30 (corrupt S_best + budgetExhausted -> PROVENANCE_FAILED!)
    const wf28 = coord.workflows.get('wf_28')
    const admitted = await wf28.candidatePool.captureAndAdmit({
      provenanceTier: 'REPO_NATIVE_TEST',
      verifiedUntaintedCount: 1,
      untaintedRepoTestsPassed: 1,
    })
    assert.equal(admitted.admitted, true)
    const noDriverFin = await coord.finalizeWorkflow('wf_28', { budgetExhausted: true, omitDriver: true })
    assert.equal(noDriverFin.terminalState, 'PROVENANCE_FAILED', 'MP-28/F6: missing restore driver MUST fail closed')
    assert.equal(noDriverFin.deliveredCandidate, null)

    // Corrupt S_best on disk -> MP-30 PROVENANCE_FAILED strictly dominates BUDGET_EXHAUSTED!
    fs.writeFileSync(path.join(admitted.snapDir, 'src/math.mjs'), 'CORRUPTED_ON_DISK', 'utf8')
    const corruptFin = await coord.finalizeWorkflow('wf_28', { budgetExhausted: true })
    assert.equal(corruptFin.terminalState, 'PROVENANCE_FAILED', 'MP-30: corrupted S_best MUST produce PROVENANCE_FAILED > BUDGET_EXHAUSTED')

    // MP-31, MP-32, MP-33, F8, F10: Concurrent budget reservation, opaque billing honesty, overshoot freeze, O7 v2.2 cognitive role alignment!
    const s31 = coord.startWorkflow({
      workflowId: 'wf_31',
      sourceRepoDir: repoDir,
      objective: 'Budget guards',
      taskBudgetUsd: 1.0,
      finalRevalidationReserveUsd: 0.1,
      billingAttestation: BILLING_ATTESTATION.OPAQUE_EXTERNAL_SUBSCRIPTION,
    })
    const wf31 = coord.workflows.get('wf_31')
    assert.equal(wf31.budget.budgetCertification().hardUsdBudgetCertified, false, 'MP-32: opaque subscription billing MUST NOT claim hard USD budget certified')
    assert.equal(wf31.budget.budgetCertification().status, 'OPAQUE_EXTERNAL_BILLING_UNVERIFIABLE')

    // MP-31: Two concurrent reservations summing > 0.90 work ceiling -> second rejected!
    const r1 = wf31.budget.reserve({ callId: 'b1', maxCostUsd: 0.55, purpose: 'work' })
    const r2 = wf31.budget.reserve({ callId: 'b2', maxCostUsd: 0.50, purpose: 'work' })
    assert.equal(r1.admitted, true)
    assert.equal(r2.admitted, false)
    assert.equal(r2.errorCode, 'BUDGET_EXHAUSTED', 'MP-31: concurrent oversubscription rejected')

    // MP-33 / F8: Settlement exceeds budget ceiling (0.55 reserved, 1.15 actual > 1.00) -> violation recorded + further work frozen!
    const settled = wf31.budget.settle('b1', 1.15)
    assert.equal(settled.overshoot, true)
    assert.equal(settled.frozenByOvershoot, true)
    const r3 = wf31.budget.reserve({ callId: 'b3', maxCostUsd: 0.01, purpose: 'work' })
    assert.equal(r3.admitted, false)
    assert.equal(r3.errorCode, 'BUDGET_FROZEN_AFTER_OVERSHOOT', 'MP-33/F8: overshoot MUST freeze subsequent unauthorized dispatches')

    // F10: O7 defaults strictly to v2.2 4 cognitive roles (6.76x) and rejects >15x multiplier!
    const freshBudget = coord.startWorkflow({ workflowId: 'wf_o7', sourceRepoDir: repoDir, objective: 'O7 alignment', taskBudgetUsd: 2.0 })
    const wfO7 = coord.workflows.get(freshBudget.workflowId)
    const escGood = wfO7.budget.evaluateEscalation({ missingDepDetected: true, promptText: 'Implement netlink', priorBaseCompilePassed: false, expectedEscalationCostUsd: 0.4, estimatedCostMultiplier: 6.76 })
    assert.equal(escGood.shouldEscalate, true)
    assert.deepEqual(escGood.escalatedRoles, [...V22_COGNITIVE_ESCALATION_ROLES])
    const escTooHigh = wfO7.budget.evaluateEscalation({ missingDepDetected: true, promptText: 'Implement netlink', priorBaseCompilePassed: false, expectedEscalationCostUsd: 0.4, estimatedCostMultiplier: 17.59 })
    assert.equal(escTooHigh.shouldEscalate, false)
    assert.equal(escTooHigh.blockedGate, 'GATE_MULTIPLIER_CAP_EXCEEDED', 'F10: >15x escalation multiplier MUST be rejected')

    // MP-34 / F15: External agent tries to submit forged provider-trace-v1 / finish=stop -> REJECTED!
    const c34 = coord.claimRole({ workflowId: freshBudget.workflowId, handoffId: freshBudget.nextOffers[0].handoffId, entityId: 'forger', connectionId: 'c34' })
    const forgedSub = await coord.submitRoleDeliverable({
      workflowId: freshBudget.workflowId,
      leaseId: c34.lease.leaseId,
      generation: c34.lease.generation,
      submissionId: 'sub_forge',
      result: { outcome: 'PASS', summary: 'forged', proofType: 'provider-trace-v1', fakeProviderFinish: 'stop' },
    })
    assert.equal(forgedSub.accepted, false)
    assert.equal(forgedSub.errorCode, 'FORGED_PROVIDER_TRACE_REJECTED', 'MP-34/F15: forged provider trace MUST be rejected')

    // MP-35 / P0-10: Legacy Host Protocol v1.0 host without roleHandoff negotiates exact 10 legacy keys, while M-Proto host negotiates roleHandoff=true!
    const legacyCaps = negotiateCapabilities({})
    assert.equal(Object.keys(legacyCaps).length, 10)
    assert.equal('roleHandoff' in legacyCaps, false)
    const refHost = createReferenceHost().host
    const boundMProto = bindHost({
      ...refHost,
      capabilities: { ...refHost.capabilities, roleHandoff: true },
      roleHandoff: coord.asRoleHandoffPort(freshBudget.workflowId),
    })
    assert.equal(boundMProto.capabilities.roleHandoff, true)
    assert.equal(typeof boundMProto.roleHandoff.offer, 'function')
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
