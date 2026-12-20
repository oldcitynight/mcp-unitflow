// SPDX-License-Identifier: GPL-3.0-only
// Verification Suite for:
//   1. Cross-platform CoW probing, fallback precopy, requireCow fail-closed, and roMountDeps (node_modules)
//   2. Optional split-host `direct-remote` mode (zero upfront full-tree copy + lazy backup rollback + in-place export)
//   3. Live MCP stdio notifications, UI view-model passthrough Resources/Tools, and Guarded Plugin Config API
//   4. Live HTTP + SSE Control API (`GET /v1/capabilities`, `GET /v1/workflows/:id/ui`, `PATCH /v1/config`, `GET /v1/events/stream`, `POST /v1/workflows/:id/actions`)

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { probeCowCapabilities, materializeTreeWithStrategy } from '../src/sandbox/cow-materializer.mjs'
import { MProtoWorkflowCoordinator } from '../src/protocol/handoff-coordinator.mjs'
import { MProtoControlApiServer } from '../src/bridge/control-api.mjs'
import { StdioMcpClient } from './sim-mcp-client.mjs'

function makeRepoWithDeps(dir) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'test'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'node_modules/fake-dep'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'node_modules/fake-dep/index.mjs'), 'export const DEP_FACTOR = 10\n', 'utf8')
  fs.writeFileSync(path.join(dir, 'src/app.mjs'), 'import { DEP_FACTOR } from "../node_modules/fake-dep/index.mjs"\nexport const scale = x => x * DEP_FACTOR\n', 'utf8')
  fs.writeFileSync(path.join(dir, 'test/app.test.mjs'), "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { scale } from '../src/app.mjs'\ntest('scale', () => assert.equal(scale(3), 30))\n", 'utf8')
}

test('CoW-1: Cross-platform CoW probe, deterministic precopy fallback, requireCow fail-closed, and bwrap roMountDeps without copying node_modules', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-cow1-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeRepoWithDeps(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    const probe = probeCowCapabilities(repoDir, sandboxDir)
    assert.equal(probe.platform, process.platform)
    assert.equal(typeof probe.ficloneSupported, 'boolean')
    assert.ok(['linux-ficlone-reflink', 'darwin-apfs-clonefile', 'win32-refs-blockclone', 'precopy-streaming'].includes(probe.recommendedTier))

    // If current FS (/tmp tmpfs) does not support FICLONE, requireCow=true MUST fail closed cleanly!
    if (!probe.ficloneSupported) {
      assert.throws(() => materializeTreeWithStrategy(repoDir, path.join(tmp, 'strict_cow'), { strategy: 'cow', requireCow: true }), err => err.code === 'COW_UNSUPPORTED_ON_FILESYSTEM')
    }

    // Start in `private-cow` (auto-falls back to precopy on non-CoW FS) with roMountDeps=['node_modules']!
    const started = coord.startWorkflow({
      workflowId: 'wf_cow',
      sourceRepoDir: repoDir,
      objective: 'Verify roMountDeps read-only bind inside sandbox',
      isolationMode: 'private-cow',
      roMountDeps: ['node_modules'],
    })
    assert.equal(started.strongIsolationAttested, true)
    assert.ok(started.roMountDeps.includes('node_modules'))

    // node_modules MUST NOT have been physically copied into baseline_w0 or work_candidate!
    const wf = coord.workflows.get('wf_cow')
    assert.equal(fs.existsSync(path.join(wf.workspace.baselineDir, 'node_modules')), false, 'node_modules must NOT be copied into baseline_w0')
    assert.equal(fs.existsSync(path.join(wf.workspace.workDir, 'node_modules')), false, 'node_modules must NOT be copied into work_candidate')

    // Yet when running `node --test test/app.test.mjs` inside bwrap sandbox, node_modules IS read-only mounted and tests PASS!
    const c1 = coord.claimRole({ workflowId: 'wf_cow', handoffId: started.nextOffers[0].handoffId, entityId: 'e_cow', connectionId: 'c_cow' })
    const testRes = await coord.executeSandboxTool({
      workflowId: 'wf_cow',
      leaseId: c1.lease.leaseId,
      generation: c1.lease.generation,
      toolName: 'unitflow_bash',
      args: { command: 'node --test test/app.test.mjs' },
    })
    if (wf.workspace.bwrapInfo.available) {
      assert.equal(testRes.ok, true, `Expected ro-mounted node_modules test to pass inside bwrap: ${testRes.stderr}`)
      assert.equal(testRes.structuredVerification.provenance, 'REPO_NATIVE_TEST')
      // Attempting to mutate read-only mounted node_modules MUST fail!
      const tamperDep = await coord.executeSandboxTool({
        workflowId: 'wf_cow',
        leaseId: c1.lease.leaseId,
        generation: c1.lease.generation,
        toolName: 'unitflow_bash',
        args: { command: 'echo hacked > node_modules/fake-dep/index.mjs' },
      })
      assert.equal(tamperDep.ok, false, 'ro-mounted node_modules MUST be read-only inside bwrap')
    }
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Remote-1: Optional `direct-remote` mode avoids full-tree copy, uses lazy backup rollback on empty S_best, and certifies in-place remote export', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-remote1-'))
  const repoDir = path.join(tmp, 'remote_repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeRepoWithDeps(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  try {
    // 1. Rollback test in direct-remote mode (zero upfront copy, explicit external host isolation attestation!)
    const s1 = coord.startWorkflow({
      workflowId: 'wf_rem_rb',
      sourceRepoDir: repoDir,
      objective: 'Remote lazy rollback check',
      isolationMode: 'direct-remote',
      remoteHostIsolated: true,
      requiresIndependentAudit: false,
    })
    assert.equal(s1.fullCopyAvoided, true)
    assert.equal(s1.strongIsolationAttested, true)
    assert.equal(s1.isolationAttestation.storageIsolationVerified, false)
    assert.equal(s1.isolationAttestation.externalHostIsolationDeclared, true)
    assert.equal(s1.materializationTier, 'direct-remote-lazy-w0')
    const wf1 = coord.workflows.get('wf_rem_rb')
    assert.equal(fs.existsSync(wf1.workspace.baselineDir), false, 'direct-remote MUST NOT create full physical baseline_w0 copy!')

    const c1 = coord.claimRole({ workflowId: 'wf_rem_rb', handoffId: s1.nextOffers[0].handoffId, entityId: 'rem_e1', connectionId: 'r1' })
    await coord.executeSandboxTool({ workflowId: 'wf_rem_rb', leaseId: c1.lease.leaseId, generation: c1.lease.generation, toolName: 'unitflow_write', args: { filePath: 'src/app.mjs', content: 'BROKEN\n' } })
    await coord.executeSandboxTool({ workflowId: 'wf_rem_rb', leaseId: c1.lease.leaseId, generation: c1.lease.generation, toolName: 'unitflow_write', args: { filePath: 'src/temp_added.mjs', content: 'TEMP\n' } })
    assert.equal(fs.existsSync(path.join(wf1.workspace.baselineLazyDir, 'src/app.mjs')), true, 'Lazy backup saved mutated original file')

    // Exhaust budget with empty S_best -> rolls back remote repo cleanly to exact w0!
    const finRb = await coord.finalizeWorkflow('wf_rem_rb', { budgetExhausted: true })
    assert.equal(finRb.restoredBaseline, true)
    assert.equal(fs.existsSync(path.join(repoDir, 'src/temp_added.mjs')), false, 'Added file removed on rollback')
    assert.equal(coord.getStatus('wf_rem_rb').currentCandidateDigest, s1.baselineDigest)

    // 2. Happy-path verified in-place certification in direct-remote mode
    const s2 = coord.startWorkflow({
      workflowId: 'wf_rem_ok',
      sourceRepoDir: repoDir,
      objective: 'Remote verified in-place delivery',
      isolationMode: 'direct-remote',
      requiresIndependentAudit: false,
    })
    const c2 = coord.claimRole({ workflowId: 'wf_rem_ok', handoffId: s2.nextOffers[0].handoffId, entityId: 'rem_e2', connectionId: 'r2' })
    const t2 = await coord.executeSandboxTool({ workflowId: 'wf_rem_ok', leaseId: c2.lease.leaseId, generation: c2.lease.generation, toolName: 'unitflow_bash', args: { command: 'node --test test/app.test.mjs' } })
    assert.equal(t2.ok, true)
    const sub2 = await coord.submitRoleDeliverable({
      workflowId: 'wf_rem_ok',
      leaseId: c2.lease.leaseId,
      generation: c2.lease.generation,
      submissionId: 'rem_sub_1',
      result: { outcome: 'PASS', summary: 'Remote test passed', criteriaClaims: [{ criterion: 'scale', result: 'ok', requirementId: 'req_primary', status: 'VERIFIED', testCallIds: [t2.callId] }] },
    })
    assert.equal(sub2.terminalGate.terminalState, 'VERIFIED')
    const exp2 = await coord.exportWorkflow({ workflowId: 'wf_rem_ok', callerRole: 'controller' })
    assert.equal(exp2.exported, true)
    assert.equal(exp2.remoteInPlaceCertified, true)
  } finally {
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Bridge-1 (Live Stdio MCP): Real-time MCP notifications, UI snapshot Resources/Tools, and Guarded Plugin Config Patch', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-bridge-mcp-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeRepoWithDeps(repoDir)

  const client = new StdioMcpClient({ sandboxBaseDir: sandboxDir })
  try {
    const init = await client.connect()
    assert.equal(init.capabilities.resources.subscribe, false)

    // 1. Read server capabilities & guarded config via MCP Resources AND Tools
    const caps = await client.readResource('unitflow://server/capabilities')
    assert.ok(caps.supportedIsolationModes.includes('direct-remote'))
    const cfg0 = await client.callTool('unitflow_config_get', {})
    assert.equal(cfg0.activationMode, 'sparse')
    assert.equal(cfg0.invariants.uncappedStreamingSha256, true)

    // 2. Running executor agent CANNOT mutate server config!
    const deniedAgent = await client.callTool('unitflow_config_patch', {
      callerRole: 'executor',
      patch: { defaultTaskBudgetUsd: 500 },
    })
    assert.equal(deniedAgent.updated, false)
    assert.equal(deniedAgent.errorCode, 'CONFIG_ADMIN_ONLY')

    // 3. Even plugin-admin CANNOT weaken immutable security invariants or >15x O7 cap!
    const deniedInv = await client.callTool('unitflow_config_patch', {
      callerRole: 'plugin-admin',
      patch: { allowEchoPytestSpoof: true },
    })
    assert.equal(deniedInv.updated, false)
    assert.equal(deniedInv.errorCode, 'CONFIG_INVARIANT_IMMUTABLE')

    const deniedMult = await client.callTool('unitflow_config_patch', {
      callerRole: 'plugin-admin',
      patch: { o7MaxCostMultiplier: 20 },
    })
    assert.equal(deniedMult.updated, false)
    assert.equal(deniedMult.errorCode, 'CONFIG_MULTIPLIER_EXCEEDS_15X_CAP')

    // 4. Valid plugin-admin operational config update succeeds & applies to new workflows!
    const okPatch = await client.callTool('unitflow_config_patch', {
      callerRole: 'plugin-admin',
      actorId: 'antigravity-settings-pane',
      patch: { defaultIsolationMode: 'direct-remote', defaultTaskBudgetUsd: 3.5, activationMode: 'classic' },
    })
    assert.equal(okPatch.updated, true)
    assert.equal(okPatch.config.defaultIsolationMode, 'direct-remote')

    const started = await client.callTool('unitflow_start', {
      workflowId: 'wf_ui_mcp',
      sourceRepoDir: repoDir,
      objective: 'Verify UI snapshot & inherited config',
    })
    assert.equal(started.isolationMode, 'direct-remote', 'New workflow MUST inherit updated plugin config')
    assert.equal(started.activationMode, 'classic')

    // 5. Read rich frontend UI rendering snapshot via BOTH MCP Tool AND MCP Resource!
    const uiTool = await client.callTool('unitflow_ui_snapshot', { workflowId: 'wf_ui_mcp' })
    const uiRes = await client.readResource('unitflow://workflow/wf_ui_mcp/ui-snapshot')
    assert.equal(uiTool.schema, 'unitflow.mproto.ui-snapshot.v1')
    assert.equal(uiRes.isolationBadge.fullCopyAvoided, true)
    assert.equal(uiRes.rolesGraph.cards.length, 1)
    assert.equal(uiRes.budgetPanel.taskBudgetUsd, 3.5)

    // 6. Verify live MCP notifications arrived on stdio!
    const polled = await client.callTool('unitflow_events_poll', { workflowId: 'wf_ui_mcp', sinceSeq: 0 })
    assert.ok(polled.events.some(e => e.type === 'workflow.started'))
    assert.ok(client.notifications.some(n => n.method === 'notifications/unitflow/event' && n.params.type === 'config.updated'))
    assert.ok(client.notifications.some(n => n.method === 'notifications/resources/updated' && n.params.uri === 'unitflow://workflow/wf_ui_mcp/ui-snapshot'))
  } finally {
    await client.close()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Bridge-2 (Live HTTP + SSE Control API): Frontend plugin panel renders UI, receives live SSE frames, patches config with Bearer auth, and invokes UI actions', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-bridge-http-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeRepoWithDeps(repoDir)

  const coord = new MProtoWorkflowCoordinator({ sandboxBaseDir: sandboxDir })
  const api = new MProtoControlApiServer({
    coordinator: coord,
    configManager: coord.configManager,
    adminToken: 'plugin-admin-secret-999',
    host: '127.0.0.1',
    port: 0,
  })
  let sseReq = null
  try {
    const { baseUrl } = await api.start()

    // 1. Open live SSE event stream!
    const sseChunks = []
    sseReq = http.get(`${baseUrl}/v1/events/stream`, res => {
      res.setEncoding('utf8')
      res.on('data', chunk => sseChunks.push(chunk))
    })
    await new Promise(r => setTimeout(r, 40))

    // 2. Check /v1/capabilities & unauthorized PATCH rejection (401)
    const capsResp = await fetch(`${baseUrl}/v1/capabilities`).then(r => r.json())
    assert.equal(capsResp.supportsSseStream, true)
    assert.equal(capsResp.supportsGuardedConfigPatch, true)

    const unauth = await fetch(`${baseUrl}/v1/config`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ maxWorkReturns: 4 }),
    })
    assert.equal(unauth.status, 401)

    // 3. Authorized PATCH /v1/config succeeds and pushes live SSE event!
    const authPatch = await fetch(`${baseUrl}/v1/config`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: 'Bearer plugin-admin-secret-999' },
      body: JSON.stringify({ patch: { maxWorkReturns: 4 }, actorId: 'chatgpt-desktop-plugin' }),
    })
    assert.equal(authPatch.status, 200)
    const patchedBody = await authPatch.json()
    assert.equal(patchedBody.updated, true)
    assert.equal(patchedBody.config.maxWorkReturns, 4)

    // 4. Start workflow & inspect GET /v1/workflows/:id/ui + invoke POST /v1/workflows/:id/actions (apply_guidance)
    coord.startWorkflow({ workflowId: 'wf_http', sourceRepoDir: repoDir, objective: 'HTTP UI panel test' })
    const uiJson = await fetch(`${baseUrl}/v1/workflows/wf_http/ui`).then(r => r.json())
    assert.equal(uiJson.workflowId, 'wf_http')
    assert.equal(uiJson.rolesGraph.cards[0].role, 'executor')

    const actResp = await fetch(`${baseUrl}/v1/workflows/wf_http/actions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer plugin-admin-secret-999' },
      body: JSON.stringify({ action: 'apply_guidance', note: 'Keep backwards compatibility' }),
    })
    assert.equal(actResp.status, 200)
    const actBody = await actResp.json()
    assert.equal(actBody.committed, true)

    await new Promise(r => setTimeout(r, 40))
    const allSse = sseChunks.join('')
    assert.ok(allSse.includes('event: config.updated'), 'Live SSE MUST deliver config.updated frame')
    assert.ok(allSse.includes('event: workflow.started'), 'Live SSE MUST deliver workflow.started frame')
    assert.ok(allSse.includes('event: contract.revised'), 'Live SSE MUST deliver contract.revised frame')
  } finally {
    sseReq?.destroy()
    await api.stop()
    coord.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
