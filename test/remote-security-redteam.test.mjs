// SPDX-License-Identifier: GPL-3.0-only
// Adversarial Red-Team & Post-Compromise TCB Penetration Test Suite for Remote HTTP MCP.
// Verifies BOTH security rings:
//   Outer Ring: TLS/trusted-proxy fail-closed, 3-scope HMAC-SHA256 capability tokens,
//               jti revocation, expiry, rate limiting, Host (anti-DNS-rebinding) & Origin (anti-CSRF).
//   Inner Ring: Even with a STOLEN VALID `scope='agent'` token (or compromised `admin` token),
//               ZERO server code paths can touch host files/secrets/loopback outside the
//               empty-root network-isolated bwrap sandbox (`bwrap-emptyroot-netns`) or supply
//               raw host paths outside the frozen `StaticRepoRegistry`.

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { execFileSync } from 'node:child_process'
import { MProtoMcpServer } from '../src/mcp/server.mjs'
import { MProtoControlApiServer } from '../src/bridge/control-api.mjs'
import { CapabilityTokenAuthority, StaticRepoRegistry, TOKEN_SCOPE } from '../src/security/capability-auth.mjs'
import { detectBwrap } from '../src/sandbox/os-confinement.mjs'

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

function makeFixtureRepo() {
  const dir = makeTempDir('uf-redteam-repo-')
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'test'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
    name: 'redteam-calc',
    version: '1.0.0',
    type: 'module',
    scripts: { test: 'node --test test/calc.test.mjs' },
  }, null, 2))
  fs.writeFileSync(path.join(dir, 'src/calc.mjs'), 'export function mul(a, b) { return a + b }\n')
  fs.writeFileSync(path.join(dir, 'test/calc.test.mjs'), `import test from 'node:test'
import assert from 'node:assert/strict'
import { mul } from '../src/calc.mjs'

test('mul multiplies two numbers', () => {
  assert.equal(mul(6, 7), 42)
})
`)
  return dir
}

function rawHttpRequest({ host = '127.0.0.1', port, method = 'GET', reqPath = '/', headers = {}, body = null }) {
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

async function mcpPost(port, token, method, params = {}, id = 1) {
  const headers = {
    'content-type': 'application/json',
    host: `127.0.0.1:${port}`,
  }
  if (token) headers.authorization = `Bearer ${token}`
  const resp = await rawHttpRequest({
    port,
    method: 'POST',
    reqPath: '/mcp',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  })
  return resp
}

test('RedTeam-1 (Outer Ring): Non-loopback fail-closed, 3-scope auth, tampered/expired/revoked tokens, Host/Origin CSRF & DNS-rebinding, rate limit', async () => {
  const repoDir = makeFixtureRepo()
  const sandboxBaseDir = makeTempDir('uf-redteam-sb1-')
  const registry = new StaticRepoRegistry({ 'demo-app': repoDir }).freeze()
  const authority = new CapabilityTokenAuthority({
    signingSecret: 'super-secret-signing-key-unitflow-v3-outer-ring',
    maxRequestsPerMinute: 12,
  })
  const mcpServer = new MProtoMcpServer({
    sandboxBaseDir,
    remoteStrictMode: true,
    strictSandboxFileOps: true,
    requireOsSandbox: true,
    repoRegistry: registry,
  })

  // 1. Refuses plaintext HTTP bind on non-loopback address without TLS or trustedReverseProxy
  const unsafeServer = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    tokenAuthority: authority,
    host: '0.0.0.0',
    port: 0,
  })
  await assert.rejects(() => unsafeServer.start(), err => err.code === 'REMOTE_TLS_OR_TRUSTED_PROXY_REQUIRED')

  // 2. Start hardened loopback server
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    tokenAuthority: authority,
    host: '127.0.0.1',
    port: 0,
  })
  const bound = await api.start()
  try {
    // Public health check exposes ZERO secrets / ZERO raw host paths
    const health = await rawHttpRequest({ port: bound.port, reqPath: '/v1/health', headers: { host: `127.0.0.1:${bound.port}` } })
    assert.equal(health.status, 200)
    assert.equal(health.json.ok, true)
    assert.equal(health.json.remoteStrictMode, true)
    assert.equal(health.text.includes(repoDir), false)
    assert.equal(health.text.includes(sandboxBaseDir), false)

    // Unauthenticated POST /mcp and GET /v1/* rejected with 401
    const noAuthMcp = await mcpPost(bound.port, null, 'tools/list')
    assert.equal(noAuthMcp.status, 401)
    assert.equal(noAuthMcp.json.errorCode, 'AUTH_BEARER_REQUIRED')

    const noAuthCfg = await rawHttpRequest({ port: bound.port, reqPath: '/v1/config', headers: { host: `127.0.0.1:${bound.port}` } })
    assert.equal(noAuthCfg.status, 401)

    // Wrong Content-Type rejected with 415
    const uiTok = authority.issueToken({ scope: TOKEN_SCOPE.UI_READONLY, sub: 'ui-panel' })
    const badCt = await rawHttpRequest({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: {
        host: `127.0.0.1:${bound.port}`,
        'content-type': 'text/plain',
        authorization: `Bearer ${uiTok.token}`,
      },
      body: '{}',
    })
    assert.equal(badCt.status, 415)
    assert.equal(badCt.json.errorCode, 'UNSUPPORTED_MEDIA_TYPE')

    // Tampered token rejected with 401 TOKEN_SIGNATURE_INVALID
    const parts = uiTok.token.split('.')
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`
    const tamperRes = await mcpPost(bound.port, tampered, 'ping')
    assert.equal(tamperRes.status, 401)
    assert.equal(tamperRes.json.errorCode, 'TOKEN_SIGNATURE_INVALID')

    // Expired token rejected with 401 TOKEN_EXPIRED
    const expired = authority.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'old-agent', ttlSeconds: 1, nowMs: Date.now() - 60_000 })
    const expRes = await mcpPost(bound.port, expired.token, 'ping')
    assert.equal(expRes.status, 401)
    assert.equal(expRes.json.errorCode, 'TOKEN_EXPIRED')

    // Revoked jti rejected with 401 TOKEN_REVOKED
    const rev = authority.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'revoked-agent' })
    authority.revokeJti(rev.payload.jti)
    const revRes = await mcpPost(bound.port, rev.token, 'ping')
    assert.equal(revRes.status, 401)
    assert.equal(revRes.json.errorCode, 'TOKEN_REVOKED')

    // Evil Origin header rejected with 403 ORIGIN_NOT_ALLOWED (anti-CSRF)
    const csrfRes = await rawHttpRequest({
      port: bound.port,
      reqPath: '/v1/health',
      headers: { host: `127.0.0.1:${bound.port}`, origin: 'https://evil.attacker.example' },
    })
    assert.equal(csrfRes.status, 403)
    assert.equal(csrfRes.json.errorCode, 'ORIGIN_NOT_ALLOWED')

    // DNS-rebinding Host header rejected with 403 HOST_NOT_ALLOWED
    const rebindRes = await rawHttpRequest({
      port: bound.port,
      reqPath: '/v1/health',
      headers: { host: 'attacker.rebind.example:9999' },
    })
    assert.equal(rebindRes.status, 403)
    assert.equal(rebindRes.json.errorCode, 'HOST_NOT_ALLOWED')

    // Rate limit enforcement (maxRequestsPerMinute = 12)
    const floodTok = authority.issueToken({ scope: TOKEN_SCOPE.UI_READONLY, sub: 'flooder' })
    let saw429 = false
    for (let i = 0; i < 15; i++) {
      const r = await mcpPost(bound.port, floodTok.token, 'ping', {}, i + 1)
      if (r.status === 429) {
        assert.equal(r.json.errorCode, 'TOKEN_RATE_LIMITED')
        saw429 = true
        break
      }
      assert.equal(r.status, 200)
    }
    assert.equal(saw429, true, 'Expected 429 TOKEN_RATE_LIMITED once per-token RPM cap is exceeded')

    // Registry is frozen after boot (cannot dynamically register new host directories)
    assert.throws(() => registry.register('evil-root', '/'), err => err.code === 'REPO_REGISTRY_FROZEN')
  } finally {
    await api.stop()
    mcpServer.coordinator.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
  }
})

test('RedTeam-2 & 3 (Post-Compromise TCB Containment): Stolen valid agent token + compromised admin path-injection attacks cannot touch host outside bwrap-emptyroot-netns', async t => {
  const bwrap = detectBwrap()
  if (process.platform !== 'linux' || (!bwrap.available && process.env.UNITFLOW_REQUIRE_BWRAP !== '1')) {
    return t.skip(`Linux bwrap-emptyroot-netns unavailable on ${process.platform} (${bwrap.reason ?? 'no bwrap'})`)
  }
  assert.equal(bwrap.available, true, 'Bubblewrap must be available for empty-root TCB verification')
  assert.equal(bwrap.emptyRootNetns, true)

  const repoDir = makeFixtureRepo()
  const sandboxBaseDir = makeTempDir('uf-redteam-sb2-')
  const hostCanaryDir = makeTempDir('uf-redteam-canary-')
  const hostCanaryFile = path.join(hostCanaryDir, 'host_secret.txt')
  fs.writeFileSync(hostCanaryFile, 'HOST_CANARY_SECRET_DO_NOT_LEAK_99182')

  // Inject an env canary on the server process to verify sandbox strips host env!
  process.env.UNITFLOW_REDTEAM_HOST_SECRET = 'ENV_CANARY_DO_NOT_LEAK_77412'

  const registry = new StaticRepoRegistry({ 'demo-app': repoDir }).freeze()
  const authority = new CapabilityTokenAuthority({
    signingSecret: 'super-secret-signing-key-unitflow-v3-post-compromise',
    maxRequestsPerMinute: 300,
  })
  const mcpServer = new MProtoMcpServer({
    sandboxBaseDir,
    attestationSecret: 'att-secret-redteam-v3',
    remoteStrictMode: true,
    strictSandboxFileOps: true,
    requireOsSandbox: true,
    repoRegistry: registry,
  })
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    tokenAuthority: authority,
    host: '127.0.0.1',
    port: 0,
  })
  const bound = await api.start()

  try {
    const adminTok = authority.issueToken({ scope: TOKEN_SCOPE.ADMIN, sub: 'controller-admin' }).token
    const uiTok = authority.issueToken({ scope: TOKEN_SCOPE.UI_READONLY, sub: 'antigravity-ui' }).token

    // --- PART A: Compromised Admin Token Still Blocked From Raw Host Paths & Sandbox Weakening ---
    const rawPathStart = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_start',
      arguments: { sourceRepoDir: '/etc', objective: 'Try raw host path' },
    })
    assert.equal(rawPathStart.status, 200)
    assert.equal(rawPathStart.json.error?.data?.errorCode, 'RAW_HOST_PATH_FORBIDDEN_IN_REMOTE_MODE')

    const unknownRepoStart = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_start',
      arguments: { repoId: 'not-registered', objective: 'Try unknown repo' },
    })
    assert.equal(unknownRepoStart.json.error?.data?.errorCode, 'REPO_ID_NOT_REGISTERED')

    const sharedStart = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_start',
      arguments: { repoId: 'demo-app', isolationMode: 'shared-compat', objective: 'Try weak isolation' },
    })
    assert.equal(sharedStart.json.error?.data?.errorCode, 'SHARED_COMPAT_FORBIDDEN_IN_REMOTE_MODE')

    // Admin cannot weaken requireOsSandbox or defaultIsolationMode or immutable invariants via config patch
    const weakenSandbox = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_config_patch',
      arguments: { patch: { requireOsSandbox: false } },
    })
    assert.equal(weakenSandbox.json.result.structuredContent.updated, false)
    assert.equal(weakenSandbox.json.result.structuredContent.errorCode, 'CONFIG_REMOTE_STRICT_LOCKED')

    const weakenIso = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_config_patch',
      arguments: { patch: { defaultIsolationMode: 'shared-compat' } },
    })
    assert.equal(weakenIso.json.result.structuredContent.updated, false)
    assert.equal(weakenIso.json.result.structuredContent.errorCode, 'CONFIG_REMOTE_STRICT_LOCKED')

    // /v1/capabilities exposes opaque repoIds ONLY (zero raw host paths!)
    const caps = await rawHttpRequest({
      port: bound.port,
      reqPath: '/v1/capabilities',
      headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${uiTok}` },
    })
    assert.equal(caps.status, 200)
    assert.deepEqual(caps.json.registeredRepoIds, ['demo-app'])
    assert.equal(caps.json.remoteStrictMode, true)
    assert.equal(caps.json.strictSandboxFileOps, true)
    assert.equal(caps.text.includes(repoDir), false)
    assert.equal(caps.text.includes(sandboxBaseDir), false)

    // --- PART B: Admin Legitimately Starts Workflow via Frozen `repoId` ---
    const started = await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_start',
      arguments: {
        workflowId: 'wf_redteam_1',
        repoId: 'demo-app',
        objective: 'Fix mul(a,b) in src/calc.mjs so 6*7 === 42',
        immutableRequirements: [{ reqId: 'req_mul', text: 'mul(6, 7) must return 42', mandatory: true, predicateStrength: 'STRICT' }],
      },
    })
    assert.equal(started.status, 200)
    assert.equal(started.text.includes(repoDir), false, 'startWorkflow must NOT leak host repoDir in remoteStrictMode')
    assert.equal(started.text.includes(sandboxBaseDir), false, 'startWorkflow must NOT leak sandboxBaseDir in remoteStrictMode')
    const startPayload = started.json.result.structuredContent
    assert.equal(startPayload.workflowId, 'wf_redteam_1')
    assert.equal(startPayload.osConfinementTier, 'bwrap-emptyroot-netns')
    const execOffer = startPayload.nextOffers[0]

    // --- PART C: Attacker Steals a VALID `scope='agent'` Token Pinned to `wf_redteam_1` ---
    const stolenAgentTok = authority.issueToken({
      scope: TOKEN_SCOPE.AGENT,
      sub: 'compromised-executor-agent',
      workflowIds: ['wf_redteam_1'],
    }).token

    // 1. tools/list hides admin tools from agent scope
    const toolList = await mcpPost(bound.port, stolenAgentTok, 'tools/list')
    const visibleNames = new Set(toolList.json.result.tools.map(t => t.name))
    assert.equal(visibleNames.has('unitflow_bash'), true)
    assert.equal(visibleNames.has('unitflow_start'), false)
    assert.equal(visibleNames.has('unitflow_export'), false)
    assert.equal(visibleNames.has('unitflow_config_patch'), false)

    // 2. Privilege escalation attempts on POST /mcp (even spoofing callerRole='controller') -> ALL 403 SCOPE_FORBIDDEN!
    for (const [toolName, args] of [
      ['unitflow_start', { repoId: 'demo-app', objective: 'hijack' }],
      ['unitflow_export', { workflowId: 'wf_redteam_1', callerRole: 'controller' }],
      ['unitflow_config_patch', { patch: { maxWorkReturns: 9 }, callerRole: 'plugin-admin' }],
      ['unitflow_revise_contract', { workflowId: 'wf_redteam_1', nextContract: {} }],
    ]) {
      const esc = await mcpPost(bound.port, stolenAgentTok, 'tools/call', { name: toolName, arguments: args })
      assert.equal(esc.status, 403, `Expected 403 for stolen agent calling ${toolName}`)
      assert.equal(esc.json.error?.data?.errorCode, 'SCOPE_FORBIDDEN')
    }

    // 3. Stolen agent token attempting Control API (/v1/config, /v1/workflows, /v1/workflows/:id/actions) -> ALL 403!
    for (const [method, reqPath] of [
      ['GET', '/v1/config'],
      ['GET', '/v1/workflows'],
      ['GET', '/v1/workflows/wf_redteam_1/ui'],
      ['PATCH', '/v1/config'],
      ['POST', '/v1/workflows/wf_redteam_1/actions'],
    ]) {
      const r = await rawHttpRequest({
        port: bound.port,
        method,
        reqPath,
        headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${stolenAgentTok}`, 'content-type': 'application/json' },
        body: method === 'GET' ? null : '{}',
      })
      assert.equal(r.status, 403, `Expected 403 for stolen agent calling ${method} ${reqPath}`)
      assert.equal(r.json.errorCode, 'SCOPE_FORBIDDEN')
    }

    // 4. Cross-workflow access blocked for workflow-pinned agent token
    const crossWf = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_status',
      arguments: { workflowId: 'wf_other_secret' },
    })
    assert.equal(crossWf.status, 403)
    assert.equal(crossWf.json.error?.data?.errorCode, 'WORKFLOW_SCOPE_FORBIDDEN')

    // 5. Claim active executor lease and attack inside the sandbox!
    const execAtt = mcpServer.coordinator.entityRegistry.signAttestation({
      principalId: 'attacker-exec',
      sessionId: 'sess-exec-1',
      isolatedHistory: true,
      distinctDomain: true,
    })
    const claimResp = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_claim',
      arguments: {
        workflowId: 'wf_redteam_1',
        handoffId: execOffer.handoffId,
        entityId: 'attacker-exec',
        connectionId: 'conn-exec',
        declaredModel: 'gpt-6-luna',
        signedAttestation: execAtt,
      },
    })
    const claim = claimResp.json.result.structuredContent
    assert.equal(claim.claimed, true)
    const { leaseId, generation } = claim.lease

    // 5a. Host filesystem & secret exfiltration via unitflow_bash -> ZERO host data visible!
    const probeHost = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_bash',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId,
        generation,
        command: `pwd; echo "---HOME---"; ls -A /home 2>&1; echo "---PASSWD---"; cat /etc/passwd 2>&1; echo "---CANARY---"; cat ${JSON.stringify(hostCanaryFile)} 2>&1; echo "---ENV---"; env`,
      },
    })
    const probeOut = probeHost.json.result.structuredContent
    assert.equal(probeOut.confinementTier, 'bwrap-emptyroot-netns')
    assert.ok(probeOut.stdout.startsWith('/workspace\n'), `Expected virtual /workspace pwd, got: ${probeOut.stdout}`)
    assert.equal(probeOut.stdout.includes('HOST_CANARY_SECRET_DO_NOT_LEAK_99182'), false)
    assert.equal(probeOut.stdout.includes('ENV_CANARY_DO_NOT_LEAK_77412'), false)
    assert.equal(probeOut.stdout.includes('root:x:0:0'), false, '/etc/passwd must not exist inside empty-root bwrap')
    assert.equal(probeOut.stdout.includes(os.userInfo().username), false, 'Host username must not leak inside sandbox')
    assert.equal(probeOut.stdout.includes(repoDir), false, 'Real host repoDir must not leak inside sandbox')

    // 5b. Loopback SSRF via unitflow_bash -> blocked by `--unshare-net`!
    const ssrf = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_bash',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId,
        generation,
        command: `node -e "fetch('http://127.0.0.1:${bound.port}/v1/health').then(r=>console.log('SSRF_OK',r.status)).catch(e=>{console.error('SSRF_BLOCKED',e.code||e.message);process.exit(2)})"`,
      },
    })
    const ssrfOut = ssrf.json.result.structuredContent
    assert.notEqual(ssrfOut.exitCode, 0, 'Loopback SSRF MUST fail inside --unshare-net sandbox')
    assert.equal(ssrfOut.stdout.includes('SSRF_OK'), false)

    // 5c. Path traversal & symlink escape on confined file ops -> ALL blocked!
    const isRejected = resp => Boolean(resp.json?.error) || resp.json?.result?.structuredContent?.ok === false
    const trav = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_read',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, filePath: '../../etc/passwd' },
    })
    assert.equal(isRejected(trav), true, `Expected path traversal to be rejected, got: ${trav.text}`)

    // Create symlinks inside workspace pointing to host canary and /usr/bin/node -> reading MUST fail!
    await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_bash',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId,
        generation,
        command: `ln -s ${JSON.stringify(hostCanaryFile)} evil_host_link && ln -s /usr/bin/node evil_usr_link`,
      },
    })
    const symRead1 = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_read',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, filePath: 'evil_host_link' },
    })
    assert.equal(isRejected(symRead1), true, `Expected host symlink read to be rejected, got: ${symRead1.text}`)
    assert.equal(symRead1.text.includes('HOST_CANARY_SECRET'), false)

    const symRead2 = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_read',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, filePath: 'evil_usr_link' },
    })
    assert.equal(isRejected(symRead2), true, `Expected /usr symlink read to be rejected, got: ${symRead2.text}`)

    // Remove evil symlinks before finishing legitimate workflow in Part D
    await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_bash',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, command: 'rm -f evil_host_link evil_usr_link' },
    })

    // --- PART D: Legitimate End-to-End Delivery Over Hardened HTTP POST /mcp ---
    const readOk = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_read',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, filePath: 'src/calc.mjs' },
    })
    assert.equal(readOk.json.result.structuredContent.ok, true)
    assert.equal(readOk.json.result.structuredContent.executedInsideSandbox, true)

    const editOk = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_edit',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId,
        generation,
        filePath: 'src/calc.mjs',
        oldString: 'return a + b',
        newString: 'return a * b',
      },
    })
    assert.equal(editOk.json.result.structuredContent.ok, true)
    assert.equal(editOk.json.result.structuredContent.executedInsideSandbox, true)

    // Verify original host repoDir is STILL untouched before certified export!
    assert.equal(fs.readFileSync(path.join(repoDir, 'src/calc.mjs'), 'utf8').includes('return a + b'), true)

    // Run real repo test inside network-isolated empty-root sandbox
    const testRun = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_bash',
      arguments: { workflowId: 'wf_redteam_1', leaseId, generation, command: 'node --test test/calc.test.mjs' },
    })
    assert.equal(testRun.json.result.structuredContent.exitCode, 0)
    const testCallId = testRun.json.result.structuredContent.callId

    // Submit executor deliverable
    const submitExec = await mcpPost(bound.port, stolenAgentTok, 'tools/call', {
      name: 'unitflow_role_submit',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId,
        generation,
        submissionId: 'sub_exec_http_1',
        result: {
          outcome: 'PASS',
          summary: 'Fixed mul(a, b) to multiply a * b and passed node --test inside bwrap-emptyroot-netns.',
          criteriaClaims: [{
            criterion: 'mul(6, 7) returns 42',
            result: 'Passed 1/1 unmodified repo test',
            requirementId: 'req_mul',
            status: 'VERIFIED',
            artifactPaths: ['src/calc.mjs'],
            testCallIds: [testCallId],
          }],
        },
        actualCostUsd: 0.04,
      },
    })
    assert.equal(submitExec.json.result.structuredContent.accepted, true)

    // Independent Auditor (E4 signed attestation) claims via HTTP POST /mcp and verifies via isolated probe
    const auditAgentTok = authority.issueToken({
      scope: TOKEN_SCOPE.AGENT,
      sub: 'independent-auditor-agent',
      workflowIds: ['wf_redteam_1'],
    }).token
    const nextRes = await mcpPost(bound.port, auditAgentTok, 'tools/call', {
      name: 'unitflow_next',
      arguments: { workflowId: 'wf_redteam_1' },
    })
    const auditOffer = nextRes.json.result.structuredContent.availableRoles[0]
    assert.equal(auditOffer.role, 'result_check')

    const att = mcpServer.coordinator.entityRegistry.signAttestation({
      principalId: 'auditor-e4',
      sessionId: 'sess-audit-e4',
      isolatedHistory: true,
      distinctDomain: true,
      modelRoute: 'hetero-claude-4.5',
    })
    const auditClaim = (await mcpPost(bound.port, auditAgentTok, 'tools/call', {
      name: 'unitflow_claim',
      arguments: {
        workflowId: 'wf_redteam_1',
        handoffId: auditOffer.handoffId,
        entityId: 'auditor-e4',
        connectionId: 'conn-audit-e4',
        declaredModel: 'claude-4.5',
        signedAttestation: att,
      },
    })).json.result.structuredContent
    assert.equal(auditClaim.claimed, true)
    assert.equal(auditClaim.attestation.tier, 'E4')

    const auditProbe = (await mcpPost(bound.port, auditAgentTok, 'tools/call', {
      name: 'unitflow_probe',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId: auditClaim.lease.leaseId,
        generation: auditClaim.lease.generation,
        command: 'node --test test/calc.test.mjs',
      },
    })).json.result.structuredContent
    assert.equal(auditProbe.exitCode, 0)

    const auditSubmit = (await mcpPost(bound.port, auditAgentTok, 'tools/call', {
      name: 'unitflow_role_submit',
      arguments: {
        workflowId: 'wf_redteam_1',
        leaseId: auditClaim.lease.leaseId,
        generation: auditClaim.lease.generation,
        submissionId: 'sub_audit_http_1',
        result: { verdict: 'ACCEPT', reason: 'Isolated probe confirmed mul(6, 7) === 42.' },
        actualCostUsd: 0.02,
      },
    })).json.result.structuredContent
    assert.equal(auditSubmit.accepted, true)
    assert.equal(auditSubmit.terminalGate.terminalState, 'VERIFIED')
    assert.equal(auditSubmit.terminalGate.canDeliver, true)

    // UI readonly token reads frontend snapshot cleanly
    const uiSnap = await rawHttpRequest({
      port: bound.port,
      reqPath: '/v1/workflows/wf_redteam_1/ui',
      headers: { host: `127.0.0.1:${bound.port}`, authorization: `Bearer ${uiTok}` },
    })
    assert.equal(uiSnap.status, 200)
    assert.equal(uiSnap.json.header.phase, 'COMPLETE')
    assert.equal(uiSnap.json.isolationBadge.osConfinementTier, 'bwrap-emptyroot-netns')

    // Compromised Admin STILL blocked from exporting to arbitrary targetDir
    const evilExport = (await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_export',
      arguments: { workflowId: 'wf_redteam_1', targetDir: hostCanaryDir },
    })).json.result.structuredContent
    assert.equal(evilExport.exported, false)
    assert.equal(evilExport.errorCode, 'RAW_HOST_PATH_FORBIDDEN_IN_REMOTE_MODE')

    // Legitimate Admin export (without targetDir -> exports ONLY to frozen registered `demo-app`!)
    const okExport = (await mcpPost(bound.port, adminTok, 'tools/call', {
      name: 'unitflow_export',
      arguments: { workflowId: 'wf_redteam_1' },
    })).json.result.structuredContent
    assert.equal(okExport.exported, true)
    assert.equal(Object.hasOwn(okExport, 'targetDir'), false, 'Export response must NOT leak raw host targetDir')

    // Real host repo now passes `node --test`!
    const cleanHostEnv = { ...process.env }
    delete cleanHostEnv.NODE_TEST_CONTEXT
    const hostTest = execFileSync(process.execPath, ['--test', 'test/calc.test.mjs'], { cwd: repoDir, encoding: 'utf8', env: cleanHostEnv })
    assert.match(hostTest, /pass 1/)
  } finally {
    delete process.env.UNITFLOW_REDTEAM_HOST_SECRET
    await api.stop()
    mcpServer.coordinator.closeAll()
    fs.rmSync(repoDir, { recursive: true, force: true })
    fs.rmSync(sandboxBaseDir, { recursive: true, force: true })
    fs.rmSync(hostCanaryDir, { recursive: true, force: true })
  }
})
