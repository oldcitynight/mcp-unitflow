// SPDX-License-Identifier: GPL-3.0-only
// Verification Suite for Unified Web UI Backend:
//   1. Secret-key login (`POST /v1/auth/login`) + HttpOnly/SameSite=Strict (+ Secure on HTTPS) `uf_ck` cookie cache
//   2. Pre-auth brute-force rate limiting + Logout revocation + Immediate SSE disconnect
//   3. Strict Bearer-only isolation on `POST /mcp` (cookies NEVER accepted on MCP protocol endpoint)
//   4. CSRF `X-UnitFlow-UI: 1` guard on cookie-authenticated mutations
//   5. Strict 127.0.0.1 direct-loopback enforcement on Settings (`GET/PATCH /v1/settings`, `PATCH /v1/config`, `POST /v1/workflows/:id/actions`):
//      - Direct loopback admin: full Settings & mutation access
//      - Remote IP with valid admin secret key: read-only viewer ONLY (`403 SETTINGS_LOOPBACK_ONLY`)
//      - Forwarded-header spoofing (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`): denied (`403 SETTINGS_LOOPBACK_ONLY`)
//      - `trustedReverseProxy: true`: denied (`403 SETTINGS_LOOPBACK_ONLY`)
//   6. Real HTTPS TLS server test verifying `; Secure` cookie attribute over TLS

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import https from 'node:https'
import { execFileSync, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { MProtoMcpServer } from '../src/mcp/server.mjs'
import { MProtoControlApiServer } from '../src/bridge/control-api.mjs'
import { CapabilityTokenAuthority, StaticRepoRegistry, TOKEN_SCOPE } from '../src/security/capability-auth.mjs'

function makeFixtureRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'src/demo.mjs'), 'export const answer = () => 42\n', 'utf8')
}

function rawReq({ scheme = 'http', host = '127.0.0.1', port, method = 'GET', reqPath = '/', headers = {}, body = null }) {
  const mod = scheme === 'https' ? https : http
  return new Promise((resolve, reject) => {
    const req = mod.request({
      host,
      port,
      method,
      path: reqPath,
      headers,
      ...(scheme === 'https' ? { rejectUnauthorized: false } : {}),
    }, res => {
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

function extractCookiePair(setCookieHeaders, name = 'uf_ck') {
  const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : (setCookieHeaders ? [setCookieHeaders] : [])
  for (const raw of list) {
    if (raw.startsWith(`${name}=`)) {
      const firstSemi = raw.indexOf(';')
      return {
        rawHeader: raw,
        pair: firstSemi > 0 ? raw.slice(0, firstSemi) : raw,
      }
    }
  }
  return null
}

test('WebUI-1: Fail-closed without secret, static shell CSP, secret-key login -> uf_ck cookie cache, CSRF guard, MCP Bearer-only, logout + SSE revoke', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-1-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeFixtureRepo(repoDir)

  const mcpServer = new MProtoMcpServer({ sandboxBaseDir: sandboxDir })

  // 0. Refuses to boot Web UI without any secret/tokenAuthority
  const unauthUi = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    enableWebUi: true,
    host: '127.0.0.1',
    port: 0,
  })
  await assert.rejects(() => unauthUi.start(), err => err.code === 'WEB_UI_SECRET_REQUIRED')

  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    enableWebUi: true,
    uiSecretKey: 'cat-secret-webui-key-2026',
    maxLoginAttemptsPerMinute: 6,
    defaultTheme: 'codex',
    host: '127.0.0.1',
    port: 0,
  })

  let sseReq = null
  try {
    const bound = await api.start()
    assert.equal(bound.webUiEnabled, true)
    const hostHdr = `127.0.0.1:${bound.port}`

    // 1. Static shell & assets serve cleanly with strict CSP + X-Frame-Options: DENY
    const rootHtml = await rawReq({ port: bound.port, reqPath: '/', headers: { host: hostHdr } })
    assert.equal(rootHtml.status, 200)
    assert.match(rootHtml.headers['content-security-policy'], /script-src 'self'/)
    assert.equal(rootHtml.headers['x-frame-options'], 'DENY')
    assert.match(rootHtml.text, /\/ui\/app\.mjs/)

    const coreJs = await rawReq({ port: bound.port, reqPath: '/ui/core/view-model-browser.mjs', headers: { host: hostHdr } })
    assert.equal(coreJs.status, 200)
    assert.match(coreJs.text, /export function branchLayout/)

    // 2. Unauthenticated data routes are strictly blocked (401), while /v1/auth/session reports unauthenticated posture
    const preSess = await rawReq({ port: bound.port, reqPath: '/v1/auth/session', headers: { host: hostHdr } })
    assert.equal(preSess.status, 200)
    assert.equal(preSess.json.authenticated, false)
    assert.equal(preSess.json.isLoopback, true)
    assert.equal(preSess.json.defaultTheme, 'codex')

    for (const p of ['/v1/workflows', '/v1/config', '/v1/settings', '/v1/capabilities']) {
      const r = await rawReq({ port: bound.port, reqPath: p, headers: { host: hostHdr } })
      assert.equal(r.status, 401, `Expected 401 on unauthenticated GET ${p}`)
    }

    // 3. Wrong secret key rejected (401)
    const badLogin = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: 'wrong-secret' }),
    })
    assert.equal(badLogin.status, 401)
    assert.equal(badLogin.json.errorCode, 'INVALID_SECRET_KEY')

    // 4. Valid secret key login sets HttpOnly; SameSite=Strict `uf_ck` cookie
    const okLogin = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: 'cat-secret-webui-key-2026' }),
    })
    assert.equal(okLogin.status, 200)
    assert.equal(okLogin.json.ok, true)
    assert.equal(okLogin.json.session.authenticated, true)
    assert.equal(okLogin.json.session.isLoopback, true)
    assert.equal(okLogin.json.session.canAccessSettings, true)
    const ck = extractCookiePair(okLogin.headers['set-cookie'], 'uf_ck')
    assert.ok(ck, 'Expected uf_ck Set-Cookie header')
    assert.match(ck.rawHeader, /HttpOnly/)
    assert.match(ck.rawHeader, /SameSite=Strict/)
    assert.equal(okLogin.text.includes('cat-secret-webui-key-2026'), false, 'Response body must never echo secret key')

    // 5. Start a workflow and verify cookie cache grants UI access + loopback Settings read/write
    mcpServer.coordinator.startWorkflow({ workflowId: 'wf_ck_1', sourceRepoDir: repoDir, objective: 'Cookie cache UI test' })

    const wfs = await rawReq({ port: bound.port, reqPath: '/v1/workflows', headers: { host: hostHdr, cookie: ck.pair } })
    assert.equal(wfs.status, 200)
    assert.equal(wfs.json.workflowCount, 1)
    assert.equal(wfs.json.workflows[0].objective, 'Cookie cache UI test')

    const settingsGet = await rawReq({ port: bound.port, reqPath: '/v1/settings', headers: { host: hostHdr, cookie: ck.pair } })
    assert.equal(settingsGet.status, 200)
    assert.equal(settingsGet.json.isLoopback, true)
    assert.equal(settingsGet.json.immutableInvariants.monotonicGenerationFencing, true)

    // 6. Cookie-authenticated mutation WITHOUT X-UnitFlow-UI: 1 is rejected (403 CSRF_HEADER_REQUIRED)
    const csrfBlocked = await rawReq({
      port: bound.port,
      method: 'PATCH',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, cookie: ck.pair, 'content-type': 'application/json' },
      body: JSON.stringify({ patch: { maxWorkReturns: 3 } }),
    })
    assert.equal(csrfBlocked.status, 403)
    assert.equal(csrfBlocked.json.errorCode, 'CSRF_HEADER_REQUIRED')

    // 7. Cookie-authenticated mutation WITH X-UnitFlow-UI: 1 succeeds on 127.0.0.1 loopback, while immutable invariants still fail!
    const settingsPatch = await rawReq({
      port: bound.port,
      method: 'PATCH',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, cookie: ck.pair, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
      body: JSON.stringify({ patch: { maxWorkReturns: 3 } }),
    })
    assert.equal(settingsPatch.status, 200)
    assert.equal(settingsPatch.json.updated, true)
    assert.equal(settingsPatch.json.values.maxWorkReturns, 3)

    const invRejected = await rawReq({
      port: bound.port,
      method: 'PATCH',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, cookie: ck.pair, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
      body: JSON.stringify({ patch: { disableGenerationFencing: true } }),
    })
    assert.equal(invRejected.status, 400)

    // 8. POST /mcp MUST reject cookie-only auth (strictly Bearer-only!)
    const mcpCookieAttempt = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/mcp',
      headers: { host: hostHdr, cookie: ck.pair, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    })
    assert.equal(mcpCookieAttempt.status, 401, 'POST /mcp MUST NOT accept browser cookie sessions')

    // 9. Open SSE with uf_ck cookie, then logout -> SSE stream closes & old cookie rejected (401)
    let sseClosed = false
    const sseChunks = []
    await new Promise(resolve => {
      sseReq = http.request({
        host: '127.0.0.1',
        port: bound.port,
        path: '/v1/events/stream',
        headers: { host: hostHdr, cookie: ck.pair },
      }, res => {
        assert.equal(res.statusCode, 200)
        res.setEncoding('utf8')
        res.on('data', c => {
          sseChunks.push(c)
          if (sseChunks.join('').includes('event: ready')) resolve()
        })
        res.on('end', () => { sseClosed = true })
      })
      sseReq.end()
    })

    const logoutRes = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/logout',
      headers: { host: hostHdr, cookie: ck.pair, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
      body: '{}',
    })
    assert.equal(logoutRes.status, 200)
    await new Promise(r => setTimeout(r, 40))
    assert.equal(sseClosed, true, 'Logout MUST immediately sever cookie-bound SSE stream')

    const afterLogout = await rawReq({ port: bound.port, reqPath: '/v1/workflows', headers: { host: hostHdr, cookie: ck.pair } })
    assert.equal(afterLogout.status, 401)

    // 10. Brute-force login rate limit triggers 429
    let got429 = false
    for (let i = 0; i < 8; i++) {
      const r = await rawReq({
        port: bound.port,
        method: 'POST',
        reqPath: '/v1/auth/login',
        headers: { host: hostHdr, 'content-type': 'application/json' },
        body: JSON.stringify({ secretKey: `guess-${i}` }),
      })
      if (r.status === 429) {
        got429 = true
        assert.equal(r.json.errorCode, 'RATE_LIMIT_EXCEEDED')
        break
      }
    }
    assert.equal(got429, true, 'Expected 429 RATE_LIMIT_EXCEEDED after repeated login attempts')
  } finally {
    sseReq?.destroy()
    await api.stop()
    mcpServer.coordinator.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})


test('WebUI-2: Strict 127.0.0.1 loopback-only Settings enforcement (remote IP, X-Forwarded-For spoof, and trustedReverseProxy are strictly read-only viewers)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-lb-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeFixtureRepo(repoDir)

  const mcpServer = new MProtoMcpServer({ sandboxBaseDir: sandboxDir })
  mcpServer.coordinator.startWorkflow({ workflowId: 'wf_lb_1', sourceRepoDir: repoDir, objective: 'Loopback settings guard test' })

  let simulatedRemoteIp = '203.0.113.42'
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    enableWebUi: true,
    uiSecretKey: 'admin-key-loopback-check',
    remoteAddressResolver: () => simulatedRemoteIp,
    host: '127.0.0.1',
    port: 0,
  })

  try {
    const bound = await api.start()
    const hostHdr = `127.0.0.1:${bound.port}`

    // 1. Remote client (203.0.113.42) logs in with the REAL ADMIN secret key -> viewer-only!
    const remoteLogin = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: 'admin-key-loopback-check' }),
    })
    assert.equal(remoteLogin.status, 200)
    assert.equal(remoteLogin.json.session.isLoopback, false)
    assert.equal(remoteLogin.json.session.canAccessSettings, false)
    assert.equal(remoteLogin.json.session.canEditSettings, false)
    assert.equal(remoteLogin.json.session.canRunAdminActions, false)
    assert.equal(remoteLogin.json.session.viewerMode, 'read-only-viewer')
    const remoteCk = extractCookiePair(remoteLogin.headers['set-cookie'], 'uf_ck')

    // Remote client CAN view workflows and UI snapshot (200)
    const viewWf = await rawReq({ port: bound.port, reqPath: '/v1/workflows/wf_lb_1/ui', headers: { host: hostHdr, cookie: remoteCk.pair } })
    assert.equal(viewWf.status, 200)
    assert.equal(viewWf.json.workflowId, 'wf_lb_1')

    // Remote client is STRICTLY BLOCKED (403 SETTINGS_LOOPBACK_ONLY) from Settings, Config Patch, AND Workflow Actions!
    for (const [method, reqPath, body] of [
      ['GET', '/v1/settings', null],
      ['PATCH', '/v1/settings', JSON.stringify({ patch: { maxWorkReturns: 5 } })],
      ['PATCH', '/v1/config', JSON.stringify({ patch: { maxWorkReturns: 5 } })],
      ['POST', '/v1/workflows/wf_lb_1/actions', JSON.stringify({ action: 'revoke_active' })],
    ]) {
      const r = await rawReq({
        port: bound.port,
        method,
        reqPath,
        headers: {
          host: hostHdr,
          cookie: remoteCk.pair,
          'x-unitflow-ui': '1',
          ...(body ? { 'content-type': 'application/json' } : {}),
        },
        body,
      })
      assert.equal(r.status, 403, `Remote client MUST get 403 on ${method} ${reqPath}`)
      assert.equal(r.json.errorCode, 'SETTINGS_LOOPBACK_ONLY')
    }

    // Even with direct Bearer admin key from remote IP -> STILL 403 SETTINGS_LOOPBACK_ONLY!
    const remoteBearerSettings = await rawReq({
      port: bound.port,
      method: 'GET',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, authorization: 'Bearer admin-key-loopback-check' },
    })
    assert.equal(remoteBearerSettings.status, 403)
    assert.equal(remoteBearerSettings.json.errorCode, 'SETTINGS_LOOPBACK_ONLY')

    // 2. Socket is 127.0.0.1, BUT proxy header `X-Forwarded-For` / `Forwarded` / `X-Real-IP` is present -> MUST deny!
    simulatedRemoteIp = '127.0.0.1'
    for (const spoofHeader of [
      { 'x-forwarded-for': '127.0.0.1' },
      { forwarded: 'for=127.0.0.1' },
      { 'x-real-ip': '127.0.0.1' },
    ]) {
      const spoofed = await rawReq({
        port: bound.port,
        method: 'GET',
        reqPath: '/v1/settings',
        headers: { host: hostHdr, cookie: remoteCk.pair, ...spoofHeader },
      })
      assert.equal(spoofed.status, 403, `Proxy header ${Object.keys(spoofHeader)[0]} MUST block loopback Settings`)
      assert.equal(spoofed.json.errorCode, 'SETTINGS_LOOPBACK_ONLY')
    }

    // 3. Genuine direct 127.0.0.1 socket with ZERO proxy headers -> Settings ALLOWED (200)!
    const directLoopback = await rawReq({
      port: bound.port,
      method: 'GET',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, cookie: remoteCk.pair },
    })
    assert.equal(directLoopback.status, 200)
    assert.equal(directLoopback.json.isLoopback, true)
  } finally {
    await api.stop()
    mcpServer.coordinator.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})


test('WebUI-3: trustedReverseProxy=true forces read-only viewer for ALL clients; HTTPS TLS sets Secure cookie flag', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-tls-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeFixtureRepo(repoDir)

  const registry = new StaticRepoRegistry({ demo: repoDir }).freeze()
  const authority = new CapabilityTokenAuthority({
    signingSecret: 'super-strong-signing-secret-for-webui-tls-32chars',
    strictSecret: true,
  })
  const adminTok = authority.issueToken({ scope: TOKEN_SCOPE.ADMIN, sub: 'ops-admin' }).token
  const agentTok = authority.issueToken({ scope: TOKEN_SCOPE.AGENT, sub: 'worker-agent' }).token

  const mcpServer = new MProtoMcpServer({
    sandboxBaseDir: sandboxDir,
    remoteStrictMode: true,
    requireOsSandbox: true,
    strictSandboxFileOps: true,
    repoRegistry: registry,
  })

  // Part A: trustedReverseProxy=true -> even 127.0.0.1 socket cannot access Settings!
  const proxyApi = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    tokenAuthority: authority,
    enableWebUi: true,
    trustedReverseProxy: true,
    host: '127.0.0.1',
    port: 0,
  })
  try {
    const bound = await proxyApi.start()
    const hostHdr = `127.0.0.1:${bound.port}`

    // Agent capability token CANNOT log into Web UI (403 SCOPE_FORBIDDEN)
    const agentLogin = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: agentTok }),
    })
    assert.equal(agentLogin.status, 403)
    assert.equal(agentLogin.json.errorCode, 'SCOPE_FORBIDDEN')

    // Admin capability token logs in, gets cookie, can read /v1/workflows, STILL blocked from /v1/settings (proxied!)
    const adminLogin = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: adminTok }),
    })
    assert.equal(adminLogin.status, 200)
    assert.equal(adminLogin.json.session.isLoopback, false)
    assert.equal(adminLogin.json.session.canAccessSettings, false)
    const ck = extractCookiePair(adminLogin.headers['set-cookie'], 'uf_ck')
    const deniedSettings = await rawReq({
      port: bound.port,
      method: 'GET',
      reqPath: '/v1/settings',
      headers: { host: hostHdr, cookie: ck.pair },
    })
    assert.equal(deniedSettings.status, 403)
    assert.equal(deniedSettings.json.errorCode, 'SETTINGS_LOOPBACK_ONLY')
  } finally {
    await proxyApi.stop()
  }

  // Part B: Real HTTPS TLS server sets `; Secure` on `uf_ck` cookie
  const keyPath = path.join(tmp, 'key.pem')
  const certPath = path.join(tmp, 'cert.pem')
  let hasOpenssl = true
  try {
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '1', '-subj', '/CN=127.0.0.1',
    ], { stdio: 'pipe' })
  } catch {
    hasOpenssl = false
  }

  if (hasOpenssl) {
    const tlsApi = new MProtoControlApiServer({
      coordinator: mcpServer.coordinator,
      configManager: mcpServer.coordinator.configManager,
      mcpServer,
      tokenAuthority: authority,
      enableWebUi: true,
      tlsOptions: {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
      },
      host: '127.0.0.1',
      port: 0,
    })
    try {
      const bound = await tlsApi.start()
      assert.equal(bound.scheme, 'https')
      const hostHdr = `127.0.0.1:${bound.port}`
      const loginHttps = await rawReq({
        scheme: 'https',
        port: bound.port,
        method: 'POST',
        reqPath: '/v1/auth/login',
        headers: { host: hostHdr, 'content-type': 'application/json' },
        body: JSON.stringify({ secretKey: adminTok }),
      })
      assert.equal(loginHttps.status, 200)
      assert.equal(loginHttps.json.session.isLoopback, true)
      assert.equal(loginHttps.json.session.canAccessSettings, true)
      const ck = extractCookiePair(loginHttps.headers['set-cookie'], 'uf_ck')
      assert.ok(ck)
      assert.match(ck.rawHeader, /HttpOnly/)
      assert.match(ck.rawHeader, /SameSite=Strict/)
      assert.match(ck.rawHeader, /Secure/)

      const httpsSettings = await rawReq({
        scheme: 'https',
        port: bound.port,
        reqPath: '/v1/settings',
        headers: { host: hostHdr, cookie: ck.pair },
      })
      assert.equal(httpsSettings.status, 200)
      assert.equal(httpsSettings.json.isLoopback, true)
    } finally {
      await tlsApi.stop()
    }
  }

  mcpServer.coordinator.closeAll()
  authority.close()
  fs.rmSync(tmp, { recursive: true, force: true })
})

test('WebUI-4: SSE ?format=message delivers workflow events as default message frames, backlog paginates >200 events, and core-unified projects real coreGraph', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-4-'))
  const repoDir = path.join(tmp, 'repo')
  const sandboxDir = path.join(tmp, 'sandboxes')
  makeFixtureRepo(repoDir)

  const mcpServer = new MProtoMcpServer({ sandboxBaseDir: sandboxDir })
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    enableWebUi: true,
    uiSecretKey: 'sse-coregraph-secret-2026',
    host: '127.0.0.1',
    port: 0,
  })

  let sseReq = null
  try {
    const bound = await api.start()
    const hostHdr = `127.0.0.1:${bound.port}`

    // Duplicate start must fail cleanly
    await assert.rejects(() => api.start(), err => err.code === 'CONTROL_API_ALREADY_STARTED')

    // Login -> get uf_ck cookie
    const login = await rawReq({
      port: bound.port,
      method: 'POST',
      reqPath: '/v1/auth/login',
      headers: { host: hostHdr, 'content-type': 'application/json' },
      body: JSON.stringify({ secretKey: 'sse-coregraph-secret-2026' }),
    })
    assert.equal(login.status, 200)
    const ck = extractCookiePair(login.headers['set-cookie'], 'uf_ck')

    // Emit >205 synthetic events to prove backlog pagination delivers >200 without silent gap
    for (let i = 0; i < 210; i++) {
      mcpServer.coordinator.eventBus.emit('test.backlog', { workflowId: 'wf_bulk', payload: { i } })
    }

    // Open SSE with ?format=message
    let sseBuf = ''
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('SSE format=message timeout')), 4000)
      sseReq = http.request({
        host: '127.0.0.1',
        port: bound.port,
        path: '/v1/events/stream?format=message&since=0',
        headers: { host: hostHdr, cookie: ck.pair },
      }, res => {
        assert.equal(res.statusCode, 200)
        res.setEncoding('utf8')
        res.on('data', chunk => {
          sseBuf += chunk
          if (sseBuf.includes('"i":209')) {
            clearTimeout(timer)
            resolve()
          }
        })
      })
      sseReq.end()
    })
    assert.ok(sseBuf.includes('"i":209'), 'SSE backlog pagination MUST deliver events beyond 200')
    assert.equal(sseBuf.includes('event: test.backlog'), false, 'format=message MUST emit unnamed default message frames for EventSource.onmessage')

    // Start a real core-unified workflow, submit preplanning + reviewer(APPROVE), and verify real coreGraph projection!
    const startRpc = await mcpServer.handleMessage({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: {
        name: 'unitflow_start',
        arguments: {
          workflowId: 'wf_core_ui',
          sourceRepoDir: repoDir,
          objective: 'Core graph UI projection test',
          immutableRequirements: [{ reqId: 'req_1', text: 'Verify answer() returns 42' }],
          engineMode: 'core-unified',
        },
      },
    })
    const startData = startRpc.result.structuredContent
    const preClaim = mcpServer.coordinator.claimRole({
      workflowId: 'wf_core_ui',
      handoffId: startData.nextOffers[0].handoffId,
      entityId: 'planner_ui_1',
      connectionId: 'c1',
    })
    await mcpServer.handleMessage({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: {
        name: 'unitflow_role_submit',
        arguments: {
          workflowId: 'wf_core_ui',
          leaseId: preClaim.lease.leaseId,
          generation: preClaim.lease.generation,
          submissionId: 'sub_pre_ui_1',
          result: {
            planningReport: {
              understanding: 'Check answer()',
              assumptions: ['Single file'],
              design: 'Verify src/demo.mjs',
              acceptanceStrategy: 'Run node assertion',
              verification: {
                version: 1,
                requirements: [{
                  id: 'req_1', origin: 'USER', statement: 'Verify answer() returns 42',
                  source: 'Task', verification: 'node -e ...', required: true,
                }],
                deliveryRequired: false,
              },
            },
            taskGraph: {
              title: 'Core UI Graph Title',
              ruleVersion: 1,
              hierarchy: { version: 2, maxGroupDepth: 2 },
              nodes: [{ key: 'root', kind: 'leaf', label: 'Verify answer unit' }],
              edges: [],
            },
            contextGraph: {
              nodes: [{ key: 'f1', content: 'src/demo.mjs exports answer()', parents: [] }],
              bindings: [{
                task: 'root',
                instruction: 'Verify answer()',
                baseline: {
                  conditions: ['Isolated sandbox'],
                  objective: 'Core graph UI projection test',
                  executionCriteria: ['Check answer()'],
                  acceptanceCriteria: ['Returns 42'],
                  facts: ['f1'],
                },
                contexts: ['f1'],
                inheritReports: [],
                tools: ['unitflow_read', 'unitflow_bash'],
                completion: { kind: 'report' },
              }],
            },
          },
        },
      },
    })
    const revOffers = mcpServer.coordinator.listAvailableRoles('wf_core_ui')
    const revClaim = mcpServer.coordinator.claimRole({
      workflowId: 'wf_core_ui',
      handoffId: revOffers[0].handoffId,
      entityId: 'reviewer_ui_1',
      connectionId: 'c2',
    })
    await mcpServer.handleMessage({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: {
        name: 'unitflow_role_submit',
        arguments: {
          workflowId: 'wf_core_ui',
          leaseId: revClaim.lease.leaseId,
          generation: revClaim.lease.generation,
          submissionId: 'sub_rev_ui_1',
          result: { verdict: 'APPROVE', reason: 'Plan is complete and verifiable.' },
        },
      },
    })

    const uiSnap = await rawReq({
      port: bound.port,
      reqPath: '/v1/workflows/wf_core_ui/ui',
      headers: { host: hostHdr, cookie: ck.pair },
    })
    assert.equal(uiSnap.status, 200)
    assert.equal(uiSnap.json.coreGraphStatus, 'ready', 'core-unified workflow MUST expose real coreGraph!')
    assert.ok(uiSnap.json.coreGraph, 'coreGraph must be non-null after plan approval')
    assert.equal(uiSnap.json.coreGraph.title, 'Core UI Graph Title')
    assert.ok(uiSnap.json.coreGraph.nodes.length >= 1)
    assert.equal(uiSnap.json.rolesGraph.cards[0].sealed.verdict !== undefined, true)
  } finally {
    sseReq?.destroy()
    await api.stop()
    mcpServer.coordinator.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})


test('WebUI-5 (A-P1-05): MProtoControlApiServer serializes concurrent start() calls with zero orphaned listeners or subscriptions', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-conc-'))
  const mcpServer = new MProtoMcpServer({ sandboxBaseDir: path.join(tmp, 'sb') })
  const api = new MProtoControlApiServer({
    coordinator: mcpServer.coordinator,
    configManager: mcpServer.coordinator.configManager,
    mcpServer,
    enableWebUi: true,
    uiSecretKey: 'concurrent-mcp-secret-2026',
    host: '127.0.0.1',
    port: 0,
  })
  try {
    const [a, b] = await Promise.allSettled([api.start(), api.start()])
    assert.equal(a.status, 'fulfilled')
    assert.equal(b.status, 'rejected')
    assert.equal(b.reason?.code, 'CONTROL_API_ALREADY_STARTED')
    assert.equal(mcpServer.coordinator.eventBus.listeners.size, 1)
  } finally {
    await api.stop()
    assert.equal(mcpServer.coordinator.eventBus.listeners.size, 0)
    mcpServer.coordinator.closeAll()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('WebUI-6: concurrent local hybrid mode=both workers sharing UNITFLOW_MPROTO_CONTROL_PORT fall back cleanly on EADDRINUSE without crashing stdio MCP', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-webui-multiworker-'))
  const serverBin = fileURLToPath(new URL('../bin/mcp-unitflow-server.mjs', import.meta.url))
  const holder = http.createServer((_req, res) => res.end('busy'))
  await new Promise(resolve => holder.listen(0, '127.0.0.1', resolve))
  const busyPort = holder.address().port
  let child = null
  try {
    child = spawn(process.execPath, [serverBin], {
      env: {
        ...process.env,
        UNITFLOW_MPROTO_MODE: 'both',
        UNITFLOW_MPROTO_WEB_UI: '1',
        UNITFLOW_MPROTO_CONTROL_HOST: '127.0.0.1',
        UNITFLOW_MPROTO_CONTROL_PORT: String(busyPort),
        UNITFLOW_MPROTO_UI_SECRET: 'multiworker-fallback-secret',
        UNITFLOW_MPROTO_SANDBOX_DIR: path.join(tmp, 'sb'),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })
    const initReply = await new Promise((resolve, reject) => {
      let stdout = ''
      const timer = setTimeout(() => reject(new Error(`Timed out waiting for stdio initialize reply. stderr=${stderr}`)), 8000)
      child.once('exit', code => {
        clearTimeout(timer)
        reject(new Error(`Worker exited prematurely with code ${code}. stderr=${stderr}`))
      })
      child.stdout.on('data', chunk => {
        stdout += chunk.toString('utf8')
        const idx = stdout.indexOf('\n')
        if (idx >= 0) {
          clearTimeout(timer)
          resolve(JSON.parse(stdout.slice(0, idx)))
        }
      })
      child.stdin.write(JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'multiworker-test', version: '1.0.0' } },
      }) + '\n')
    })
    assert.equal(initReply.id, 1)
    assert.ok(initReply.result?.serverInfo?.name, 'stdio MCP initialize MUST succeed despite EADDRINUSE on fixed companion port')
    assert.match(stderr, /already in use.*ephemeral port/i)
    const listenMatch = stderr.match(/listening at (http:\/\/127\.0\.0\.1:(\d+))/)
    assert.ok(listenMatch, `Expected fallback ephemeral Web UI URL in stderr, got: ${stderr}`)
    assert.notEqual(Number(listenMatch[2]), busyPort)
  } finally {
    if (child && !child.killed) child.kill('SIGTERM')
    await new Promise(resolve => holder.close(resolve))
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
