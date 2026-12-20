// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MProtoWorkflowCoordinator } from '../src/protocol/handoff-coordinator.mjs'
import { MProtoMcpServer, SUPPORTED_MCP_PROTOCOL_VERSIONS } from '../src/mcp/server.mjs'
import { MProtoControlApiServer } from '../src/bridge/control-api.mjs'
import { CapabilityTokenAuthority } from '../src/security/capability-auth.mjs'

test('MCP-Compat-1: 2024-11-05..2026-07-28 protocol negotiation, default fallback, and legacyTextOnly tool output', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mcp-compat-1-'))
  try {
    assert.deepEqual([...SUPPORTED_MCP_PROTOCOL_VERSIONS], [
      '2026-07-28',
      '2025-11-25',
      '2025-06-18',
      '2025-03-26',
      '2024-11-05',
    ])

    const coordinator = new MProtoWorkflowCoordinator({ stateDir: path.join(tmpDir, 'state') })
    const modernServer = new MProtoMcpServer({
      coordinator,
      defaultProtocolVersion: '2025-11-25',
      legacyTextOnly: false,
    })

    for (const version of SUPPORTED_MCP_PROTOCOL_VERSIONS) {
      const init = await modernServer.handleMessage({
        jsonrpc: '2.0',
        id: `init-${version}`,
        method: 'initialize',
        params: { protocolVersion: version, clientInfo: { name: 'compat-test', version: '1.0' } },
      })
      assert.equal(init.result.protocolVersion, version)
    }

    const fallback = await modernServer.handleMessage({
      jsonrpc: '2.0',
      id: 'init-unknown',
      method: 'initialize',
      params: { protocolVersion: '2099-01-01', clientInfo: { name: 'future-client', version: '9.9' } },
    })
    assert.equal(fallback.result.protocolVersion, '2025-11-25')

    const modernCall = await modernServer.handleMessage({
      jsonrpc: '2.0',
      id: 'call-modern',
      method: 'tools/call',
      params: { name: 'unitflow_config_get', arguments: {} },
    })
    assert.equal(modernCall.result.isError, false)
    assert.ok('structuredContent' in modernCall.result, 'Modern slot must emit structuredContent')
    assert.deepEqual(JSON.parse(modernCall.result.content[0].text), modernCall.result.structuredContent)

    const legacyServer = new MProtoMcpServer({
      coordinator,
      defaultProtocolVersion: '2024-11-05',
      legacyTextOnly: true,
    })
    const legacyFallback = await legacyServer.handleMessage({
      jsonrpc: '2.0',
      id: 'init-legacy',
      method: 'initialize',
      params: { protocolVersion: '1999-01-01' },
    })
    assert.equal(legacyFallback.result.protocolVersion, '2024-11-05')

    const legacyCall = await legacyServer.handleMessage({
      jsonrpc: '2.0',
      id: 'call-legacy',
      method: 'tools/call',
      params: { name: 'unitflow_config_get', arguments: {} },
    })
    assert.equal(legacyCall.result.isError, false)
    assert.equal('structuredContent' in legacyCall.result, false, 'Legacy text-only slot must omit structuredContent')
    const parsedLegacy = JSON.parse(legacyCall.result.content[0].text)
    assert.equal(typeof parsedLegacy, 'object')
    assert.equal(typeof parsedLegacy.version, 'number')
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

test('MCP-Compat-2: Streamable HTTP POST /mcp accepts 2024-11-05..2026-07-28 and rejects unsupported versions', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mcp-compat-2-'))
  let apiServer = null
  try {
    const coordinator = new MProtoWorkflowCoordinator({ stateDir: path.join(tmpDir, 'state') })
    const mcpServer = new MProtoMcpServer({
      coordinator,
      defaultProtocolVersion: '2025-11-25',
      legacyTextOnly: false,
    })
    const tokenAuthority = new CapabilityTokenAuthority({
      signingSecret: 'test-mcp-compat-master-secret-32bytes!!',
      strictSecret: true,
    })
    const adminToken = tokenAuthority.issueToken({ scope: 'admin', sub: 'compat-admin', ttlSec: 300 }).token

    apiServer = new MProtoControlApiServer({
      coordinator,
      mcpServer,
      tokenAuthority,
      host: '127.0.0.1',
      port: 0,
    })
    const started = await apiServer.start()

    for (const version of SUPPORTED_MCP_PROTOCOL_VERSIONS) {
      const res = await fetch(`${started.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${adminToken}`,
          'mcp-protocol-version': version,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: `http-${version}`,
          method: 'initialize',
          params: { protocolVersion: version },
        }),
      })
      assert.equal(res.status, 200, `Expected 200 for MCP-Protocol-Version ${version}`)
      assert.equal(res.headers.get('mcp-protocol-version'), version)
      const body = await res.json()
      assert.equal(body.result.protocolVersion, version)
    }

    const badRes = await fetch(`${started.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`,
        'mcp-protocol-version': '2023-01-01',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'bad', method: 'ping', params: {} }),
    })
    assert.equal(badRes.status, 400)
    const badBody = await badRes.json()
    assert.equal(badBody.errorCode, 'UNSUPPORTED_MCP_PROTOCOL_VERSION')
    assert.deepEqual(badBody.supportedVersions, [...SUPPORTED_MCP_PROTOCOL_VERSIONS])
  } finally {
    if (apiServer) await apiServer.stop()
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})
