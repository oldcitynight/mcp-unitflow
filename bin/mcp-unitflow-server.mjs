#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Executable Standard MCP stdio Server + Optional Hardened Companion HTTP/HTTPS Web UI, SSE & Streamable HTTP MCP Server
// Supports decoupled runtime modes (`UNITFLOW_MPROTO_MODE=stdio|http|both`) and fail-closed
// deployment profiles (`UNITFLOW_MPROTO_DEPLOYMENT_MODE=local-stdio|hybrid-local|remote-http-strict`).
//
// Optional Web UI Backend Environment Variables:
//   - UNITFLOW_MPROTO_WEB_UI=1|0            (auto-enabled when HTTP/HTTPS backend starts; set 0 to disable)
//   - UNITFLOW_MPROTO_UI_SECRET=<secret>    (falls back to UNITFLOW_MPROTO_ADMIN_TOKEN; auto-generates random secret if unset)
//   - UNITFLOW_MPROTO_UI_THEME=default|dsh|codex|chatgpt|antigravity
//   - UNITFLOW_MPROTO_TLS_CERT=<pem_path>   (enables HTTPS together with UNITFLOW_MPROTO_TLS_KEY)
//   - UNITFLOW_MPROTO_TLS_KEY=<pem_path>
//   - UNITFLOW_MPROTO_TLS_CA=<pem_path>

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { MProtoMcpServer } from '../src/mcp/server.mjs'
import { MProtoControlApiServer, DEPLOYMENT_MODE } from '../src/bridge/control-api.mjs'
import { CapabilityTokenAuthority, StaticRepoRegistry } from '../src/security/capability-auth.mjs'

const sandboxBaseDir = process.env.UNITFLOW_MPROTO_SANDBOX_DIR || path.join(os.tmpdir(), 'unitflow-mproto-sandboxes')
const attestationSecret = process.env.UNITFLOW_MPROTO_ATTESTATION_SECRET || null
const deploymentModeEnv = process.env.UNITFLOW_MPROTO_DEPLOYMENT_MODE || null
const remoteStrictMode = process.env.UNITFLOW_MPROTO_REMOTE_STRICT === '1' || deploymentModeEnv === DEPLOYMENT_MODE.REMOTE_HTTP_STRICT
const requireOsSandbox = process.env.UNITFLOW_MPROTO_REQUIRE_OS_SANDBOX === '1' || remoteStrictMode
const strictSandboxFileOps = process.env.UNITFLOW_MPROTO_STRICT_FILE_OPS === '1' || remoteStrictMode
const controlPortRaw = process.env.UNITFLOW_MPROTO_CONTROL_PORT
const controlHost = process.env.UNITFLOW_MPROTO_CONTROL_HOST || '127.0.0.1'
const trustedReverseProxy = process.env.UNITFLOW_MPROTO_TRUSTED_PROXY === '1'
const adminToken = process.env.UNITFLOW_MPROTO_ADMIN_TOKEN || null
const signingSecret = process.env.UNITFLOW_MPROTO_SIGNING_SECRET || null
const uiSecretEnv = process.env.UNITFLOW_MPROTO_UI_SECRET || null
const webUiFlag = process.env.UNITFLOW_MPROTO_WEB_UI
const defaultTheme = process.env.UNITFLOW_MPROTO_UI_THEME || 'default'
const revocationDbPath = process.env.UNITFLOW_MPROTO_REVOCATION_DB
  || (remoteStrictMode ? path.join(sandboxBaseDir, 'control-revocations.sqlite') : null)
const runtimeMode = (
  process.env.UNITFLOW_MPROTO_MODE
  || (controlPortRaw !== undefined && controlPortRaw !== '' ? 'both' : (webUiFlag === '1' ? 'both' : 'stdio'))
).toLowerCase()
if (!['stdio', 'http', 'both'].includes(runtimeMode)) {
  throw Object.assign(
    new Error(`INVALID_RUNTIME_MODE: "${runtimeMode}". Expected one of: stdio, http, both.`),
    { code: 'INVALID_RUNTIME_MODE' },
  )
}

const allowedHosts = process.env.UNITFLOW_MPROTO_ALLOWED_HOSTS
  ? process.env.UNITFLOW_MPROTO_ALLOWED_HOSTS.split(',').map(s => s.trim()).filter(Boolean)
  : null
const allowedOrigins = process.env.UNITFLOW_MPROTO_ALLOWED_ORIGINS
  ? process.env.UNITFLOW_MPROTO_ALLOWED_ORIGINS.split(',').map(s => s.trim()).filter(Boolean)
  : null

let tlsOptions = null
if (process.env.UNITFLOW_MPROTO_TLS_CERT || process.env.UNITFLOW_MPROTO_TLS_KEY) {
  if (!process.env.UNITFLOW_MPROTO_TLS_CERT || !process.env.UNITFLOW_MPROTO_TLS_KEY) {
    throw new Error('TLS_CONFIG_INCOMPLETE: Both UNITFLOW_MPROTO_TLS_CERT and UNITFLOW_MPROTO_TLS_KEY are required.')
  }
  tlsOptions = {
    cert: fs.readFileSync(process.env.UNITFLOW_MPROTO_TLS_CERT),
    key: fs.readFileSync(process.env.UNITFLOW_MPROTO_TLS_KEY),
    ...(process.env.UNITFLOW_MPROTO_TLS_CA ? { ca: fs.readFileSync(process.env.UNITFLOW_MPROTO_TLS_CA) } : {}),
  }
}

let repoRegistry = null
if (process.env.UNITFLOW_MPROTO_REPOS_JSON) {
  const parsed = JSON.parse(process.env.UNITFLOW_MPROTO_REPOS_JSON)
  repoRegistry = new StaticRepoRegistry(parsed).freeze()
}

const tokenAuthority = signingSecret
  ? new CapabilityTokenAuthority({
      signingSecret,
      strictSecret: remoteStrictMode,
      revocationDbPath,
    })
  : null

const initialConfig = {}
if (process.env.UNITFLOW_MPROTO_MAX_TREE_BYTES) {
  initialConfig.maxTreeBytes = Number(process.env.UNITFLOW_MPROTO_MAX_TREE_BYTES)
}
if (process.env.UNITFLOW_MPROTO_MAX_TREE_FILES) {
  initialConfig.maxTreeFiles = Number(process.env.UNITFLOW_MPROTO_MAX_TREE_FILES)
}
if (process.env.UNITFLOW_MPROTO_MAX_TREE_DEPTH) {
  initialConfig.maxTreeDepth = Number(process.env.UNITFLOW_MPROTO_MAX_TREE_DEPTH)
}
if (process.env.UNITFLOW_MPROTO_RO_TOOLCHAIN_PATHS && !remoteStrictMode) {
  initialConfig.roToolchainPaths = process.env.UNITFLOW_MPROTO_RO_TOOLCHAIN_PATHS
    .split(/[:,]/)
    .map(s => s.trim())
    .filter(Boolean)
}
if (process.env.UNITFLOW_MPROTO_SANDBOX_RETENTION_HOURS) {
  initialConfig.sandboxRetentionHours = Number(process.env.UNITFLOW_MPROTO_SANDBOX_RETENTION_HOURS)
}
if (process.env.UNITFLOW_MPROTO_MAX_RETAINED_SANDBOXES) {
  initialConfig.maxRetainedSandboxes = Number(process.env.UNITFLOW_MPROTO_MAX_RETAINED_SANDBOXES)
}
if (process.env.UNITFLOW_MPROTO_AUTO_PRUNE_SANDBOXES === '0') {
  initialConfig.autoPruneTerminalSandboxes = false
}

const server = new MProtoMcpServer({
  sandboxBaseDir,
  attestationSecret,
  requireOsSandbox,
  strictSandboxFileOps,
  remoteStrictMode,
  repoRegistry,
  initialConfig,
})

let controlApi = null
if (runtimeMode === 'http' || runtimeMode === 'both') {
  const effectivePort = controlPortRaw !== undefined && controlPortRaw !== '' ? Number(controlPortRaw) : 8787
  const enableWebUi = webUiFlag !== '0'
  let effectiveUiSecret = uiSecretEnv || adminToken || null
  let generatedEphemeralSecret = false
  if (enableWebUi && !effectiveUiSecret && !tokenAuthority) {
    effectiveUiSecret = randomBytes(24).toString('base64url')
    generatedEphemeralSecret = true
  }
  const makeControlApi = port => new MProtoControlApiServer({
    coordinator: server.coordinator,
    configManager: server.coordinator.configManager,
    mcpServer: server,
    tokenAuthority,
    adminToken,
    uiSecretKey: effectiveUiSecret,
    enableWebUi,
    defaultTheme,
    tlsOptions,
    host: controlHost,
    port,
    trustedReverseProxy,
    allowedHosts,
    allowedOrigins,
    deploymentMode: deploymentModeEnv ?? (remoteStrictMode ? DEPLOYMENT_MODE.REMOTE_HTTP_STRICT : DEPLOYMENT_MODE.HYBRID_LOCAL),
  })
  controlApi = makeControlApi(effectivePort)
  let bound = null
  try {
    bound = await controlApi.start()
  } catch (err) {
    // Multi-thread desktop hosts (e.g. ChatGPT Desktop / Codex app-server) may spawn multiple
    // concurrent stdio MCP workers sharing the same configured UNITFLOW_MPROTO_CONTROL_PORT.
    // In local hybrid `both` mode, never let companion Web UI port contention kill stdio MCP:
    // fall back to an ephemeral local port (0) while keeping dedicated `http` / remote-strict fail-closed.
    if (runtimeMode === 'both' && !remoteStrictMode && err?.code === 'EADDRINUSE' && effectivePort !== 0) {
      process.stderr.write(
        `[mcp-unitflow] Companion port ${effectivePort} already in use by another worker; falling back to an ephemeral port so stdio MCP stays healthy.\n`,
      )
      controlApi = makeControlApi(0)
      try {
        bound = await controlApi.start()
      } catch (fallbackErr) {
        process.stderr.write(
          `[mcp-unitflow] Companion HTTP/Web UI disabled for this worker (${fallbackErr?.code || fallbackErr?.message}); continuing in stdio MCP mode.\n`,
        )
        controlApi = null
      }
    } else {
      throw err
    }
  }
  if (bound) {
    process.stderr.write(
      `[mcp-unitflow] Control API + HTTP MCP listening at ${bound.baseUrl} `
      + `(mode=${bound.deploymentMode}, webUi=${bound.webUiEnabled}, mcp=${bound.mcpUrl})\n`,
    )
    if (generatedEphemeralSecret) {
      process.stderr.write(
        `[mcp-unitflow] Generated ephemeral Web UI secret key (127.0.0.1 loopback settings enabled): ${effectiveUiSecret}\n`,
      )
    }
  }
}

if (runtimeMode === 'stdio' || runtimeMode === 'both') {
  const rl = server.serveStdio(process.stdin, process.stdout)
  rl.on('close', () => {
    if (controlApi && runtimeMode === 'both') void controlApi.stop()
    tokenAuthority?.close()
  })
} else {
  // Headless HTTP-only daemon: stays alive even when stdin is /dev/null!
  const shutdown = () => {
    void (async () => {
      if (controlApi) await controlApi.stop()
      server.coordinator.closeAll()
      tokenAuthority?.close()
      process.exit(0)
    })()
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}
