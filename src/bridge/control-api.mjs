// SPDX-License-Identifier: GPL-3.0-only
// Zero-Dependency Hardened HTTP/HTTPS + SSE Control, Optional Web UI & Streamable HTTP MCP Server
// for Remote Split-Host Agents AND Derived Client Plugins
// (ChatGPT Desktop, Codex CLI/App, Antigravity APP, OpenCode, Pi, Web UI).
//
// Security Rings (S-P0-1 / P1-1 / P1-2 / P1-4 / P1-5 / P2-2 + Web UI Auth & Loopback Settings):
//   - Unified fail-closed deployment modes: `local-stdio | hybrid-local | remote-http-strict`
//   - Non-loopback & `remote-http-strict` fail-closed startup gate: refuses incomplete security stacks!
//   - Secret-key Web UI login (`POST /v1/auth/login`) -> opaque `uf_ck` HttpOnly; SameSite=Strict (+ Secure on HTTPS) cookie session cache
//   - Strict direct-loopback (`127.0.0.1` / `::1`) enforcement on Settings & mutation routes (`403 SETTINGS_LOOPBACK_ONLY` for all non-loopback/proxied clients)
//   - Constant-time SHA-256 `timingSafeEqual` secret check + pre-auth per-IP rate limiting
//   - Anti-DNS-rebinding Host allowlist + Anti-CSRF Origin allowlist + `X-UnitFlow-UI: 1` CSRF guard on cookie mutations
//   - 3-Scope HMAC-SHA256 CapabilityTokenAuthority (`agent` | `ui_readonly` | `admin`) with persistent jti revocation
//   - POST /mcp (Streamable HTTP MCP 2024-11-05 .. 2026-07-28, strictly Bearer-only) & GET /mcp -> 405 Method Not Allowed
//   - Bounded SSE client cap (maxSseClients=64) with immediate token/session revocation & expiry disconnection
//   - HTTP server timeouts (headersTimeout / requestTimeout / keepAliveTimeout)

import http from 'node:http'
import https from 'node:https'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { URL } from 'node:url'
import { detectBwrap } from '../sandbox/os-confinement.mjs'
import { probeCowCapabilities } from '../sandbox/cow-materializer.mjs'
import { TOKEN_SCOPE } from '../security/capability-auth.mjs'
import { SUPPORTED_MCP_PROTOCOL_VERSIONS, MCP_PROTOCOL_VERSION } from '../mcp/server.mjs'
import { buildWorkflowUiSnapshotAsync, buildServerUiOverviewAsync } from './ui-projection.mjs'

export const DEPLOYMENT_MODE = Object.freeze({
  LOCAL_STDIO: 'local-stdio',
  HYBRID_LOCAL: 'hybrid-local',
  REMOTE_HTTP_STRICT: 'remote-http-strict',
})

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost'])
const LOOPBACK_REMOTE_ADDRS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
const PROXY_FORWARD_HEADERS = Object.freeze([
  'x-forwarded-for',
  'forwarded',
  'x-real-ip',
  'cf-connecting-ip',
  'true-client-ip',
])

const WEB_UI_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ')

function isLoopbackBindHost(host) {
  const h = String(host ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '')
  return LOOPBACK_HOSTS.has(h)
}

function normalizeHostHeader(rawHost) {
  return String(rawHost ?? '').trim().toLowerCase()
}

function extractHostname(hostHeader) {
  const h = normalizeHostHeader(hostHeader)
  if (!h) return ''
  if (h.startsWith('[')) {
    const end = h.indexOf(']')
    return end > 0 ? h.slice(1, end) : h
  }
  const idx = h.lastIndexOf(':')
  return idx > 0 ? h.slice(0, idx) : h
}

function isLoopbackOrigin(origin) {
  try {
    const u = new URL(origin)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
    const hn = u.hostname.toLowerCase().replace(/^\[|\]$/g, '')
    return LOOPBACK_HOSTS.has(hn)
  } catch {
    return false
  }
}

function constantTimeEqualsSecret(a, b) {
  const ha = createHash('sha256').update(String(a)).digest()
  const hb = createHash('sha256').update(String(b)).digest()
  return timingSafeEqual(ha, hb)
}

function sha256Hex(value) {
  return createHash('sha256').update(String(value)).digest('hex')
}

function parseCookies(cookieHeader) {
  const out = Object.create(null)
  const raw = String(cookieHeader ?? '')
  if (!raw) return out
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    if (k) out[k] = v
  }
  return out
}

function readJsonBody(req, maxBytes = 512 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks = []
    req.on('data', c => {
      size += c.length
      if (size > maxBytes) {
        reject(Object.assign(new Error('BODY_TOO_LARGE'), { statusCode: 413, code: 'BODY_TOO_LARGE' }))
        req.destroy()
        return
      }
      chunks.push(c)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim()
      if (!raw) return resolve({})
      try {
        resolve(JSON.parse(raw))
      } catch {
        reject(Object.assign(new Error('INVALID_JSON'), { statusCode: 400, code: 'INVALID_JSON' }))
      }
    })
    req.on('error', reject)
  })
}

async function tryLoadDefaultUiAssets() {
  const candidates = [
    () => import('../../vendor/unitflow-ui/web/assets.mjs'),
    () => import('../../../unitflow-ui/web/assets.mjs'),
    () => import('unitflow-ui/web-assets'),
  ]
  for (const load of candidates) {
    try {
      const mod = await load()
      if (typeof mod.createWebUiAssetLoader === 'function') {
        return mod.createWebUiAssetLoader()
      }
    } catch {}
  }
  return null
}

export class MProtoControlApiServer {
  constructor({
    coordinator,
    configManager,
    mcpServer = null,
    tokenAuthority = null,
    adminToken = null,
    uiSecretKey = null,
    enableWebUi = false,
    uiAssets = null,
    requireWebAuth = null,
    cookieName = 'uf_ck',
    cookieTtlSeconds = 43200,
    maxCookieSessions = 256,
    maxLoginAttemptsPerMinute = 20,
    defaultTheme = 'default',
    enforceLoopbackSettings = true,
    remoteAddressResolver = null,
    host = '127.0.0.1',
    port = 0,
    tlsOptions = null,
    trustedReverseProxy = false,
    allowedOrigins = null,
    allowedHosts = null,
    deploymentMode = null,
    maxSseClients = 64,
  }) {
    this.coordinator = coordinator
    this.configManager = configManager
    this.mcpServer = mcpServer
    this.tokenAuthority = tokenAuthority
    this.adminToken = adminToken
    this.uiSecretKey = uiSecretKey ?? adminToken ?? null
    this.enableWebUi = Boolean(enableWebUi || uiAssets)
    this.uiAssets = uiAssets
    this.requireWebAuth = requireWebAuth !== null
      ? Boolean(requireWebAuth)
      : Boolean(this.enableWebUi || uiSecretKey)
    this.cookieName = String(cookieName || 'uf_ck')
    this.cookieTtlSeconds = Math.max(60, Math.min(604800, Number(cookieTtlSeconds) || 43200))
    this.maxCookieSessions = Math.max(8, Number(maxCookieSessions) || 256)
    this.maxLoginAttemptsPerMinute = Math.max(3, Number(maxLoginAttemptsPerMinute) || 20)
    this.defaultTheme = String(defaultTheme || 'default')
    this.enforceLoopbackSettings = enforceLoopbackSettings !== false
    this.remoteAddressResolver = typeof remoteAddressResolver === 'function' ? remoteAddressResolver : null
    this.host = host
    this.port = port
    this.tlsOptions = tlsOptions
    this.trustedReverseProxy = Boolean(trustedReverseProxy)
    this.deploymentMode = deploymentMode ?? (
      (!isLoopbackBindHost(host) || coordinator?.remoteStrictMode)
        ? DEPLOYMENT_MODE.REMOTE_HTTP_STRICT
        : DEPLOYMENT_MODE.HYBRID_LOCAL
    )
    this.maxSseClients = Math.max(1, Number(maxSseClients) || 64)
    this.allowedOrigins = Array.isArray(allowedOrigins) ? new Set(allowedOrigins) : (allowedOrigins instanceof Set ? allowedOrigins : null)
    this.allowedHosts = Array.isArray(allowedHosts)
      ? new Set(allowedHosts.map(h => normalizeHostHeader(h)))
      : (allowedHosts instanceof Set ? new Set([...allowedHosts].map(h => normalizeHostHeader(h))) : null)
    this.server = null
    this.boundPort = null
    this.sseClients = new Set()
    this.cookieSessions = new Map()
    this.loginRateWindows = new Map()
    this.unsubscribeBus = null
    this.unsubscribeRevoke = null
    this.sseSweepTimer = null
  }

  #clientRemoteAddress(req) {
    if (this.remoteAddressResolver) {
      return String(this.remoteAddressResolver(req) ?? '').trim()
    }
    return String(req.socket?.remoteAddress ?? '').trim()
  }

  #isDirectLoopbackRequest(req) {
    // Behind a reverse proxy, socket.remoteAddress is the proxy (127.0.0.1), NOT the client!
    if (this.trustedReverseProxy) return false
    for (const h of PROXY_FORWARD_HEADERS) {
      if (req.headers[h] !== undefined && String(req.headers[h]).trim() !== '') {
        return false
      }
    }
    const addr = this.#clientRemoteAddress(req).toLowerCase()
    return LOOPBACK_REMOTE_ADDRS.has(addr)
  }

  #requireLoopbackSettingsAccess(req) {
    if (!this.enforceLoopbackSettings) return { ok: true }
    if (!this.#isDirectLoopbackRequest(req)) {
      return { ok: false, status: 403, errorCode: 'SETTINGS_LOOPBACK_ONLY' }
    }
    return { ok: true }
  }

  #checkLoginRateLimit(clientKey) {
    if (this.tokenAuthority) {
      const rl = this.tokenAuthority.checkPreAuthRateLimit(clientKey)
      if (!rl.allowed) return rl
    }
    const now = Date.now()
    const windowMs = 60000
    const list = (this.loginRateWindows.get(clientKey) ?? []).filter(ts => now - ts < windowMs)
    if (list.length >= this.maxLoginAttemptsPerMinute) {
      this.loginRateWindows.set(clientKey, list)
      return { allowed: false, status: 429, errorCode: 'RATE_LIMIT_EXCEEDED' }
    }
    if (!this.loginRateWindows.has(clientKey) && this.loginRateWindows.size >= 2048) {
      for (const [k, tsList] of [...this.loginRateWindows.entries()]) {
        if (!tsList.some(ts => now - ts < windowMs)) this.loginRateWindows.delete(k)
      }
      if (this.loginRateWindows.size >= 2048) {
        const oldestKey = this.loginRateWindows.keys().next().value
        if (oldestKey) this.loginRateWindows.delete(oldestKey)
      }
    }
    list.push(now)
    this.loginRateWindows.set(clientKey, list)
    return { allowed: true }
  }

  #corsHeaders(req, extra = {}) {
    const origin = req.headers.origin ? String(req.headers.origin) : null
    const base = {
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'access-control-allow-headers': 'content-type, authorization, mcp-protocol-version, x-unitflow-ui',
      'access-control-expose-headers': 'mcp-protocol-version',
      'access-control-allow-methods': 'GET, POST, PATCH, OPTIONS',
      ...extra,
    }
    if (origin) {
      base['access-control-allow-origin'] = origin
      base['access-control-allow-credentials'] = 'true'
      base.vary = 'Origin'
    } else if (!this.tokenAuthority && !this.allowedOrigins && !this.enableWebUi && isLoopbackBindHost(this.host)) {
      base['access-control-allow-origin'] = '*'
    }
    return base
  }

  #sendJson(req, res, status, data, extraHeaders = {}) {
    const body = JSON.stringify(data)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      ...this.#corsHeaders(req, extraHeaders),
    })
    res.end(body)
  }

  #buildSetCookieHeader(rawToken, maxAgeSeconds) {
    const parts = [
      `${this.cookieName}=${rawToken}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      `Max-Age=${maxAgeSeconds}`,
    ]
    if (this.tlsOptions) parts.push('Secure')
    return parts.join('; ')
  }

  #checkHostAndOrigin(req) {
    // 1. Strict Host validation (anti-DNS-rebinding)
    const rawHost = normalizeHostHeader(req.headers.host)
    if (!rawHost) {
      return { ok: false, status: 403, errorCode: 'HOST_NOT_ALLOWED' }
    }
    const hostname = extractHostname(rawHost)
    if (this.allowedHosts) {
      if (!this.allowedHosts.has(rawHost) && !this.allowedHosts.has(hostname)) {
        return { ok: false, status: 403, errorCode: 'HOST_NOT_ALLOWED' }
      }
    } else if (isLoopbackBindHost(this.host)) {
      if (!LOOPBACK_HOSTS.has(hostname)) {
        return { ok: false, status: 403, errorCode: 'HOST_NOT_ALLOWED' }
      }
    } else {
      const bindHost = String(this.host).trim().toLowerCase().replace(/^\[|\]$/g, '')
      if (hostname !== bindHost) {
        return { ok: false, status: 403, errorCode: 'HOST_NOT_ALLOWED' }
      }
    }

    // 2. Strict Origin validation (anti-CSRF) whenever Origin header is present
    const origin = req.headers.origin ? String(req.headers.origin).trim() : null
    if (origin) {
      if (this.allowedOrigins) {
        if (!this.allowedOrigins.has(origin)) {
          return { ok: false, status: 403, errorCode: 'ORIGIN_NOT_ALLOWED' }
        }
      } else if (!isLoopbackOrigin(origin)) {
        // Also permit exact same-origin when bound directly on TLS non-loopback host
        const scheme = this.tlsOptions ? 'https' : 'http'
        const expectedSelfOrigin = `${scheme}://${rawHost}`
        if (origin.toLowerCase() !== expectedSelfOrigin) {
          return { ok: false, status: 403, errorCode: 'ORIGIN_NOT_ALLOWED' }
        }
      }
    }

    return { ok: true }
  }

  #extractBearerToken(req) {
    const auth = String(req.headers.authorization ?? '').trim()
    if (!auth.startsWith('Bearer ')) return null
    return auth.slice('Bearer '.length).trim() || null
  }

  #readCookieSession(req) {
    const cookies = parseCookies(req.headers.cookie)
    const raw = cookies[this.cookieName]
    if (!raw) return null
    const digest = sha256Hex(raw)
    const entry = this.cookieSessions.get(digest)
    if (!entry) return null
    const now = Date.now()
    if (now >= entry.expiresAt) {
      this.#disposeCookieSession(digest)
      return null
    }
    if (entry.claims) {
      const nowSec = Math.floor(now / 1000)
      if (Number.isFinite(entry.claims.exp) && nowSec >= entry.claims.exp) {
        this.#disposeCookieSession(digest)
        return null
      }
      if (entry.claims.jti && this.tokenAuthority?.revokedJtis?.has(entry.claims.jti)) {
        this.#disposeCookieSession(digest)
        return null
      }
    }
    return { ...entry, sessionHash: digest }
  }

  #createCookieSession({ role, scope, claims = null }) {
    const raw = randomBytes(32).toString('base64url')
    const digest = sha256Hex(raw)
    const now = Date.now()
    const claimExpMs = Number.isFinite(claims?.exp) ? claims.exp * 1000 : Infinity
    const ttlMs = this.cookieTtlSeconds * 1000
    const expiresAt = Math.min(now + ttlMs, claimExpMs)
    if (this.cookieSessions.size >= this.maxCookieSessions) {
      const oldestKey = this.cookieSessions.keys().next().value
      if (oldestKey) this.#disposeCookieSession(oldestKey)
    }
    this.cookieSessions.set(digest, {
      role,
      scope,
      claims,
      jti: claims?.jti ?? null,
      createdAt: now,
      expiresAt,
    })
    const maxAge = Math.max(1, Math.floor((expiresAt - now) / 1000))
    return { raw, digest, maxAge, expiresAt }
  }

  #disposeCookieSession(digest) {
    if (!digest) return
    this.cookieSessions.delete(digest)
    for (const client of [...this.sseClients]) {
      if (client.sessionHash === digest) {
        this.sseClients.delete(client)
        try { client.res.end() } catch {}
      }
    }
  }

  #buildClientAccess(req, auth) {
    const isLoopback = this.#isDirectLoopbackRequest(req)
    const authenticated = Boolean(auth?.authenticated ?? auth?.ok)
    const scope = auth?.scope ?? auth?.claims?.scope ?? null
    const callerRole = auth?.callerRole ?? 'viewer'
    const isAdmin = authenticated && (
      scope === TOKEN_SCOPE.ADMIN
      || callerRole === 'controller'
      || callerRole === 'plugin-admin'
    )
    const canAccessSettings = isLoopback && isAdmin
    const canEditSettings = isLoopback && isAdmin
    const canRunAdminActions = isLoopback && isAdmin
    return {
      authenticated,
      authRequired: Boolean(this.tokenAuthority || this.requireWebAuth || this.uiSecretKey || this.adminToken),
      role: isAdmin ? 'admin' : (authenticated ? 'viewer' : null),
      scope,
      isLoopback,
      canAccessSettings,
      canEditSettings,
      canRunAdminActions,
      viewerMode: canEditSettings ? 'loopback-admin' : 'read-only-viewer',
      defaultTheme: this.defaultTheme,
    }
  }

  #authenticate(req, { allowedScopes = null, requireLegacyAdmin = false, allowCookie = true, isMutation = false } = {}) {
    const bearerRaw = this.#extractBearerToken(req)

    if (bearerRaw) {
      if (this.tokenAuthority) {
        const clientKey = this.#clientRemoteAddress(req) || 'unknown'
        const preAuth = this.tokenAuthority.checkPreAuthRateLimit(clientKey)
        if (!preAuth.allowed) {
          return { ok: false, status: preAuth.status, errorCode: preAuth.errorCode }
        }
        const verified = this.tokenAuthority.verifyToken(bearerRaw)
        if (verified.valid) {
          const { claims } = verified
          if (Array.isArray(allowedScopes) && !allowedScopes.includes(claims.scope)) {
            return { ok: false, status: 403, errorCode: 'SCOPE_FORBIDDEN', scope: claims.scope }
          }
          return {
            ok: true,
            authenticated: true,
            authMethod: 'bearer',
            claims,
            scope: claims.scope,
            callerRole: claims.scope === TOKEN_SCOPE.ADMIN ? 'controller' : claims.scope,
          }
        }
        if (!this.uiSecretKey || !constantTimeEqualsSecret(bearerRaw, this.uiSecretKey)) {
          return { ok: false, status: verified.status, errorCode: verified.errorCode }
        }
        if (Array.isArray(allowedScopes) && !allowedScopes.includes(TOKEN_SCOPE.ADMIN)) {
          return { ok: false, status: 403, errorCode: 'SCOPE_FORBIDDEN', scope: TOKEN_SCOPE.ADMIN }
        }
        return {
          ok: true,
          authenticated: true,
          authMethod: 'bearer',
          claims: null,
          scope: TOKEN_SCOPE.ADMIN,
          callerRole: 'controller',
        }
      }

      const secret = this.uiSecretKey || this.adminToken
      if (secret && constantTimeEqualsSecret(bearerRaw, secret)) {
        return {
          ok: true,
          authenticated: true,
          authMethod: 'bearer',
          claims: null,
          scope: TOKEN_SCOPE.ADMIN,
          callerRole: 'plugin-admin',
        }
      }
      return { ok: false, status: 401, errorCode: 'UNAUTHORIZED_ADMIN_TOKEN' }
    }

    if (allowCookie) {
      const cookieSess = this.#readCookieSession(req)
      if (cookieSess) {
        if (Array.isArray(allowedScopes) && !allowedScopes.includes(cookieSess.scope)) {
          return { ok: false, status: 403, errorCode: 'SCOPE_FORBIDDEN', scope: cookieSess.scope }
        }
        if (isMutation && String(req.headers['x-unitflow-ui'] ?? '').trim() !== '1') {
          return { ok: false, status: 403, errorCode: 'CSRF_HEADER_REQUIRED' }
        }
        return {
          ok: true,
          authenticated: true,
          authMethod: 'cookie',
          sessionHash: cookieSess.sessionHash,
          claims: cookieSess.claims,
          scope: cookieSess.scope,
          callerRole: cookieSess.role === 'admin' ? 'controller' : cookieSess.role,
          expiresAt: cookieSess.expiresAt,
        }
      }
    }

    if (this.tokenAuthority) {
      const clientKey = this.#clientRemoteAddress(req) || 'unknown'
      const preAuth = this.tokenAuthority.checkPreAuthRateLimit(clientKey)
      if (!preAuth.allowed) {
        return { ok: false, status: preAuth.status, errorCode: preAuth.errorCode }
      }
      return { ok: false, status: 401, errorCode: 'AUTH_BEARER_REQUIRED' }
    }

    if (this.requireWebAuth) {
      return { ok: false, status: 401, errorCode: 'AUTH_REQUIRED' }
    }

    // Legacy local loopback mode (only permitted in hybrid-local without Web UI auth gate!)
    if (!this.adminToken) return { ok: true, authenticated: true, claims: null, scope: TOKEN_SCOPE.ADMIN, callerRole: 'plugin-admin' }
    if (!requireLegacyAdmin) return { ok: true, authenticated: false, claims: null, scope: TOKEN_SCOPE.UI_READONLY, callerRole: 'viewer' }
    return { ok: false, status: 401, errorCode: 'UNAUTHORIZED_ADMIN_TOKEN' }
  }

  #validateDeploymentSecurity() {
    if (!Object.values(DEPLOYMENT_MODE).includes(this.deploymentMode)) {
      throw Object.assign(new Error(`INVALID_DEPLOYMENT_MODE: ${this.deploymentMode}`), { code: 'INVALID_DEPLOYMENT_MODE' })
    }
    if (this.deploymentMode === DEPLOYMENT_MODE.LOCAL_STDIO) {
      throw Object.assign(
        new Error('HTTP_SERVER_FORBIDDEN_IN_LOCAL_STDIO_MODE'),
        { code: 'HTTP_SERVER_FORBIDDEN_IN_LOCAL_STDIO_MODE' },
      )
    }
    if (this.enableWebUi && !this.uiSecretKey && !this.adminToken && !this.tokenAuthority) {
      throw Object.assign(
        new Error('WEB_UI_SECRET_REQUIRED: Refusing to start Web UI backend without uiSecretKey, adminToken, or tokenAuthority.'),
        { code: 'WEB_UI_SECRET_REQUIRED' },
      )
    }
    const nonLoopback = !isLoopbackBindHost(this.host)
    // 1. Non-loopback transport gate: refuse plaintext HTTP without TLS or trustedReverseProxy
    if (nonLoopback && !this.tlsOptions && !this.trustedReverseProxy) {
      throw Object.assign(
        new Error('REMOTE_TLS_OR_TRUSTED_PROXY_REQUIRED: Refusing plaintext HTTP bind on non-loopback address without tlsOptions or trustedReverseProxy=true.'),
        { code: 'REMOTE_TLS_OR_TRUSTED_PROXY_REQUIRED' },
      )
    }
    // 2. S-P0-1 Unified fail-closed security stack check for remote-http-strict / non-loopback!
    if (this.deploymentMode === DEPLOYMENT_MODE.REMOTE_HTTP_STRICT || nonLoopback) {
      if (!this.tokenAuthority) {
        throw Object.assign(
          new Error('REMOTE_STRICT_AUTH_REQUIRED: CapabilityTokenAuthority is mandatory in remote-http-strict or non-loopback mode.'),
          { code: 'REMOTE_STRICT_AUTH_REQUIRED' },
        )
      }
      const missing = []
      if (!this.coordinator?.remoteStrictMode) missing.push('remoteStrictMode')
      if (!this.coordinator?.requireOsSandbox) missing.push('requireOsSandbox')
      if (!this.coordinator?.strictSandboxFileOps) missing.push('strictSandboxFileOps')
      if (!this.coordinator?.repoRegistry) missing.push('repoRegistry')
      if (missing.length > 0) {
        throw Object.assign(
          new Error(`REMOTE_STRICT_SECURITY_INCOMPLETE: missing required invariants: ${missing.join(', ')}`),
          { code: 'REMOTE_STRICT_SECURITY_INCOMPLETE', missing },
        )
      }
    }
  }

  #isWebUiReady() {
    return Boolean(this.enableWebUi && this.uiAssets && this.uiAssets.hasCoreViewModel !== false)
  }

  #formatSseFrame(ev, messageMode = false) {
    if (messageMode) {
      return `id: ${ev.seq}\ndata: ${JSON.stringify(ev)}\n\n`
    }
    return `id: ${ev.seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`
  }

  #evictExpiredSseClients() {
    const now = Date.now()
    const nowSec = Math.floor(now / 1000)
    for (const [digest, sess] of [...this.cookieSessions.entries()]) {
      if (now >= sess.expiresAt) this.#disposeCookieSession(digest)
    }
    for (const client of [...this.sseClients]) {
      const expired = Number.isFinite(client.expSec) && nowSec >= client.expSec
      const revoked = Boolean(client.jti && this.tokenAuthority?.revokedJtis?.has(client.jti))
      const sessionGone = Boolean(client.sessionHash && !this.cookieSessions.has(client.sessionHash))
      if (expired || revoked || sessionGone) {
        this.sseClients.delete(client)
        try { client.res.end() } catch {}
      }
    }
    for (const [key, tsList] of [...this.loginRateWindows.entries()]) {
      const fresh = tsList.filter(ts => now - ts < 60000)
      if (fresh.length === 0) this.loginRateWindows.delete(key)
      else this.loginRateWindows.set(key, fresh)
    }
  }

  #cleanupLifecycleResources() {
    this.unsubscribeBus?.()
    this.unsubscribeBus = null
    this.unsubscribeRevoke?.()
    this.unsubscribeRevoke = null
    if (this.sseSweepTimer) {
      clearInterval(this.sseSweepTimer)
      this.sseSweepTimer = null
    }
  }

  async start() {
    if (this._lifecycleState === 'STARTING' || this._lifecycleState === 'RUNNING' || this.server) {
      throw Object.assign(new Error('CONTROL_API_ALREADY_STARTED'), { code: 'CONTROL_API_ALREADY_STARTED' })
    }
    if (this._lifecycleState === 'STOPPING' && this._stopPromise) {
      await this._stopPromise
    }
    this.#validateDeploymentSecurity()

    // Reserve startup ownership synchronously before any await (prevents concurrent start() orphaning).
    this._lifecycleState = 'STARTING'
    this._stopRequestedDuringStart = false

    const startTask = (async () => {
      try {
        if (this.enableWebUi && !this.uiAssets) {
          this.uiAssets = await tryLoadDefaultUiAssets()
        }
      } catch (err) {
        this._lifecycleState = 'STOPPED'
        throw err
      }
      if (this._stopRequestedDuringStart) {
        this._lifecycleState = 'STOPPED'
        throw Object.assign(new Error('CONTROL_API_STOPPED_DURING_START'), { code: 'CONTROL_API_STOPPED_DURING_START' })
      }

      const handler = (req, res) => { void this.#handleRequest(req, res) }
      const srv = this.tlsOptions
        ? https.createServer(this.tlsOptions, handler)
        : http.createServer(handler)
      srv.headersTimeout = 15000
      srv.requestTimeout = 60000
      srv.keepAliveTimeout = 30000

      if (this.coordinator.eventBus) {
        this.unsubscribeBus = this.coordinator.eventBus.subscribe(ev => {
          const nowSec = Math.floor(Date.now() / 1000)
          for (const client of [...this.sseClients]) {
            if (Number.isFinite(client.expSec) && nowSec >= client.expSec) {
              this.sseClients.delete(client)
              try { client.res.end() } catch {}
              continue
            }
            if (client.sessionHash && !this.cookieSessions.has(client.sessionHash)) {
              this.sseClients.delete(client)
              try { client.res.end() } catch {}
              continue
            }
            if (client.workflowId && ev.workflowId && client.workflowId !== ev.workflowId) continue
            if (Array.isArray(client.allowedWorkflowIds) && ev.workflowId && !client.allowedWorkflowIds.includes(ev.workflowId)) continue
            try { client.res.write(this.#formatSseFrame(ev, client.messageMode)) } catch {}
          }
        })
      }

      if (this.tokenAuthority && typeof this.tokenAuthority.onRevoke === 'function') {
        this.unsubscribeRevoke = this.tokenAuthority.onRevoke(revokedJti => {
          for (const [digest, sess] of [...this.cookieSessions.entries()]) {
            if (sess.jti === revokedJti) this.#disposeCookieSession(digest)
          }
          for (const client of [...this.sseClients]) {
            if (client.jti === revokedJti) {
              this.sseClients.delete(client)
              try { client.res.end() } catch {}
            }
          }
        })
      }

      this.sseSweepTimer = setInterval(() => this.#evictExpiredSseClients(), 15000)
      this.sseSweepTimer.unref?.()

      try {
        await new Promise((resolve, reject) => {
          srv.once('error', reject)
          srv.listen(this.port, this.host, resolve)
        })
      } catch (err) {
        this.#cleanupLifecycleResources()
        try { srv.close() } catch {}
        this._lifecycleState = 'STOPPED'
        throw err
      }

      if (this._stopRequestedDuringStart) {
        this.#cleanupLifecycleResources()
        await new Promise(resolve => srv.close(resolve))
        this._lifecycleState = 'STOPPED'
        throw Object.assign(new Error('CONTROL_API_STOPPED_DURING_START'), { code: 'CONTROL_API_STOPPED_DURING_START' })
      }

      this.server = srv
      this._lifecycleState = 'RUNNING'
      const addr = this.server.address()
      this.boundPort = addr.port
      const scheme = this.tlsOptions ? 'https' : 'http'
      const hostDisplay = addr.address.includes(':') ? `[${addr.address}]` : addr.address
      const webUiReady = this.#isWebUiReady()
      return {
        host: addr.address,
        port: addr.port,
        scheme,
        deploymentMode: this.deploymentMode,
        webUiEnabled: webUiReady,
        baseUrl: `${scheme}://${hostDisplay}:${addr.port}`,
        webUiUrl: webUiReady ? `${scheme}://${hostDisplay}:${addr.port}/` : null,
        mcpUrl: `${scheme}://${hostDisplay}:${addr.port}/mcp`,
      }
    })()

    this._startPromise = startTask
    try {
      return await startTask
    } finally {
      if (this._startPromise === startTask) this._startPromise = null
    }
  }

  async stop() {
    if (this._lifecycleState === 'STOPPING' && this._stopPromise) {
      return this._stopPromise
    }
    const stopTask = (async () => {
      if (this._lifecycleState === 'STARTING' && this._startPromise) {
        this._stopRequestedDuringStart = true
        try { await this._startPromise } catch {}
      }
      this._lifecycleState = 'STOPPING'
      this.#cleanupLifecycleResources()
      for (const c of this.sseClients) {
        try { c.res.end() } catch {}
      }
      this.sseClients.clear()
      this.cookieSessions.clear()
      this.loginRateWindows.clear()
      if (this.server) {
        const srv = this.server
        this.server = null
        await new Promise(resolve => srv.close(resolve))
      }
      this._lifecycleState = 'STOPPED'
    })()
    this._stopPromise = stopTask
    try {
      await stopTask
    } finally {
      if (this._stopPromise === stopTask) this._stopPromise = null
    }
  }

  async #handleRequest(req, res) {
    const netCheck = this.#checkHostAndOrigin(req)
    if (!netCheck.ok) {
      return this.#sendJson(req, res, netCheck.status, { ok: false, errorCode: netCheck.errorCode })
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204, this.#corsHeaders(req))
      res.end()
      return
    }

    const scheme = this.tlsOptions ? 'https' : 'http'
    const url = new URL(req.url, `${scheme}://${req.headers.host || '127.0.0.1'}`)
    const pathname = url.pathname

    try {
      // Optional Unified Web UI Static Shell & Modules (zero secrets embedded; auth enforced on /v1/* data!)
      if (this.#isWebUiReady() && req.method === 'GET' && (pathname === '/' || pathname === '/index.html' || pathname.startsWith('/ui/'))) {
        const asset = this.uiAssets.getAsset(pathname)
        if (!asset) {
          return this.#sendJson(req, res, 404, { ok: false, errorCode: 'UI_ASSET_NOT_FOUND' })
        }
        res.writeHead(200, {
          'content-type': asset.contentType,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'x-frame-options': 'DENY',
          'referrer-policy': 'no-referrer',
          'content-security-policy': WEB_UI_CSP,
        })
        res.end(asset.body)
        return
      }

      // Public liveness probe (zero secrets, zero host paths)
      if (req.method === 'GET' && pathname === '/v1/health') {
        return this.#sendJson(req, res, 200, {
          ok: true,
          server: 'mcp-unitflow',
          version: '0.1.0-rc2',
          deploymentMode: this.deploymentMode,
          remoteStrictMode: Boolean(this.coordinator.remoteStrictMode),
          webUiEnabled: this.#isWebUiReady(),
          now: Date.now(),
        })
      }

      // Web UI Session Check (public, returns ONLY auth/loopback posture, zero secrets or workflow data)
      if (req.method === 'GET' && pathname === '/v1/auth/session') {
        const cookieSess = this.#readCookieSession(req)
        let authInfo = null
        if (cookieSess) {
          authInfo = {
            authenticated: true,
            role: cookieSess.role,
            scope: cookieSess.scope,
            callerRole: cookieSess.role === 'admin' ? 'controller' : cookieSess.role,
            claims: cookieSess.claims,
          }
        } else {
          const bearer = this.#extractBearerToken(req)
          if (bearer) {
            const checked = this.#authenticate(req, {
              allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN],
              allowCookie: false,
            })
            if (checked.ok) authInfo = checked
          }
        }
        return this.#sendJson(req, res, 200, {
          ok: true,
          ...this.#buildClientAccess(req, authInfo),
        })
      }

      // Secret-Key Login -> Issues HttpOnly `uf_ck` Cookie Session Cache
      if (req.method === 'POST' && pathname === '/v1/auth/login') {
        const clientKey = this.#clientRemoteAddress(req) || 'unknown'
        const rl = this.#checkLoginRateLimit(clientKey)
        if (!rl.allowed) {
          return this.#sendJson(req, res, rl.status, { ok: false, errorCode: rl.errorCode })
        }
        const ct = String(req.headers['content-type'] ?? '').toLowerCase()
        if (!ct.includes('application/json')) {
          return this.#sendJson(req, res, 415, { ok: false, errorCode: 'UNSUPPORTED_MEDIA_TYPE' })
        }
        const body = await readJsonBody(req, 16 * 1024)
        const candidateSecret = String(body.secretKey ?? body.key ?? body.token ?? '').trim()
        if (!candidateSecret) {
          return this.#sendJson(req, res, 400, { ok: false, errorCode: 'SECRET_KEY_REQUIRED' })
        }

        let granted = null
        const configuredSecret = this.uiSecretKey || this.adminToken
        if (configuredSecret && constantTimeEqualsSecret(candidateSecret, configuredSecret)) {
          granted = { role: 'admin', scope: TOKEN_SCOPE.ADMIN, claims: null }
        } else if (this.tokenAuthority) {
          const verified = this.tokenAuthority.verifyToken(candidateSecret)
          if (!verified.valid) {
            return this.#sendJson(req, res, verified.status, { ok: false, errorCode: verified.errorCode })
          }
          const { claims } = verified
          if (claims.scope !== TOKEN_SCOPE.ADMIN && claims.scope !== TOKEN_SCOPE.UI_READONLY) {
            return this.#sendJson(req, res, 403, { ok: false, errorCode: 'SCOPE_FORBIDDEN', scope: claims.scope })
          }
          granted = {
            role: claims.scope === TOKEN_SCOPE.ADMIN ? 'admin' : 'viewer',
            scope: claims.scope,
            claims,
          }
        }

        if (!granted) {
          return this.#sendJson(req, res, 401, { ok: false, errorCode: 'INVALID_SECRET_KEY' })
        }

        const created = this.#createCookieSession(granted)
        const sessionPayload = this.#buildClientAccess(req, {
          authenticated: true,
          role: granted.role,
          scope: granted.scope,
          callerRole: granted.role === 'admin' ? 'controller' : granted.role,
          claims: granted.claims,
        })
        return this.#sendJson(req, res, 200, {
          ok: true,
          session: sessionPayload,
        }, {
          'set-cookie': this.#buildSetCookieHeader(created.raw, created.maxAge),
        })
      }

      // Logout -> Revokes server-side `uf_ck` session & clears cookie
      if (req.method === 'POST' && pathname === '/v1/auth/logout') {
        const cookieSess = this.#readCookieSession(req)
        if (cookieSess?.sessionHash) {
          this.#disposeCookieSession(cookieSess.sessionHash)
        }
        return this.#sendJson(req, res, 200, { ok: true }, {
          'set-cookie': this.#buildSetCookieHeader('', 0),
        })
      }

      // Streamable HTTP MCP 2025-06-18: GET /mcp explicitly returns 405 Method Not Allowed (SSE stream is /v1/events/stream)
      if (req.method === 'GET' && pathname === '/mcp') {
        return this.#sendJson(req, res, 405, {
          ok: false,
          errorCode: 'MCP_GET_SSE_UNSUPPORTED',
          reason: 'This Streamable HTTP MCP endpoint accepts JSON-RPC 2.0 over POST /mcp; subscribe to live events via GET /v1/events/stream.',
        }, { allow: 'POST, OPTIONS' })
      }

      // Streamable HTTP MCP Endpoint (POST /mcp) — STRICTLY Bearer-only (never accepts browser cookies!)
      if (req.method === 'POST' && pathname === '/mcp') {
        if (!this.mcpServer) {
          return this.#sendJson(req, res, 501, { ok: false, errorCode: 'MCP_ENDPOINT_NOT_ATTACHED' })
        }
        const ct = String(req.headers['content-type'] ?? '').toLowerCase()
        if (!ct.includes('application/json')) {
          return this.#sendJson(req, res, 415, { ok: false, errorCode: 'UNSUPPORTED_MEDIA_TYPE' })
        }
        const protoHeader = req.headers['mcp-protocol-version'] ? String(req.headers['mcp-protocol-version']).trim() : null
        if (protoHeader && !SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(protoHeader)) {
          return this.#sendJson(req, res, 400, {
            ok: false,
            errorCode: 'UNSUPPORTED_MCP_PROTOCOL_VERSION',
            supportedVersions: SUPPORTED_MCP_PROTOCOL_VERSIONS,
          })
        }
        const auth = this.#authenticate(req, {
          allowedScopes: [TOKEN_SCOPE.AGENT, TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN],
          requireLegacyAdmin: false,
          allowCookie: false,
        })
        if (!auth.ok) {
          return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        }
        const body = await readJsonBody(req)
        const authContext = this.tokenAuthority
          ? { tokenAuthority: this.tokenAuthority, claims: auth.claims }
          : null
        const rpcResp = await this.mcpServer.handleMessage(body, authContext)
        const echoedProto = rpcResp?.result?.protocolVersion ?? protoHeader ?? this.mcpServer.defaultProtocolVersion ?? MCP_PROTOCOL_VERSION
        const extraHeaders = echoedProto ? { 'mcp-protocol-version': echoedProto } : {}
        if (rpcResp === null) {
          res.writeHead(202, this.#corsHeaders(req, extraHeaders))
          res.end()
          return
        }
        const httpStatus = rpcResp?.error?.code === -32003 ? 403 : 200
        return this.#sendJson(req, res, httpStatus, rpcResp, extraHeaders)
      }

      // Control / UI Read Endpoints (`ui_readonly` | `admin`, accepts Bearer OR verified `uf_ck` cookie)
      if (req.method === 'GET' && pathname === '/v1/capabilities') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const bwrap = detectBwrap()
        const cowProbe = probeCowCapabilities(this.coordinator.sandboxBaseDir, this.coordinator.sandboxBaseDir)
        const strict = Boolean(this.coordinator.remoteStrictMode)
        return this.#sendJson(req, res, 200, {
          protocol: 'unitflow.mproto.control-api.v1',
          platform: process.platform,
          deploymentMode: this.deploymentMode,
          remoteStrictMode: strict,
          strictSandboxFileOps: Boolean(this.coordinator.strictSandboxFileOps),
          registeredRepoIds: this.coordinator.repoRegistry ? this.coordinator.repoRegistry.listPublicIds() : [],
          osSandbox: strict
            ? { available: bwrap.available, tier: bwrap.tier, emptyRootNetns: bwrap.emptyRootNetns, clearenvSupported: bwrap.clearenvSupported }
            : bwrap,
          cow: {
            platform: cowProbe.platform,
            supported: Boolean(cowProbe.ficloneSupported),
            ficloneSupported: Boolean(cowProbe.ficloneSupported),
            ficloneTier: cowProbe.ficloneTier,
            fuseOverlayAvailable: Boolean(cowProbe.fuseOverlayAvailable),
            recommendedTier: cowProbe.recommendedTier,
            recommendedIsolationMode: cowProbe.ficloneSupported ? 'private-cow' : 'private-precopy',
          },
          supportedMcpProtocolVersions: SUPPORTED_MCP_PROTOCOL_VERSIONS,
          supportedIsolationModes: strict
            ? ['auto', 'private-cow', 'private-precopy', 'direct-remote']
            : ['auto', 'private-cow', 'private-precopy', 'direct-remote', 'shared-compat'],
          supportsHttpMcp: Boolean(this.mcpServer),
          supportsWebUi: this.#isWebUiReady(),
          supportsCookieSession: true,
          loopbackOnlySettings: this.enforceLoopbackSettings,
          supportsSseStream: true,
          supportsMcpResourceNotifications: true,
          supportsGuardedConfigPatch: true,
          clientAccess: this.#buildClientAccess(req, auth),
        })
      }

      // Dedicated Loopback-Only Settings Page API (`GET /v1/settings` & `PATCH /v1/settings`)
      if (req.method === 'GET' && pathname === '/v1/settings') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.ADMIN], requireLegacyAdmin: true })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const lb = this.#requireLoopbackSettingsAccess(req)
        if (!lb.ok) return this.#sendJson(req, res, lb.status, { ok: false, errorCode: lb.errorCode })
        const pub = this.configManager.getPublicConfig()
        return this.#sendJson(req, res, 200, {
          ok: true,
          isLoopback: true,
          version: pub.version,
          values: pub,
          immutableInvariants: pub.invariants ?? {},
        })
      }

      if (req.method === 'PATCH' && pathname === '/v1/settings') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.ADMIN], requireLegacyAdmin: true, isMutation: true })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { updated: false, errorCode: auth.errorCode })
        const lb = this.#requireLoopbackSettingsAccess(req)
        if (!lb.ok) return this.#sendJson(req, res, lb.status, { updated: false, errorCode: lb.errorCode })
        const body = await readJsonBody(req)
        const patch = body.patch ?? body
        const effectiveRole = this.tokenAuthority ? auth.callerRole : (body.callerRole ?? auth.callerRole)
        const result = this.configManager.patchConfig(patch, {
          callerRole: effectiveRole,
          actorId: auth.claims?.sub ?? body.actorId ?? 'loopback-web-settings',
          reason: body.reason ?? 'loopback_settings_patch',
        })
        return this.#sendJson(req, res, result.updated ? 200 : 400, {
          ...result,
          values: result.config ?? this.configManager.getPublicConfig(),
        })
      }

      if (req.method === 'GET' && pathname === '/v1/config') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        return this.#sendJson(req, res, 200, this.configManager.getPublicConfig())
      }

      if (req.method === 'PATCH' && pathname === '/v1/config') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.ADMIN], requireLegacyAdmin: true, isMutation: true })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { updated: false, errorCode: auth.errorCode })
        const lb = this.#requireLoopbackSettingsAccess(req)
        if (!lb.ok) return this.#sendJson(req, res, lb.status, { updated: false, errorCode: lb.errorCode })
        const body = await readJsonBody(req)
        const patch = body.patch ?? body
        const effectiveRole = this.tokenAuthority ? auth.callerRole : (body.callerRole ?? auth.callerRole)
        const result = this.configManager.patchConfig(patch, {
          callerRole: effectiveRole,
          actorId: auth.claims?.sub ?? body.actorId ?? 'http-plugin-client',
          reason: body.reason ?? 'http_config_patch',
        })
        return this.#sendJson(req, res, result.updated ? 200 : 400, result)
      }

      if (req.method === 'GET' && pathname === '/v1/workflows') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const overview = await buildServerUiOverviewAsync(this.coordinator, this.configManager)
        if (Array.isArray(auth.claims?.workflowIds)) {
          overview.workflows = overview.workflows.filter(w => auth.claims.workflowIds.includes(w.workflowId))
          overview.workflowCount = overview.workflows.length
        }
        return this.#sendJson(req, res, 200, overview)
      }

      if (req.method === 'GET' && pathname === '/v1/events/stream') {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        if (this.sseClients.size >= this.maxSseClients) {
          return this.#sendJson(req, res, 503, { ok: false, errorCode: 'SSE_CLIENT_LIMIT_REACHED' })
        }
        const workflowId = url.searchParams.get('workflowId') || null
        if (workflowId && auth.claims && this.tokenAuthority) {
          const wfCheck = this.tokenAuthority.authorizeWorkflowAccess(auth.claims, workflowId)
          if (!wfCheck.allowed) return this.#sendJson(req, res, wfCheck.status, { ok: false, errorCode: wfCheck.errorCode })
        }
        const sinceRaw = req.headers['last-event-id'] ?? url.searchParams.get('since') ?? 0
        const since = Number(sinceRaw) || 0
        const messageMode = url.searchParams.get('format') === 'message'
        const allowedWorkflowIds = Array.isArray(auth.claims?.workflowIds) ? auth.claims.workflowIds : null
        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-transform',
          connection: 'keep-alive',
          ...this.#corsHeaders(req),
        })
        res.write(': connected\n\n')
        res.write(`event: ready\ndata: ${JSON.stringify({ ok: true, latestSeq: this.coordinator.eventBus?.seq ?? 0 })}\n\n`)
        if (this.coordinator.eventBus) {
          let cursor = since
          let emitted = 0
          const maxBacklog = 1000
          let truncated = false
          while (emitted < maxBacklog) {
            const page = this.coordinator.eventBus.listSince(cursor, { workflowId, limit: Math.min(200, maxBacklog - emitted) })
            if (page.events.length === 0) break
            for (const ev of page.events) {
              cursor = Math.max(cursor, ev.seq)
              if (allowedWorkflowIds && ev.workflowId && !allowedWorkflowIds.includes(ev.workflowId)) continue
              res.write(this.#formatSseFrame(ev, messageMode))
              emitted += 1
            }
            if (!page.hasMore) break
            if (emitted >= maxBacklog) {
              truncated = true
              break
            }
          }
          if (truncated) {
            res.write(`event: backlog_truncated\ndata: ${JSON.stringify({ emitted, cursor, latestSeq: this.coordinator.eventBus.seq })}\n\n`)
          }
        }
        const claimExpSec = auth.claims?.exp ?? Infinity
        const cookieExpSec = Number.isFinite(auth.expiresAt) ? Math.floor(auth.expiresAt / 1000) : Infinity
        const client = {
          res,
          workflowId,
          allowedWorkflowIds,
          messageMode,
          jti: auth.claims?.jti ?? null,
          sessionHash: auth.sessionHash ?? null,
          expSec: Math.min(claimExpSec, cookieExpSec),
        }
        this.sseClients.add(client)
        req.on('close', () => { this.sseClients.delete(client) })
        return
      }

      const uiMatch = pathname.match(/^\/v1\/workflows\/([^/]+)\/ui$/)
      if (req.method === 'GET' && uiMatch) {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const wfId = decodeURIComponent(uiMatch[1])
        if (auth.claims && this.tokenAuthority) {
          const wfCheck = this.tokenAuthority.authorizeWorkflowAccess(auth.claims, wfId)
          if (!wfCheck.allowed) return this.#sendJson(req, res, wfCheck.status, { ok: false, errorCode: wfCheck.errorCode })
        }
        return this.#sendJson(req, res, 200, await buildWorkflowUiSnapshotAsync(this.coordinator, wfId))
      }

      const evMatch = pathname.match(/^\/v1\/workflows\/([^/]+)\/events$/)
      if (req.method === 'GET' && evMatch) {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.UI_READONLY, TOKEN_SCOPE.ADMIN] })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const wfId = decodeURIComponent(evMatch[1])
        if (auth.claims && this.tokenAuthority) {
          const wfCheck = this.tokenAuthority.authorizeWorkflowAccess(auth.claims, wfId)
          if (!wfCheck.allowed) return this.#sendJson(req, res, wfCheck.status, { ok: false, errorCode: wfCheck.errorCode })
        }
        const since = Number(url.searchParams.get('since') || 0)
        const limit = Number(url.searchParams.get('limit') || 100)
        return this.#sendJson(req, res, 200, this.coordinator.eventBus.listSince(since, { workflowId: wfId, limit }))
      }

      const actMatch = pathname.match(/^\/v1\/workflows\/([^/]+)\/actions$/)
      if (req.method === 'POST' && actMatch) {
        const auth = this.#authenticate(req, { allowedScopes: [TOKEN_SCOPE.ADMIN], requireLegacyAdmin: true, isMutation: true })
        if (!auth.ok) return this.#sendJson(req, res, auth.status, { ok: false, errorCode: auth.errorCode })
        const lb = this.#requireLoopbackSettingsAccess(req)
        if (!lb.ok) return this.#sendJson(req, res, lb.status, { ok: false, errorCode: lb.errorCode })
        const wfId = decodeURIComponent(actMatch[1])
        if (auth.claims && this.tokenAuthority) {
          const wfCheck = this.tokenAuthority.authorizeWorkflowAccess(auth.claims, wfId)
          if (!wfCheck.allowed) return this.#sendJson(req, res, wfCheck.status, { ok: false, errorCode: wfCheck.errorCode })
        }
        const body = await readJsonBody(req)
        const action = body.action
        const wf = this.coordinator.workflows.get(wfId)
        if (!wf) return this.#sendJson(req, res, 404, { ok: false, errorCode: 'WORKFLOW_NOT_FOUND' })
        if (action === 'export') {
          const out = await this.coordinator.exportWorkflow({
            workflowId: wfId,
            callerRole: 'controller',
            targetDir: body.targetDir ?? null,
          })
          return this.#sendJson(req, res, out.exported ? 200 : 409, out)
        }
        if (action === 'revoke_active') {
          const revoked = wf.leaseManager.revokeAllPendingForWorkflow(wfId, 'REVOKED')
          this.coordinator.eventBus?.emit('role.revoked', { workflowId: wfId, payload: { revokedCount: revoked, actor: 'plugin-ui' } })
          return this.#sendJson(req, res, 200, { ok: true, revokedCount: revoked })
        }
        if (action === 'apply_guidance') {
          const out = wf.contractHub.applyUserGuidanceUpdate({ note: body.note ?? '', additionalRequirement: body.additionalRequirement ?? null })
          return this.#sendJson(req, res, out.committed ? 200 : 400, out)
        }
        if (action === 'finalize') {
          const out = await this.coordinator.finalizeWorkflow(wfId, body.options ?? {})
          return this.#sendJson(req, res, 200, out)
        }
        return this.#sendJson(req, res, 400, { ok: false, errorCode: 'UNKNOWN_UI_ACTION', action })
      }

      return this.#sendJson(req, res, 404, { ok: false, errorCode: 'NOT_FOUND' })
    } catch (err) {
      const status = err?.statusCode ?? (err?.code === 'WORKFLOW_NOT_FOUND' ? 404 : 500)
      const errorCode = typeof err?.code === 'string' ? err.code : 'INTERNAL_ERROR'
      // Never leak stack traces or host paths in remoteStrictMode!
      return this.#sendJson(req, res, status, {
        ok: false,
        errorCode,
        ...(this.coordinator.remoteStrictMode ? {} : { error: String(err?.message ?? err) }),
      })
    }
  }
}
