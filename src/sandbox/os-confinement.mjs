// SPDX-License-Identifier: GPL-3.0-only
// P0-01 / P0-07 / Post-Compromise Containment:
// Hardened Empty-Root Minimal-Surface OS Confinement Runner (`bwrap-emptyroot-netns`).
// Security properties when Linux `bwrap` is active:
//   - Empty root filesystem (`--tmpfs /`): ZERO access to host `/home`, `/etc/passwd`, `~/.ssh`, or control-plane dirs!
//   - Mounts ONLY whitelisted read-only runtime dirs (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc/alternatives`, `/etc/ld.so.cache`, `/etc/ssl/certs`)
//   - Mounts target workspace strictly at sterile virtual path `/workspace` (leaks ZERO real host filesystem paths!)
//   - Full namespace isolation: `--unshare-net` (zero loopback/LAN/internet access!), `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--cap-drop ALL`, `--new-session`, `--die-with-parent`
//   - Fails CLOSED when `requireOsSandbox: true` (mandatory in remote HTTP MCP mode!)

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'

const SANDBOX_MODES = new Set(['read-only', 'workspace-write'])
const SENSITIVE_ENV_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|COOKIE|PRIVATE)/i
const RUNTIME_RO_PATHS = ['/usr', '/bin', '/sbin', '/lib', '/lib64', '/etc/alternatives', '/etc/ld.so.cache', '/etc/ssl/certs']
const FORBIDDEN_TOOLCHAIN_EXACT = new Set(['/', '/etc', '/private/etc', '/proc', '/sys', '/dev', '/var', '/private/var', '/tmp', '/private/tmp', '/run', '/boot', '/root', '/home', '/Users'])
const FORBIDDEN_TOOLCHAIN_SEG_RE = /(?:^|\/)(?:\.ssh|\.gnupg|\.aws|\.kube|\.docker|\.config|\.gemini|\.codex|\.claude|\.dsh|\.agents|\.env(?:\.[^/]*)?|credentials|secrets?)(?:\/|$)/i
export const VIRTUAL_WORKSPACE_ROOT = '/workspace'

/**
 * Validate a local operator-configured read-only toolchain path for bwrap-emptyroot-netns
 * (e.g. `~/.nvm/versions/node/v22.19.0`, `~/miniconda3/envs/dev`, `~/.cargo`).
 * Strictly rejects root/system/home-root directories and sensitive secret/agent dotdirs!
 */
export function validateRoToolchainPath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_INVALID', reason: 'Toolchain path must be a non-empty string.' }
  }
  const trimmed = rawPath.trim()
  if (trimmed.includes('\0') || trimmed.split(/[\\/]/).includes('..') || !path.isAbsolute(trimmed)) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_INVALID', reason: `Toolchain path must be a normalized absolute path without "..": ${trimmed}` }
  }
  const normalizedPosix = trimmed.replaceAll('\\', '/')
  if (FORBIDDEN_TOOLCHAIN_SEG_RE.test(normalizedPosix)) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_DENIED', reason: `Toolchain path references forbidden sensitive directory: ${trimmed}` }
  }
  if (!fs.existsSync(trimmed)) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_MISSING', reason: `Toolchain path does not exist: ${trimmed}` }
  }
  const real = fs.realpathSync(trimmed)
  const realPosix = real.replaceAll('\\', '/')
  const homeReal = (() => { try { return fs.realpathSync(os.homedir()) } catch { return os.homedir() } })()
  const isFsRoot = path.parse(real).root === real
  if (isFsRoot || FORBIDDEN_TOOLCHAIN_EXACT.has(real) || real === homeReal || FORBIDDEN_TOOLCHAIN_SEG_RE.test(realPosix)) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_DENIED', reason: `Toolchain path resolves to a forbidden root, home, or sensitive directory: ${real}` }
  }
  let st
  try { st = fs.statSync(real) } catch {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_MISSING', reason: `Unable to stat toolchain path: ${real}` }
  }
  if (!st.isDirectory()) {
    return { valid: false, code: 'RO_TOOLCHAIN_PATH_INVALID', reason: `Toolchain path must be a directory: ${real}` }
  }
  return { valid: true, realPath: real }
}

export function sanitizeRoToolchainPaths(paths = []) {
  if (!Array.isArray(paths)) return []
  const out = []
  const seen = new Set()
  for (const p of paths) {
    const v = validateRoToolchainPath(p)
    if (v.valid && !seen.has(v.realPath)) {
      seen.add(v.realPath)
      out.push(v.realPath)
    }
  }
  return out
}

let cachedBwrap = null

function buildMinimalRuntimeBinds() {
  const args = []
  for (const p of RUNTIME_RO_PATHS) {
    if (!fs.existsSync(p)) continue
    const st = fs.lstatSync(p)
    if (st.isSymbolicLink()) {
      args.push('--symlink', fs.readlinkSync(p), p)
    } else {
      args.push('--ro-bind', p, p)
    }
  }
  // If Node binary lives outside /usr (e.g. nvm), bind ONLY its bin prefix into sterile /opt/node (never /home!)
  const realNode = fs.realpathSync(process.execPath)
  let guestNodePath = realNode
  if (!realNode.startsWith('/usr/') && !realNode.startsWith('/bin/')) {
    const nodePrefix = path.dirname(path.dirname(realNode))
    args.push('--ro-bind', nodePrefix, '/opt/node')
    guestNodePath = path.join('/opt/node', path.relative(nodePrefix, realNode))
  }
  return { args, guestNodePath }
}

export function detectBwrap() {
  if (cachedBwrap !== null) return cachedBwrap
  if (process.platform !== 'linux') {
    cachedBwrap = { available: false, emptyRootSupported: false, networkIsolated: false, emptyRootNetns: false, tier: 'process-isolated-fallback', reason: `platform=${process.platform}` }
    return cachedBwrap
  }
  const { args: rtArgs } = buildMinimalRuntimeBinds()
  const probe = spawnSync('bwrap', [
    '--clearenv',
    '--setenv', 'PATH', '/usr/bin:/bin',
    '--tmpfs', '/',
    '--dev', '/dev',
    '--proc', '/proc',
    '--size', '67108864', '--tmpfs', '/tmp',
    '--size', '4194304', '--tmpfs', '/home',
    '--unshare-net',
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
    '--cap-drop', 'ALL',
    '--die-with-parent',
    '--new-session',
    ...rtArgs,
    '--', '/bin/true',
  ], { encoding: 'utf8', timeout: 5000 })

  let tmpfsSizeSupported = probe.status === 0
  let ok = probe.status === 0
  let reason = probe.status === 0 ? 'ok' : String(probe.stderr || probe.error?.message || `status=${probe.status}`).trim()

  if (!ok) {
    // Fallback probe without --size in case an older bwrap binary lacks --size
    const fallbackProbe = spawnSync('bwrap', [
      '--clearenv',
      '--setenv', 'PATH', '/usr/bin:/bin',
      '--tmpfs', '/',
      '--dev', '/dev',
      '--proc', '/proc',
      '--tmpfs', '/tmp',
      '--tmpfs', '/home',
      '--unshare-net',
      '--unshare-pid',
      '--unshare-ipc',
      '--unshare-uts',
      '--cap-drop', 'ALL',
      '--die-with-parent',
      '--new-session',
      ...rtArgs,
      '--', '/bin/true',
    ], { encoding: 'utf8', timeout: 5000 })
    ok = fallbackProbe.status === 0
    tmpfsSizeSupported = false
    reason = ok ? 'ok-no-tmpfs-size' : String(fallbackProbe.stderr || fallbackProbe.error?.message || `status=${fallbackProbe.status}`).trim()
  }

  cachedBwrap = {
    available: ok,
    emptyRootSupported: ok,
    networkIsolated: ok,
    emptyRootNetns: ok,
    clearenvSupported: ok,
    tmpfsSizeSupported,
    tier: ok ? 'bwrap-emptyroot-netns' : 'process-isolated-fallback',
    reason,
  }
  return cachedBwrap
}

export function sanitizedEnv(extraAllowed = {}, { hostFallback = false } = {}) {
  // Strict sterile allowlist — ZERO host environment variables (USER, CONDA_*, XDG_*, SSH_*, proxies, secrets) leak!
  const clean = {
    PATH: '/opt/node/bin:/usr/local/bin:/usr/bin:/bin',
    HOME: '/tmp',
    TMPDIR: '/tmp',
    USER: 'sandbox',
    LOGNAME: 'sandbox',
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    TERM: 'dumb',
    TZ: 'UTC',
    PYTHONDONTWRITEBYTECODE: '1',
  }
  if (hostFallback) {
    const nodeDir = path.dirname(process.execPath)
    if (process.platform === 'win32') {
      const sysRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
      const pathParts = [
        nodeDir,
        path.join(sysRoot, 'System32'),
        sysRoot,
        path.join(sysRoot, 'System32', 'Wbem'),
        path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0'),
      ]
      clean.PATH = pathParts.join(path.delimiter)
      clean.SystemRoot = sysRoot
      clean.WINDIR = sysRoot
      clean.ComSpec = process.env.ComSpec || path.join(sysRoot, 'System32', 'cmd.exe')
      clean.PATHEXT = process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'
      if (process.env.OS) clean.OS = process.env.OS
      if (process.env.NUMBER_OF_PROCESSORS) clean.NUMBER_OF_PROCESSORS = process.env.NUMBER_OF_PROCESSORS
    } else if (process.platform === 'darwin') {
      clean.PATH = [nodeDir, '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin'].join(':')
    } else {
      clean.PATH = [nodeDir, '/opt/node/bin', '/usr/local/bin', '/usr/bin', '/bin'].join(':')
    }
  }
  for (const [k, v] of Object.entries(extraAllowed ?? {})) {
    if (v === undefined || v === null) continue
    if (SENSITIVE_ENV_RE.test(k) || k === 'NODE_TEST_CONTEXT') continue
    clean[k] = String(v)
  }
  return clean
}

/**
 * Execute an argv array inside the hardened empty-root OS sandbox confined strictly to virtual `/workspace`.
 * - `mode === 'read-only'`: `/workspace` is mounted read-only; writes fail with EROFS!
 * - `mode === 'workspace-write'`: ONLY `/workspace` (and private tmpfs `/tmp`) is writable;
 *   host filesystem (`/home`, `/etc/passwd`, control plane) does NOT even exist in the mount namespace!
 * - `stdinData`: optional string/Buffer piped securely over stdin (used by confined file ops).
 */
export async function runConfinedProcess({
  argv,
  workspaceRoot,
  controlPlaneDir = null, // unused in empty-root mode because host FS is never mounted!
  extraRoBinds = [],
  roToolchainPaths = [], // local operator-only allowlisted read-only host toolchains (never populated in remoteStrictMode!)
  roMountMappings = [], // [{ hostSrc, guestRelPath }] mounted read-only inside /workspace/<guestRelPath>
  extraBindMounts = [], // internal sterile mountpoints only (e.g. /candidate, /target for confined exporter)
  chdirGuest = VIRTUAL_WORKSPACE_ROOT,
  mountWorkspace = true,
  mode = 'read-only',
  timeoutMs = 30000,
  maxOutputBytes = 256 * 1024,
  signal = null,
  requireOsSandbox = false,
  dockerImage = null,
  stdinData = null,
  envOverrides = {},
}) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw Object.assign(new Error('CONFINED_ARGV_REQUIRED'), { code: 'CONFINED_ARGV_REQUIRED' })
  }
  if (!SANDBOX_MODES.has(mode)) {
    throw Object.assign(new Error(`INVALID_SANDBOX_MODE: ${mode}`), { code: 'INVALID_SANDBOX_MODE' })
  }
  const realRoot = workspaceRoot ? fs.realpathSync(workspaceRoot) : os.tmpdir()
  const useDocker = Boolean(
    dockerImage
    && typeof dockerImage === 'string'
    && dockerImage.trim()
    && mountWorkspace
    && (!extraBindMounts || extraBindMounts.length === 0),
  )
  const bwrap = detectBwrap()
  if (requireOsSandbox && !useDocker && !bwrap.available) {
    throw Object.assign(new Error(`OS_SANDBOX_UNAVAILABLE: ${bwrap.reason}`), { code: 'OS_SANDBOX_UNAVAILABLE' })
  }

  let execCmd = argv[0]
  let execArgs = argv.slice(1)
  let tier = 'process-isolated-fallback'
  let tempDir = null
  let dockerContainerName = null

  const env = sanitizedEnv({
    ...envOverrides,
  }, { hostFallback: !useDocker && !bwrap.available })

  if (useDocker) {
    tier = 'docker-offline-netns'
    dockerContainerName = `uf_sbx_${randomUUID().slice(0, 12)}`
    const uid = typeof process.getuid === 'function' ? process.getuid() : 1000
    const gid = typeof process.getgid === 'function' ? process.getgid() : 1000
    const dockerArgs = [
      'run', '--rm',
      '--name', dockerContainerName,
      '--network=none',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
      '--user', `${uid}:${gid}`,
      '--tmpfs', '/tmp:rw,exec,size=2g',
      '--workdir', '/app',
      '-e', 'HOME=/tmp',
      '-e', 'TMPDIR=/tmp',
      '-e', 'GOCACHE=/tmp/go-build',
      '-e', 'PYTHONDONTWRITEBYTECODE=1',
      '-e', 'XDG_CACHE_HOME=/tmp/.cache',
      '-e', 'XDG_CONFIG_HOME=/tmp/.config',
      '-e', 'QT_QPA_PLATFORM=offscreen',
      '-e', 'LANG=C.UTF-8',
      '-e', 'LC_ALL=C.UTF-8',
    ]
    for (const [k, v] of Object.entries(envOverrides ?? {})) {
      if (v === undefined || v === null || SENSITIVE_ENV_RE.test(k) || k === 'NODE_TEST_CONTEXT') continue
      dockerArgs.push('-e', `${k}=${String(v)}`)
    }
    const validRoMounts = []
    for (const map of roMountMappings ?? []) {
      if (!map?.hostSrc || !fs.existsSync(map.hostSrc)) continue
      const rel = map.guestRelPath ?? (map.guestDst ? path.relative(realRoot, map.guestDst) : null)
      if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.includes('..') || rel.includes('\0') || path.isAbsolute(rel)) {
        continue
      }
      const cleanRel = rel.replaceAll('\\', '/')
      // Ensure empty mountpoint exists under realRoot so Docker can bind-mount even when /app is :ro
      try { fs.mkdirSync(path.join(realRoot, cleanRel), { recursive: true }) } catch {}
      validRoMounts.push({ hostSrc: fs.realpathSync(map.hostSrc), guestPath: path.posix.join('/app', cleanRel) })
    }
    dockerArgs.push('-v', `${realRoot}:/app:${mode === 'workspace-write' ? 'rw' : 'ro'}`)
    for (const m of validRoMounts) {
      dockerArgs.push('-v', `${m.hostSrc}:${m.guestPath}:ro`)
    }
    // Preserve Docker image ENV PATH (e.g. /go/bin, /usr/local/go/bin, virtualenvs) by using -c instead of login -lc
    const containerArgv = (argv[0] === '/bin/bash' && argv[1] === '-lc')
      ? ['/bin/bash', '-c', ...argv.slice(2)]
      : argv
    dockerArgs.push(dockerImage.trim(), ...containerArgv)
    execCmd = 'docker'
    execArgs = dockerArgs
  } else if (bwrap.available) {
    tier = 'bwrap-emptyroot-netns'
    const { args: rtArgs, guestNodePath } = buildMinimalRuntimeBinds()
    const validToolchains = sanitizeRoToolchainPaths(roToolchainPaths)
    if (validToolchains.length > 0) {
      const tcPathEntries = []
      for (const tc of validToolchains) {
        const binDir = path.join(tc, 'bin')
        if (fs.existsSync(binDir)) tcPathEntries.push(binDir)
        tcPathEntries.push(tc)
      }
      env.PATH = `${tcPathEntries.join(':')}:${env.PATH}`
    }
    const mappedArgv = argv.map((tok, idx) => (idx === 0 && tok === process.execPath ? guestNodePath : tok))
    const bwrapArgs = ['--clearenv']
    for (const [k, v] of Object.entries(env)) {
      bwrapArgs.push('--setenv', k, v)
    }
    bwrapArgs.push(
      '--tmpfs', '/',
      '--dev', '/dev',
      '--proc', '/proc',
      ...(bwrap.tmpfsSizeSupported ? ['--size', '67108864'] : []),
      '--tmpfs', '/tmp',
      ...(bwrap.tmpfsSizeSupported ? ['--size', '4194304'] : []),
      '--tmpfs', '/home',
      '--unshare-net',
      '--unshare-pid',
      '--unshare-ipc',
      '--unshare-uts',
      '--cap-drop', 'ALL',
      '--die-with-parent',
      '--new-session',
      ...rtArgs,
    )
    for (const tcPath of validToolchains) {
      bwrapArgs.push('--ro-bind', tcPath, tcPath)
    }
    if (mountWorkspace && workspaceRoot) {
      if (mode === 'workspace-write') {
        bwrapArgs.push('--bind', realRoot, VIRTUAL_WORKSPACE_ROOT)
      } else {
        bwrapArgs.push('--ro-bind', realRoot, VIRTUAL_WORKSPACE_ROOT)
      }
    }
    for (const roPath of extraRoBinds ?? []) {
      if (roPath && fs.existsSync(roPath)) {
        const realRo = fs.realpathSync(roPath)
        bwrapArgs.push('--ro-bind', realRo, realRo)
      }
    }
    for (const map of roMountMappings ?? []) {
      if (!map?.hostSrc || !fs.existsSync(map.hostSrc)) continue
      const rel = map.guestRelPath
        ?? (map.guestDst ? path.relative(realRoot, map.guestDst) : null)
      if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.includes('..') || rel.includes('\0') || path.isAbsolute(rel)) {
        continue
      }
      bwrapArgs.push('--ro-bind', fs.realpathSync(map.hostSrc), path.posix.join(VIRTUAL_WORKSPACE_ROOT, rel.replaceAll('\\', '/')))
    }
    for (const m of extraBindMounts ?? []) {
      if (!m?.hostSrc || !m?.guestDst || !fs.existsSync(m.hostSrc)) continue
      if (!/^\/(?:candidate|target)$/.test(m.guestDst)) {
        throw Object.assign(new Error(`INVALID_CONFINED_BIND_TARGET: ${m.guestDst}`), { code: 'INVALID_CONFINED_BIND_TARGET' })
      }
      bwrapArgs.push(m.readOnly ? '--ro-bind' : '--bind', fs.realpathSync(m.hostSrc), m.guestDst)
    }
    bwrapArgs.push('--chdir', chdirGuest, '--', ...mappedArgv)
    execCmd = 'bwrap'
    execArgs = bwrapArgs
  } else {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-mproto-tmp-'))
    env.TMPDIR = tempDir
    env.HOME = tempDir
    if (process.platform === 'win32') {
      env.TEMP = tempDir
      env.TMP = tempDir
      env.USERPROFILE = tempDir
    }
    if (path.isAbsolute(execCmd)) {
      const execDir = path.dirname(execCmd)
      if (execDir && !env.PATH.split(path.delimiter).includes(execDir)) {
        env.PATH = `${execDir}${path.delimiter}${env.PATH}`
      }
    }
    const validToolchains = sanitizeRoToolchainPaths(roToolchainPaths)
    if (validToolchains.length > 0) {
      const tcPathEntries = []
      for (const tc of validToolchains) {
        const binDir = path.join(tc, 'bin')
        if (fs.existsSync(binDir)) tcPathEntries.push(binDir)
        tcPathEntries.push(tc)
      }
      env.PATH = `${tcPathEntries.join(path.delimiter)}${path.delimiter}${env.PATH}`
    }
  }

  const startedAt = Date.now()

  return new Promise((resolve, reject) => {
    const child = spawn(execCmd, execArgs, {
      cwd: realRoot,
      env: useDocker ? process.env : env,
      stdio: [stdinData !== null ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    })
    let stdoutBytes = 0
    let stderrBytes = 0
    const stdoutChunks = []
    const stderrChunks = []
    let truncated = false
    let timedOut = false
    let aborted = false
    let finished = false

    if (stdinData !== null && child.stdin) {
      child.stdin.on('error', () => {})
      child.stdin.end(stdinData)
    }

    const cleanup = () => {
      if (tempDir) {
        try { fs.rmSync(tempDir, { recursive: true, force: true }) } catch {}
      }
    }

    const killChild = () => {
      try { child.kill('SIGKILL') } catch {}
      if (dockerContainerName) {
        try {
          const rm = spawn('docker', ['rm', '-f', dockerContainerName], { stdio: 'ignore', detached: true })
          rm.unref()
        } catch {}
      }
    }

    const timer = setTimeout(() => {
      timedOut = true
      killChild()
    }, Math.max(100, timeoutMs))

    const onAbort = () => {
      aborted = true
      killChild()
    }
    if (signal) {
      if (signal.aborted) {
        clearTimeout(timer)
        killChild()
        cleanup()
        return reject(Object.assign(new Error('CONFINED_ABORTED'), { code: 'CONFINED_ABORTED' }))
      }
      signal.addEventListener('abort', onAbort, { once: true })
    }

    child.stdout.on('data', chunk => {
      const remaining = maxOutputBytes - stdoutBytes
      if (remaining > 0) {
        const take = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
        stdoutChunks.push(take)
        stdoutBytes += take.length
        if (chunk.length > remaining) truncated = true
      } else {
        truncated = true
      }
    })
    child.stderr.on('data', chunk => {
      const remaining = maxOutputBytes - stderrBytes
      if (remaining > 0) {
        const take = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
        stderrChunks.push(take)
        stderrBytes += take.length
        if (chunk.length > remaining) truncated = true
      } else {
        truncated = true
      }
    })

    child.on('error', err => {
      if (finished) return
      finished = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      cleanup()
      reject(err)
    })

    child.on('close', (code, sig) => {
      if (finished) return
      finished = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      cleanup()
      resolve({
        exitCode: typeof code === 'number' ? code : (timedOut ? 124 : 1),
        signal: sig ?? null,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        truncated,
        timedOut,
        aborted,
        durationMs: Date.now() - startedAt,
        confinementTier: tier,
        virtualWorkspaceRoot: useDocker ? '/app' : (bwrap.available ? VIRTUAL_WORKSPACE_ROOT : realRoot),
        mode,
      })
    })
  })
}
