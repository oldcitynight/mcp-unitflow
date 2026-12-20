// SPDX-License-Identifier: GPL-3.0-only
// P0-01 / P0-07: Adapter-Owned Private Authoritative Workspace.
// Materializes an isolated server-owned workspace completely separate from the
// caller's live directory so external local Bash/Edit tools CANNOT mutate
// authoritative candidates or forge evidence (pi_shadow_effective -> 0).

import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { ReadWriteBarrier } from './rw-barrier.mjs'
import { runConfinedProcess, detectBwrap, sanitizeRoToolchainPaths } from './os-confinement.mjs'
import { computeFullTreeManifest, copyTreeIsolated, diffTreeManifests, resolveTreeLimits } from './snapshot.mjs'
import { probeCowCapabilities, materializeTreeWithStrategy } from './cow-materializer.mjs'
import { runConfinedFileOp } from './confined-file-ops.mjs'

const SENSITIVE_PATH_RE = /(?:^|\/)(?:\.git|\.dsh|\.agents|\.env.*|credentials\.json|auth\.json|tokens?\.json|[^/]+\.(?:key|pem|p12))$/i

function normalizeRelPath(relPath) {
  const cleaned = String(relPath ?? '').replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+/g, '/')
  if (!cleaned || cleaned === '.' || cleaned.split('/').includes('..')) {
    throw Object.assign(new Error(`INVALID_WORKSPACE_PATH: ${relPath}`), { code: 'INVALID_WORKSPACE_PATH' })
  }
  if (SENSITIVE_PATH_RE.test(cleaned)) {
    throw Object.assign(new Error(`PRIVATE_PATH_DENIED: ${cleaned}`), { code: 'PRIVATE_PATH_DENIED' })
  }
  return cleaned
}

function atomicWriteFile(absPath, content) {
  const dir = path.dirname(absPath)
  fs.mkdirSync(dir, { recursive: true })
  const lst = fs.lstatSync(absPath, { throwIfNoEntry: false })
  if (lst?.isSymbolicLink()) {
    throw Object.assign(new Error(`SYMLINK_WRITE_DENIED: ${absPath}`), { code: 'SYMLINK_WRITE_DENIED' })
  }
  const tmp = path.join(dir, `.uf-tmp-${randomUUID()}`)
  const buf = Buffer.from(content, 'utf8')
  const fd = fs.openSync(tmp, 'wx', lst?.isFile() ? (lst.mode & 0o777) : 0o644)
  try {
    fs.writeFileSync(fd, buf)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  fs.renameSync(tmp, absPath)
  return { bytes: buf.byteLength, sha256: createHash('sha256').update(buf).digest('hex') }
}

/**
 * Minimal unified patch parser & atomic multi-file applier (supports *** Begin Patch or file ops).
 */
export function parseSimplePatch(patchText) {
  const lines = String(patchText ?? '').split('\n')
  const ops = []
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    if (line.startsWith('*** Add File: ')) {
      const filePath = line.slice('*** Add File: '.length).trim()
      i++
      const body = []
      while (i < lines.length && !lines[i].startsWith('*** ')) {
        body.push(lines[i].startsWith('+') ? lines[i].slice(1) : lines[i])
        i++
      }
      ops.push({ kind: 'add', filePath, content: body.join('\n') })
      continue
    }
    if (line.startsWith('*** Delete File: ')) {
      ops.push({ kind: 'delete', filePath: line.slice('*** Delete File: '.length).trim() })
      i++
      continue
    }
    if (line.startsWith('*** Update File: ')) {
      const filePath = line.slice('*** Update File: '.length).trim()
      i++
      const hunks = []
      while (i < lines.length && !lines[i].startsWith('*** ')) {
        if (lines[i].startsWith('@@')) {
          i++
          const oldLines = []
          const newLines = []
          while (i < lines.length && !lines[i].startsWith('@@') && !lines[i].startsWith('*** ')) {
            const hl = lines[i]
            if (hl.startsWith(' ')) { oldLines.push(hl.slice(1)); newLines.push(hl.slice(1)) }
            else if (hl.startsWith('-')) { oldLines.push(hl.slice(1)) }
            else if (hl.startsWith('+')) { newLines.push(hl.slice(1)) }
            i++
          }
          hunks.push({ oldText: oldLines.join('\n'), newText: newLines.join('\n') })
        } else {
          i++
        }
      }
      ops.push({ kind: 'update', filePath, hunks })
      continue
    }
    i++
  }
  if (ops.length === 0) {
    throw Object.assign(new Error('PATCH_EMPTY_OR_INVALID'), { code: 'PATCH_EMPTY_OR_INVALID' })
  }
  return ops
}

export class PrivateAuthoritativeWorkspace {
  constructor({
    workflowId,
    sourceRepoDir,
    sandboxBaseDir,
    isolationMode = 'auto', // 'auto' | 'private-authoritative' | 'private-cow' | 'private-precopy' | 'direct-remote' | 'shared-compat'
    requireOsSandbox = false,
    strictSandboxFileOps = false,
    requireCow = false,
    remoteHostIsolated = false,
    remoteStrictMode = false,
    roMountDeps = ['node_modules', '.venv'],
    roToolchainPaths = [],
    dockerImage = process.env.UNITFLOW_MPROTO_DOCKER_IMAGE || null,
    maxTreeBytes = undefined,
    maxTreeFiles = undefined,
    maxTreeDepth = undefined,
  }) {
    if (!workflowId || !sourceRepoDir || !sandboxBaseDir) {
      throw Object.assign(new Error('PRIVATE_WORKSPACE_CONFIG_REQUIRED'), { code: 'PRIVATE_WORKSPACE_CONFIG_REQUIRED' })
    }
    this.workflowId = workflowId
    this.sourceRepoDir = fs.realpathSync(sourceRepoDir)
    this.treeLimits = resolveTreeLimits({ maxTreeBytes, maxTreeFiles, maxTreeDepth })
    this.roToolchainPaths = remoteStrictMode ? [] : sanitizeRoToolchainPaths(roToolchainPaths)
    this.requestedIsolationMode = isolationMode
    this.isolationMode = isolationMode === 'auto' ? 'private-authoritative' : isolationMode
    this.requireOsSandbox = requireOsSandbox
    this.strictSandboxFileOps = Boolean(strictSandboxFileOps)
    this.requireCow = requireCow
    this.remoteHostIsolated = Boolean(remoteHostIsolated)
    let resolvedRoMountDeps = Array.isArray(roMountDeps) ? [...roMountDeps] : []
    if (!remoteStrictMode) {
      const depsSidecar = path.join(path.dirname(this.sourceRepoDir), '.unitflow-ro-mount-deps')
      try {
        if (fs.existsSync(depsSidecar) && fs.lstatSync(depsSidecar).isFile()) {
          const extras = fs.readFileSync(depsSidecar, 'utf8')
            .split(/\r?\n/)
            .map(s => s.trim().replace(/^\/+/, '').replace(/\/+$/, ''))
            .filter(s => s && !s.includes('..') && !path.isAbsolute(s))
          resolvedRoMountDeps = [...new Set([...resolvedRoMountDeps, ...extras])]
        }
      } catch {}
    }
    this.roMountDeps = resolvedRoMountDeps
    let resolvedDockerImage = (!remoteStrictMode && typeof dockerImage === 'string' && dockerImage.trim())
      ? dockerImage.trim()
      : null
    if (!remoteStrictMode && !resolvedDockerImage) {
      const sidecar = path.join(path.dirname(this.sourceRepoDir), '.unitflow-docker-image')
      try {
        if (fs.existsSync(sidecar) && fs.lstatSync(sidecar).isFile()) {
          const txt = fs.readFileSync(sidecar, 'utf8').trim()
          if (txt && /^[a-zA-Z0-9._/:@-]{3,256}$/.test(txt)) {
            resolvedDockerImage = txt
          }
        }
      } catch {}
    }
    this.dockerImage = resolvedDockerImage
    this.rootDir = path.join(sandboxBaseDir, workflowId)
    this.controlDir = path.join(this.rootDir, 'control')
    this.baselineDir = path.join(this.rootDir, 'baseline_w0')
    this.baselineLazyDir = path.join(this.rootDir, 'baseline_lazy_w0')
    this.baselineManifestPath = path.join(this.controlDir, 'baseline_w0.manifest.json')
    this.usesPrivateCopy = ['private-authoritative', 'private-cow', 'private-precopy'].includes(this.isolationMode)
    this.workDir = this.usesPrivateCopy
      ? path.join(this.rootDir, 'work_candidate')
      : this.sourceRepoDir
    this.probesDir = path.join(this.rootDir, 'probes')
    this.candidatesDir = path.join(this.rootDir, 'candidates')
    this.barrier = new ReadWriteBarrier()
    this.baselineManifest = null
    this.materializationReport = null
    this.cowProbe = null
    this.bwrapInfo = detectBwrap()
    this.initialized = false
  }

  get isolationAttestation() {
    const configDeclared = this.isolationMode
    const osSandboxVerified = Boolean(this.bwrapInfo?.available && this.bwrapInfo?.emptyRootNetns)
    const storageIsolationVerified = Boolean(this.usesPrivateCopy)
    return {
      configDeclared,
      osSandboxVerified,
      storageIsolationVerified,
      externalHostIsolationDeclared: Boolean(this.remoteHostIsolated),
    }
  }

  get strongIsolationAttested() {
    if (this.usesPrivateCopy) return true
    // U-P0-7 / S-P0-6: direct-remote only reports attested when operator explicitly declared remoteHostIsolated=true
    if (this.isolationMode === 'direct-remote') return Boolean(this.remoteHostIsolated)
    return false
  }

  getRoMountMappings(targetWorkspaceDir = this.workDir) {
    return this.#buildRoMountMappings(targetWorkspaceDir)
  }

  #buildRoMountMappings(targetWorkspaceDir = this.workDir) {
    if (!this.usesPrivateCopy || !this.roMountDeps.length) return []
    const out = []
    for (const dep of this.roMountDeps) {
      const cleanDep = String(dep).replace(/^\/+/, '').replace(/\/+$/, '')
      if (!cleanDep || cleanDep.includes('..')) continue
      const hostSrc = path.join(this.sourceRepoDir, cleanDep)
      if (fs.existsSync(hostSrc)) {
        out.push({ hostSrc, guestDst: path.join(targetWorkspaceDir, cleanDep), guestRelPath: cleanDep })
      }
    }
    return out
  }

  #lazyBackupBeforeMutate(relPath) {
    if (this.isolationMode !== 'direct-remote') return
    const clean = normalizeRelPath(relPath)
    const existedAtBaseline = this.baselineManifest?.files?.some(f => f.path === clean)
    if (!existedAtBaseline) return
    const backupPath = path.join(this.baselineLazyDir, clean)
    if (fs.existsSync(backupPath)) return
    const srcPath = path.join(this.workDir, clean)
    if (!fs.existsSync(srcPath)) return
    fs.mkdirSync(path.dirname(backupPath), { recursive: true })
    fs.copyFileSync(srcPath, backupPath, fs.constants.COPYFILE_FICLONE ?? 0)
  }

  init() {
    fs.mkdirSync(this.controlDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(this.probesDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(this.candidatesDir, { recursive: true, mode: 0o700 })

    this.cowProbe = probeCowCapabilities(this.sourceRepoDir, this.rootDir)

    if (this.usesPrivateCopy) {
      const strategy = this.isolationMode === 'private-precopy'
        ? 'precopy'
        : this.isolationMode === 'private-cow'
          ? 'cow'
          : 'auto'
      if (!fs.existsSync(this.baselineDir)) {
        this.materializationReport = materializeTreeWithStrategy(this.sourceRepoDir, this.baselineDir, {
          strategy,
          requireCow: this.requireCow,
          maxDepth: this.treeLimits.maxDepth,
          cowProbe: this.cowProbe,
        })
      }
      if (!fs.existsSync(this.workDir)) {
        const workMat = materializeTreeWithStrategy(this.baselineDir, this.workDir, {
          strategy,
          requireCow: this.requireCow,
          maxDepth: this.treeLimits.maxDepth,
          cowProbe: this.cowProbe,
        })
        if (!this.materializationReport) this.materializationReport = workMat
      }
      this.baselineManifest = computeFullTreeManifest(this.baselineDir, this.treeLimits)
    } else if (this.isolationMode === 'direct-remote') {
      // Zero full-tree upfront copy for remote/split-host MCP servers!
      fs.mkdirSync(this.baselineLazyDir, { recursive: true, mode: 0o700 })
      if (fs.existsSync(this.baselineManifestPath)) {
        this.baselineManifest = JSON.parse(fs.readFileSync(this.baselineManifestPath, 'utf8'))
      } else {
        this.baselineManifest = computeFullTreeManifest(this.sourceRepoDir, this.treeLimits)
        if (this.baselineManifest.provenanceValid) {
          fs.writeFileSync(this.baselineManifestPath, JSON.stringify(this.baselineManifest), 'utf8')
        }
      }
      this.materializationReport = {
        effectiveTier: 'direct-remote-lazy-w0',
        cowUsed: false,
        fullCopyAvoided: true,
        filesCopied: 0,
        probe: this.cowProbe,
      }
    } else {
      // shared-compat mode (local shared live directory — explicitly weak isolation!)
      if (!fs.existsSync(this.baselineDir)) {
        materializeTreeWithStrategy(this.sourceRepoDir, this.baselineDir, { strategy: 'auto', maxDepth: this.treeLimits.maxDepth, cowProbe: this.cowProbe })
      }
      this.baselineManifest = computeFullTreeManifest(this.baselineDir, this.treeLimits)
      this.materializationReport = {
        effectiveTier: 'shared-compat-live',
        cowUsed: false,
        fullCopyAvoided: false,
        probe: this.cowProbe,
      }
    }

    if (!this.baselineManifest.provenanceValid) {
      throw Object.assign(
        new Error(`BASELINE_PROVENANCE_FAILED: ${this.baselineManifest.errorMessage}`),
        { code: 'PROVENANCE_FAILED' },
      )
    }
    this.initialized = true
    return {
      workflowId: this.workflowId,
      isolationMode: this.isolationMode,
      requestedIsolationMode: this.requestedIsolationMode,
      strongIsolationAttested: this.strongIsolationAttested,
      remoteHostIsolated: this.remoteHostIsolated,
      fullCopyAvoided: Boolean(this.materializationReport?.fullCopyAvoided),
      materializationTier: this.materializationReport?.effectiveTier ?? 'precopy-streaming',
      cowCapabilities: this.cowProbe,
      osConfinementTier: this.bwrapInfo.tier,
      roMountDeps: this.#buildRoMountMappings().map(m => path.basename(m.hostSrc)),
      treeLimits: {
        maxTreeBytes: this.treeLimits.maxTotalBytes,
        maxTreeFiles: this.treeLimits.maxFiles,
        maxTreeDepth: this.treeLimits.maxDepth,
      },
      baselineDigest: this.baselineManifest.treeDigest,
      baselineFileCount: this.baselineManifest.fileCount,
    }
  }

  resolveSafePath(relPath, baseDir = this.workDir) {
    const clean = normalizeRelPath(relPath)
    const realBase = fs.realpathSync(baseDir)
    const full = path.resolve(realBase, clean)
    if (!full.startsWith(realBase + path.sep) && full !== realBase) {
      throw Object.assign(new Error(`PATH_ESCAPE_DENIED: ${relPath}`), { code: 'PATH_ESCAPE_DENIED' })
    }
    return { relPath: clean, absPath: full }
  }

  currentManifest(dir = this.workDir) {
    return computeFullTreeManifest(dir, this.treeLimits)
  }

  async currentManifestAsync(dir = this.workDir) {
    if (this.strictSandboxFileOps) {
      return runConfinedFileOp({
        workspaceRoot: dir,
        op: 'manifest',
        args: { extraIgnoreDirs: this.roMountDeps },
        limits: this.treeLimits,
        mode: 'read-only',
        requireOsSandbox: this.requireOsSandbox,
      })
    }
    return this.currentManifest(dir)
  }

  currentDiff() {
    return diffTreeManifests(this.baselineManifest, this.currentManifest())
  }

  async currentDiffAsync() {
    const cur = await this.currentManifestAsync()
    return diffTreeManifests(this.baselineManifest, cur)
  }

  async readFile(relPath, { offset = 1, limit = 400, baseDir = this.workDir } = {}) {
    const token = await this.barrier.acquireRead()
    try {
      if (this.strictSandboxFileOps) {
        const res = await runConfinedFileOp({
          workspaceRoot: baseDir,
          op: 'read',
          args: { filePath: relPath, offset, limit },
          mode: 'read-only',
          requireOsSandbox: this.requireOsSandbox,
        })
        return { ...res, generation: token.generation }
      }
      const { relPath: clean, absPath } = this.resolveSafePath(relPath, baseDir)
      const lst = fs.lstatSync(absPath, { throwIfNoEntry: false })
      if (!lst || !lst.isFile()) {
        return { ok: false, errorCode: 'ENOENT', error: `File not found: ${clean}`, generation: token.generation }
      }
      const raw = fs.readFileSync(absPath, 'utf8')
      const lines = raw.split('\n')
      const start = Math.max(0, (Number(offset) || 1) - 1)
      const take = Math.max(1, Math.min(2000, Number(limit) || 400))
      return {
        ok: true,
        path: clean,
        generation: token.generation,
        totalLines: lines.length,
        offset: start + 1,
        content: lines.slice(start, start + take).join('\n'),
      }
    } finally {
      token.release()
    }
  }

  async grep(pattern, { subPath = '', maxResults = 100, baseDir = this.workDir } = {}) {
    const token = await this.barrier.acquireRead()
    try {
      if (this.strictSandboxFileOps) {
        const res = await runConfinedFileOp({
          workspaceRoot: baseDir,
          op: 'grep',
          args: { pattern, subPath, maxResults },
          limits: this.treeLimits,
          mode: 'read-only',
          requireOsSandbox: this.requireOsSandbox,
        })
        return { ...res, generation: token.generation }
      }
      const re = new RegExp(pattern)
      const manifest = computeFullTreeManifest(baseDir, this.treeLimits)
      const matches = []
      for (const f of manifest.files) {
        if (f.kind !== 'file') continue
        if (subPath && !f.path.startsWith(subPath.replace(/^\/+/, ''))) continue
        const abs = path.join(baseDir, f.path)
        let text
        try { text = fs.readFileSync(abs, 'utf8') } catch { continue }
        const lines = text.split('\n')
        for (let idx = 0; idx < lines.length; idx++) {
          if (re.test(lines[idx])) {
            matches.push({ path: f.path, line: idx + 1, text: lines[idx].slice(0, 240) })
            if (matches.length >= maxResults) break
          }
        }
        if (matches.length >= maxResults) break
      }
      return { ok: true, generation: token.generation, count: matches.length, matches }
    } finally {
      token.release()
    }
  }

  async glob(pattern, { maxResults = 500, baseDir = this.workDir } = {}) {
    const token = await this.barrier.acquireRead()
    try {
      if (this.strictSandboxFileOps) {
        const res = await runConfinedFileOp({
          workspaceRoot: baseDir,
          op: 'glob',
          args: { pattern, maxResults },
          limits: this.treeLimits,
          mode: 'read-only',
          requireOsSandbox: this.requireOsSandbox,
        })
        return { ...res, generation: token.generation }
      }
      const manifest = computeFullTreeManifest(baseDir, this.treeLimits)
      const src = String(pattern ?? '*')
      let regexSrc = '^'
      for (let i = 0; i < src.length; i++) {
        if (src[i] === '*' && src[i + 1] === '*') {
          if (src[i + 2] === '/') { regexSrc += '(?:.*/)?'; i += 2 }
          else { regexSrc += '.*'; i += 1 }
        } else if (src[i] === '*') {
          regexSrc += '[^/]*'
        } else if (src[i] === '?') {
          regexSrc += '[^/]'
        } else {
          regexSrc += src[i].replace(/[.+^${}()|[\]\\]/g, '\\$&')
        }
      }
      const re = new RegExp(regexSrc + '$')
      const matched = manifest.files.map(f => f.path).filter(p => re.test(p)).slice(0, maxResults)
      return { ok: true, generation: token.generation, count: matched.length, files: matched }
    } finally {
      token.release()
    }
  }

  async workspaceStatus({ offset = 0, limit = 80 } = {}) {
    const token = await this.barrier.acquireRead()
    try {
      const diff = await this.currentDiffAsync()
      return {
        ok: diff.provenanceValid,
        generation: token.generation,
        isolationMode: this.isolationMode,
        strongIsolationAttested: this.strongIsolationAttested,
        materializationTier: this.materializationReport?.effectiveTier ?? 'precopy-streaming',
        baselineDigest: diff.baselineDigest,
        currentDigest: diff.currentDigest,
        diffDigest: diff.diffDigest,
        changedFileCount: diff.changedFileCount,
        page: diff.paginate(offset, limit),
      }
    } finally {
      token.release()
    }
  }

  async workspaceDiff({ filePath = null } = {}) {
    const token = await this.barrier.acquireRead()
    try {
      const diff = await this.currentDiffAsync()
      if (!diff.provenanceValid) {
        return { ok: false, errorCode: diff.errorCode ?? 'PROVENANCE_FAILED', generation: token.generation, entries: [] }
      }
      const targets = filePath
        ? diff.changedFiles.filter(f => f.path === normalizeRelPath(filePath))
        : diff.changedFiles
      let confinedAfter = null
      if (this.strictSandboxFileOps && targets.length > 0) {
        confinedAfter = await runConfinedFileOp({
          workspaceRoot: this.workDir,
          op: 'diff_preview',
          args: { paths: targets.map(t => t.path), maxPreviewChars: 4000 },
          mode: 'read-only',
          requireOsSandbox: this.requireOsSandbox,
        })
      }
      const entries = targets.map(ch => {
        const beforePath = this.isolationMode === 'direct-remote'
          ? path.join(this.baselineLazyDir, ch.path)
          : path.join(this.baselineDir, ch.path)
        const before = fs.existsSync(beforePath) ? fs.readFileSync(beforePath, 'utf8') : ''
        if (this.strictSandboxFileOps) {
          const hit = confinedAfter?.previews?.[ch.path] ?? { exists: false, bytes: 0, preview: '' }
          return {
            path: ch.path,
            status: ch.status,
            beforeBytes: Buffer.byteLength(before),
            afterBytes: hit.bytes ?? 0,
            beforePreview: before.slice(0, 4000),
            afterPreview: hit.preview ?? '',
          }
        }
        const afterPath = path.join(this.workDir, ch.path)
        const after = fs.existsSync(afterPath) ? fs.readFileSync(afterPath, 'utf8') : ''
        return {
          path: ch.path,
          status: ch.status,
          beforeBytes: Buffer.byteLength(before),
          afterBytes: Buffer.byteLength(after),
          beforePreview: before.slice(0, 4000),
          afterPreview: after.slice(0, 4000),
        }
      })
      return {
        ok: true,
        generation: token.generation,
        currentDigest: diff.currentDigest,
        changedFileCount: diff.changedFileCount,
        executedInsideSandbox: Boolean(confinedAfter?.executedInsideSandbox),
        entries,
      }
    } finally {
      token.release()
    }
  }

  async writeFile(relPath, content, { allowedPaths = null } = {}) {
    return this.barrier.runWrite(async token => {
      if (this.strictSandboxFileOps) {
        if (this.isolationMode === 'direct-remote') this.#lazyBackupBeforeMutate(relPath)
        const res = await runConfinedFileOp({
          workspaceRoot: this.workDir,
          op: 'write',
          args: { filePath: relPath, content, allowedPaths },
          mode: 'workspace-write',
          requireOsSandbox: this.requireOsSandbox,
        })
        if (!res.ok) return res
        const gen = token.advanceGeneration()
        const manifest = await this.currentManifestAsync()
        return { ...res, generation: gen, candidateDigest: manifest.treeDigest }
      }
      const { relPath: clean, absPath } = this.resolveSafePath(relPath)
      if (Array.isArray(allowedPaths) && allowedPaths.length > 0 && !allowedPaths.some(p => clean === p || clean.startsWith(p.replace(/\/+$/, '') + '/'))) {
        throw Object.assign(new Error(`WRITE_OUTSIDE_UNIT_SCOPE: ${clean}`), { code: 'WRITE_OUTSIDE_UNIT_SCOPE' })
      }
      this.#lazyBackupBeforeMutate(clean)
      const res = atomicWriteFile(absPath, content)
      const gen = token.advanceGeneration()
      const manifest = this.currentManifest()
      return { ok: true, path: clean, ...res, generation: gen, candidateDigest: manifest.treeDigest }
    })
  }

  async editFile(relPath, oldString, newString, { replaceAll = false, allowedPaths = null } = {}) {
    return this.barrier.runWrite(async token => {
      if (this.strictSandboxFileOps) {
        if (this.isolationMode === 'direct-remote') this.#lazyBackupBeforeMutate(relPath)
        const res = await runConfinedFileOp({
          workspaceRoot: this.workDir,
          op: 'edit',
          args: { filePath: relPath, oldString, newString, replaceAll, allowedPaths },
          mode: 'workspace-write',
          requireOsSandbox: this.requireOsSandbox,
        })
        if (!res.ok) return res
        const gen = token.advanceGeneration()
        const manifest = await this.currentManifestAsync()
        return { ...res, generation: gen, candidateDigest: manifest.treeDigest }
      }
      const { relPath: clean, absPath } = this.resolveSafePath(relPath)
      if (Array.isArray(allowedPaths) && allowedPaths.length > 0 && !allowedPaths.some(p => clean === p || clean.startsWith(p.replace(/\/+$/, '') + '/'))) {
        throw Object.assign(new Error(`WRITE_OUTSIDE_UNIT_SCOPE: ${clean}`), { code: 'WRITE_OUTSIDE_UNIT_SCOPE' })
      }
      if (!fs.existsSync(absPath)) {
        return { ok: false, errorCode: 'ENOENT', error: `File not found: ${clean}` }
      }
      this.#lazyBackupBeforeMutate(clean)
      const original = fs.readFileSync(absPath, 'utf8')
      const parts = original.split(oldString)
      const count = parts.length - 1
      if (count === 0) {
        return { ok: false, errorCode: 'EDIT_OLD_STRING_NOT_FOUND', error: `oldString not found in ${clean}` }
      }
      if (count > 1 && !replaceAll) {
        return { ok: false, errorCode: 'EDIT_OLD_STRING_NOT_UNIQUE', error: `oldString matched ${count} times in ${clean}` }
      }
      const updated = replaceAll ? parts.join(newString) : parts[0] + newString + parts.slice(1).join(oldString)
      const res = atomicWriteFile(absPath, updated)
      const gen = token.advanceGeneration()
      const manifest = this.currentManifest()
      return { ok: true, path: clean, replacements: replaceAll ? count : 1, ...res, generation: gen, candidateDigest: manifest.treeDigest }
    })
  }

  async applyPatch(patchText, { allowedPaths = null } = {}) {
    const ops = parseSimplePatch(patchText)
    return this.barrier.runWrite(async token => {
      if (this.strictSandboxFileOps) {
        if (this.isolationMode === 'direct-remote') {
          for (const op of ops) this.#lazyBackupBeforeMutate(op.filePath)
        }
        const res = await runConfinedFileOp({
          workspaceRoot: this.workDir,
          op: 'apply_patch_ops',
          args: { ops, allowedPaths },
          mode: 'workspace-write',
          requireOsSandbox: this.requireOsSandbox,
        })
        if (!res.ok) return res
        const gen = token.advanceGeneration()
        const manifest = await this.currentManifestAsync()
        return { ...res, generation: gen, candidateDigest: manifest.treeDigest }
      }
      // Phase 1: validate every op completely before mutating anything (atomic two-phase apply)
      const staged = []
      for (const op of ops) {
        const { relPath: clean, absPath } = this.resolveSafePath(op.filePath)
        if (Array.isArray(allowedPaths) && allowedPaths.length > 0 && !allowedPaths.some(p => clean === p || clean.startsWith(p.replace(/\/+$/, '') + '/'))) {
          throw Object.assign(new Error(`WRITE_OUTSIDE_UNIT_SCOPE: ${clean}`), { code: 'WRITE_OUTSIDE_UNIT_SCOPE' })
        }
        if (op.kind === 'add') {
          staged.push({ kind: 'write', clean, absPath, content: op.content })
        } else if (op.kind === 'delete') {
          if (!fs.existsSync(absPath)) throw Object.assign(new Error(`PATCH_DELETE_MISSING: ${clean}`), { code: 'PATCH_DELETE_MISSING' })
          staged.push({ kind: 'delete', clean, absPath })
        } else if (op.kind === 'update') {
          if (!fs.existsSync(absPath)) throw Object.assign(new Error(`PATCH_TARGET_MISSING: ${clean}`), { code: 'PATCH_TARGET_MISSING' })
          let cur = fs.readFileSync(absPath, 'utf8')
          for (const h of op.hunks) {
            if (!cur.includes(h.oldText)) {
              throw Object.assign(new Error(`PATCH_HUNK_NOT_FOUND: ${clean}`), { code: 'PATCH_HUNK_NOT_FOUND' })
            }
            cur = cur.replace(h.oldText, h.newText)
          }
          staged.push({ kind: 'write', clean, absPath, content: cur })
        }
      }
      // Phase 2: commit atomically
      const applied = []
      for (const s of staged) {
        this.#lazyBackupBeforeMutate(s.clean)
        if (s.kind === 'delete') {
          fs.unlinkSync(s.absPath)
          applied.push({ path: s.clean, action: 'delete' })
        } else {
          const w = atomicWriteFile(s.absPath, s.content)
          applied.push({ path: s.clean, action: 'write', ...w })
        }
      }
      const gen = token.advanceGeneration()
      const manifest = this.currentManifest()
      return { ok: true, applied, generation: gen, candidateDigest: manifest.treeDigest }
    })
  }

  /**
   * Run a confined shell command inside the adapter's OS sandbox.
   * Read-only roles run under `mode: 'read-only'` inside the read barrier;
   * writable roles run under `mode: 'workspace-write'` inside the write barrier
   * and automatically advance `snapshotGeneration` if the tree digest changed.
   */
  async runBash(command, { mode = 'read-only', timeoutMs = 30000, signal = null } = {}) {
    const cmdText = String(command ?? '')
    const useContainerOrBwrap = Boolean(this.dockerImage && String(this.dockerImage).trim()) || this.bwrapInfo.available
    const argv = useContainerOrBwrap
      ? ['/bin/bash', '-lc', cmdText]
      : (process.platform === 'win32'
          ? [process.env.ComSpec || 'cmd.exe', '/d', '/s', '/c', cmdText]
          : ['/bin/bash', '-c', cmdText])
    const roMountMappings = this.#buildRoMountMappings(this.workDir)
    if (mode === 'read-only') {
      const token = await this.barrier.acquireRead()
      try {
        const before = await this.currentManifestAsync()
        const res = await runConfinedProcess({
          argv,
          workspaceRoot: this.workDir,
          controlPlaneDir: this.controlDir,
          roMountMappings,
          roToolchainPaths: this.roToolchainPaths,
          mode: 'read-only',
          timeoutMs,
          signal,
          requireOsSandbox: this.requireOsSandbox,
          dockerImage: this.dockerImage,
        })
        const after = await this.currentManifestAsync()
        return {
          ...res,
          command: String(command ?? ''),
          generation: token.generation,
          treeUnchanged: before.treeDigest === after.treeDigest,
          candidateDigest: after.treeDigest,
        }
      } finally {
        token.release()
      }
    }
    return this.barrier.runWrite(async token => {
      if (this.isolationMode === 'direct-remote') {
        // Ensure baseline-tracked files have lazy backup before unconstrained writable bash mutates them!
        for (const f of this.baselineManifest?.files ?? []) {
          if (f.kind === 'file') this.#lazyBackupBeforeMutate(f.path)
        }
      }
      const before = await this.currentManifestAsync()
      const res = await runConfinedProcess({
        argv,
        workspaceRoot: this.workDir,
        controlPlaneDir: this.controlDir,
        roMountMappings,
        roToolchainPaths: this.roToolchainPaths,
        mode: 'workspace-write',
        timeoutMs,
        signal,
        requireOsSandbox: this.requireOsSandbox,
        dockerImage: this.dockerImage,
      })
      const after = await this.currentManifestAsync()
      const mutated = before.treeDigest !== after.treeDigest
      const gen = mutated ? token.advanceGeneration() : token.generationBefore
      return {
        ...res,
        command: String(command ?? ''),
        generation: gen,
        mutated,
        treeUnchanged: !mutated,
        candidateDigest: after.treeDigest,
      }
    })
  }

  /**
   * Atomically replace work_candidate from an immutable source directory (baseline or candidate snapshot).
   * In `direct-remote` mode (no full baseline_w0 copy), supports lazy-baseline rollback OR exact
   * candidate sync verified against full-tree SHA-256!
   */
  async replaceWorkingTreeFrom(immutableSrcDir, { restoreLazyBaseline = false } = {}) {
    return this.barrier.runWrite(async token => {
      if (this.isolationMode === 'shared-compat') {
        throw Object.assign(new Error('SHARED_WORKSPACE_ATOMIC_RESTORE_FORBIDDEN'), { code: 'PROVENANCE_FAILED' })
      }
      if (this.isolationMode === 'direct-remote') {
        if (restoreLazyBaseline) {
          const curr = this.currentManifest()
          const diff = diffTreeManifests(this.baselineManifest, curr)
          for (const ch of diff.changedFiles) {
            const dst = path.join(this.workDir, ch.path)
            if (ch.status === 'A') {
              if (fs.existsSync(dst)) fs.unlinkSync(dst)
            } else {
              const bak = path.join(this.baselineLazyDir, ch.path)
              if (!fs.existsSync(bak)) {
                throw Object.assign(new Error(`REMOTE_LAZY_BASELINE_MISSING: ${ch.path}`), { code: 'PROVENANCE_FAILED' })
              }
              fs.mkdirSync(path.dirname(dst), { recursive: true })
              fs.copyFileSync(bak, dst)
            }
          }
          const verified = this.currentManifest()
          if (!verified.provenanceValid || verified.treeDigest !== this.baselineManifest.treeDigest) {
            throw Object.assign(new Error('REMOTE_BASELINE_RESTORE_DIGEST_MISMATCH'), { code: 'PROVENANCE_FAILED' })
          }
          const gen = token.advanceGeneration()
          return { ok: true, provenanceValid: true, treeDigest: verified.treeDigest, fileCount: verified.fileCount, generation: gen }
        }
        // Sync immutableSrcDir -> workDir and verify exact tree digest
        const expected = computeFullTreeManifest(immutableSrcDir, this.treeLimits)
        const curr = this.currentManifest()
        const delta = diffTreeManifests(curr, expected)
        for (const ch of delta.changedFiles) {
          const dst = path.join(this.workDir, ch.path)
          if (ch.status === 'D') {
            if (fs.existsSync(dst)) fs.unlinkSync(dst)
          } else {
            const src = path.join(immutableSrcDir, ch.path)
            fs.mkdirSync(path.dirname(dst), { recursive: true })
            fs.copyFileSync(src, dst)
          }
        }
        const verified = this.currentManifest()
        if (!verified.provenanceValid || verified.treeDigest !== expected.treeDigest) {
          throw Object.assign(new Error('REMOTE_CANDIDATE_RESTORE_DIGEST_MISMATCH'), { code: 'PROVENANCE_FAILED' })
        }
        const gen = token.advanceGeneration()
        return { ok: true, provenanceValid: true, treeDigest: verified.treeDigest, fileCount: verified.fileCount, generation: gen }
      }
      const staging = path.join(this.rootDir, `.restore-stage-${randomUUID()}`)
      const backup = path.join(this.rootDir, `.restore-prev-${randomUUID()}`)
      materializeTreeWithStrategy(immutableSrcDir, staging, { strategy: 'auto', maxDepth: this.treeLimits.maxDepth, cowProbe: this.cowProbe })
      const expected = computeFullTreeManifest(immutableSrcDir, this.treeLimits)
      const staged = computeFullTreeManifest(staging, this.treeLimits)
      if (!expected.provenanceValid || !staged.provenanceValid || expected.treeDigest !== staged.treeDigest) {
        fs.rmSync(staging, { recursive: true, force: true })
        throw Object.assign(new Error('RESTORE_STAGING_DIGEST_MISMATCH'), { code: 'PROVENANCE_FAILED' })
      }
      fs.renameSync(this.workDir, backup)
      try {
        fs.renameSync(staging, this.workDir)
      } catch (err) {
        fs.renameSync(backup, this.workDir)
        fs.rmSync(staging, { recursive: true, force: true })
        throw err
      }
      fs.rmSync(backup, { recursive: true, force: true })
      const gen = token.advanceGeneration()
      return {
        ok: true,
        provenanceValid: true,
        treeDigest: staged.treeDigest,
        fileCount: staged.fileCount,
        generation: gen,
      }
    })
  }
}
