// SPDX-License-Identifier: GPL-3.0-only
// F1 / O1-lite: Uncapped Full-Tree Streaming SHA-256 Witness & Diff Manifest.
// - Streams every regular file in 64 KiB chunks (supports >16 MiB files).
// - NEVER truncates the cryptographic manifest at 80 files (display pagination is strictly separate!).
// - Rejects hardlinks (nlink > 1) and escaping symlinks with PROVENANCE_FAILED.

import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'

const CHUNK_BYTES = 64 * 1024
export const DEFAULT_MAX_TREE_DEPTH = 48
export const DEFAULT_MAX_TREE_FILES = 100000
export const DEFAULT_MAX_TREE_BYTES = 2 * 1024 * 1024 * 1024 // 2 GiB
export const TREE_LIMIT_BOUNDS = Object.freeze({
  maxTreeDepth: Object.freeze({ min: 8, max: 128 }),
  maxTreeFiles: Object.freeze({ min: 100, max: 500000 }),
  maxTreeBytes: Object.freeze({ min: 1024 * 1024, max: 8 * 1024 * 1024 * 1024 }),
})
export const IGNORED_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.unitflow-control', '.venv', '.pytest_cache', '.cache'])

function parseBoundedInt(raw, fallback, { min, max }) {
  if (raw === undefined || raw === null || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.trunc(n)))
}

export function resolveTreeLimits(opts = {}) {
  const maxDepth = parseBoundedInt(
    opts.maxTreeDepth ?? opts.maxDepth ?? process.env.UNITFLOW_MPROTO_MAX_TREE_DEPTH,
    DEFAULT_MAX_TREE_DEPTH,
    TREE_LIMIT_BOUNDS.maxTreeDepth,
  )
  const maxFiles = parseBoundedInt(
    opts.maxTreeFiles ?? opts.maxFiles ?? process.env.UNITFLOW_MPROTO_MAX_TREE_FILES,
    DEFAULT_MAX_TREE_FILES,
    TREE_LIMIT_BOUNDS.maxTreeFiles,
  )
  const maxTotalBytes = parseBoundedInt(
    opts.maxTreeBytes ?? opts.maxTotalBytes ?? process.env.UNITFLOW_MPROTO_MAX_TREE_BYTES,
    DEFAULT_MAX_TREE_BYTES,
    TREE_LIMIT_BOUNDS.maxTreeBytes,
  )
  return { maxDepth, maxFiles, maxTotalBytes }
}

export function streamFileSha256(absPath) {
  const hash = createHash('sha256')
  const fd = fs.openSync(absPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
  let totalBytes = 0
  try {
    const st = fs.fstatSync(fd)
    if (!st.isFile()) {
      throw Object.assign(new Error(`NOT_A_REGULAR_FILE: ${absPath}`), { code: 'PROVENANCE_FAILED' })
    }
    if (st.nlink > 1) {
      throw Object.assign(new Error(`DIRECTORY_HARDLINK_DENIED: ${absPath}`), { code: 'PROVENANCE_FAILED' })
    }
    const buf = Buffer.allocUnsafe(CHUNK_BYTES)
    while (true) {
      const read = fs.readSync(fd, buf, 0, CHUNK_BYTES, null)
      if (read <= 0) break
      hash.update(read === CHUNK_BYTES ? buf : buf.subarray(0, read))
      totalBytes += read
    }
    return { sha256: hash.digest('hex'), bytes: totalBytes, mode: st.mode & 0o777 }
  } finally {
    fs.closeSync(fd)
  }
}

/**
 * Compute an uncapped, deterministic cryptographic manifest of the entire directory tree.
 * Every single public file is hashed — zero truncation (F1 fix).
 */
export function computeFullTreeManifest(rootDir, opts = {}) {
  const { ignoreDirs = IGNORED_DIRS } = opts
  const limits = resolveTreeLimits(opts)
  const realRoot = fs.realpathSync(rootDir)
  const files = []
  let totalBytes = 0

  const walk = (relDir, depth = 0) => {
    if (depth > limits.maxDepth) {
      throw Object.assign(new Error(`DIRECTORY_DEPTH_EXCEEDED: ${relDir}`), { code: 'PROVENANCE_FAILED' })
    }
    const absDir = relDir ? path.join(realRoot, relDir) : realRoot
    const entries = fs.readdirSync(absDir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const ent of entries) {
      if (ent.isDirectory() && ignoreDirs.has(ent.name)) continue
      const relPath = relDir ? `${relDir}/${ent.name}` : ent.name
      const absPath = path.join(absDir, ent.name)
      const lst = fs.lstatSync(absPath)
      if (lst.isSymbolicLink()) {
        const target = fs.readlinkSync(absPath)
        const resolved = path.resolve(path.dirname(absPath), target)
        if (!resolved.startsWith(realRoot + path.sep) && resolved !== realRoot) {
          throw Object.assign(new Error(`SYMLINK_ESCAPE_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
        }
        if (files.length >= limits.maxFiles) {
          throw Object.assign(new Error(`TREE_FILE_LIMIT_EXCEEDED: ${limits.maxFiles}`), { code: 'PROVENANCE_FAILED' })
        }
        files.push({
          path: relPath,
          kind: 'symlink',
          target,
          sha256: createHash('sha256').update(`symlink:${target}`).digest('hex'),
          bytes: Buffer.byteLength(target),
        })
        continue
      }
      if (lst.isDirectory()) {
        walk(relPath, depth + 1)
        continue
      }
      if (lst.isFile()) {
        if (files.length >= limits.maxFiles) {
          throw Object.assign(new Error(`TREE_FILE_LIMIT_EXCEEDED: ${limits.maxFiles}`), { code: 'PROVENANCE_FAILED' })
        }
        const info = streamFileSha256(absPath)
        totalBytes += info.bytes
        if (totalBytes > limits.maxTotalBytes) {
          throw Object.assign(new Error(`TREE_BYTE_LIMIT_EXCEEDED: ${limits.maxTotalBytes}`), { code: 'PROVENANCE_FAILED' })
        }
        files.push({
          path: relPath,
          kind: 'file',
          sha256: info.sha256,
          bytes: info.bytes,
          mode: info.mode,
        })
        continue
      }
      throw Object.assign(new Error(`SPECIAL_FILE_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
    }
  }

  try {
    walk('')
  } catch (err) {
    return {
      provenanceValid: false,
      errorCode: err?.code ?? 'PROVENANCE_FAILED',
      errorMessage: String(err?.message ?? err),
      treeDigest: null,
      fileCount: 0,
      totalBytes: 0,
      files: [],
    }
  }

  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const treeHash = createHash('sha256')
  for (const f of files) {
    treeHash.update(`${f.kind}\0${f.path}\0${f.sha256}\0${f.bytes}\n`)
  }
  return {
    provenanceValid: true,
    treeDigest: treeHash.digest('hex'),
    fileCount: files.length,
    totalBytes,
    files,
  }
}

/**
 * Compute uncapped diff manifest between baseline manifest w0 and current manifest w1.
 * Display callers can paginate `page(offset, limit)` while cryptographic verification
 * ALWAYS sees 100% of changed files (even if > 80 files!).
 */
export function diffTreeManifests(baseline, current) {
  if (!baseline?.provenanceValid || !current?.provenanceValid) {
    return {
      provenanceValid: false,
      errorCode: 'PROVENANCE_FAILED',
      changedFileCount: 0,
      changedFiles: [],
      diffDigest: null,
    }
  }
  const baseMap = new Map(baseline.files.map(f => [f.path, f]))
  const currMap = new Map(current.files.map(f => [f.path, f]))
  const allPaths = [...new Set([...baseMap.keys(), ...currMap.keys()])].sort()
  const changedFiles = []
  for (const p of allPaths) {
    const b = baseMap.get(p)
    const c = currMap.get(p)
    if (!b && c) {
      changedFiles.push({ path: p, status: 'A', sha256: c.sha256, bytes: c.bytes })
    } else if (b && !c) {
      changedFiles.push({ path: p, status: 'D', sha256: null, previousSha256: b.sha256, bytes: 0 })
    } else if (b && c && (b.sha256 !== c.sha256 || b.kind !== c.kind)) {
      changedFiles.push({ path: p, status: 'M', sha256: c.sha256, previousSha256: b.sha256, bytes: c.bytes })
    }
  }
  const h = createHash('sha256')
  for (const ch of changedFiles) {
    h.update(`${ch.status}\0${ch.path}\0${ch.sha256 ?? 'DELETED'}\n`)
  }
  return {
    provenanceValid: true,
    baselineDigest: baseline.treeDigest,
    currentDigest: current.treeDigest,
    changedFileCount: changedFiles.length,
    changedFiles,
    diffDigest: h.digest('hex'),
    paginate(offset = 0, limit = 80) {
      const start = Math.max(0, Number(offset) || 0)
      const take = Math.max(1, Number(limit) || 80)
      return {
        total: changedFiles.length,
        offset: start,
        limit: take,
        truncated: start + take < changedFiles.length,
        items: changedFiles.slice(start, start + take),
      }
    },
  }
}

/**
 * Copy a directory tree cleanly into an isolated destination directory (skipping ignored dirs,
 * rejecting hardlinks & escaping symlinks, preserving permissions).
 */
export function copyTreeIsolated(srcRoot, dstRoot, { ignoreDirs = IGNORED_DIRS } = {}) {
  const realSrc = fs.realpathSync(srcRoot)
  fs.mkdirSync(dstRoot, { recursive: true })
  const walk = relDir => {
    const absSrc = relDir ? path.join(realSrc, relDir) : realSrc
    const absDst = relDir ? path.join(dstRoot, relDir) : dstRoot
    fs.mkdirSync(absDst, { recursive: true })
    const entries = fs.readdirSync(absSrc, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const ent of entries) {
      if (ent.isDirectory() && ignoreDirs.has(ent.name)) continue
      const relPath = relDir ? `${relDir}/${ent.name}` : ent.name
      const srcPath = path.join(absSrc, ent.name)
      const dstPath = path.join(absDst, ent.name)
      const lst = fs.lstatSync(srcPath)
      if (lst.isSymbolicLink()) {
        const target = fs.readlinkSync(srcPath)
        const resolved = path.resolve(path.dirname(srcPath), target)
        if (!resolved.startsWith(realSrc + path.sep) && resolved !== realSrc) {
          throw Object.assign(new Error(`SYMLINK_ESCAPE_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
        }
        fs.symlinkSync(target, dstPath)
      } else if (lst.isDirectory()) {
        walk(relPath)
      } else if (lst.isFile()) {
        if (lst.nlink > 1) {
          throw Object.assign(new Error(`DIRECTORY_HARDLINK_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
        }
        fs.copyFileSync(srcPath, dstPath)
        fs.chmodSync(dstPath, lst.mode & 0o777)
      }
    }
  }
  walk('')
}
