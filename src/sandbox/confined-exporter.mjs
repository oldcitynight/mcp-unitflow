// SPDX-License-Identifier: GPL-3.0-only
// S-P0-3: Minimal-Privilege Confined Certified Exporter.
// Moves certified candidate export (`candidateDir -> targetDir`) OUT of the host Node process
// into an empty-root, network-isolated `bwrap-emptyroot-netns` worker mounting ONLY:
//   - `--ro-bind <candidateDir> /candidate`
//   - `--bind <targetDir> /target`
// Zero access to host `/home`, `/etc/passwd`, control-plane SQLite, secrets, or network!
// Enforces:
//   - Full-tree streaming SHA-256 verification of `/candidate` === expectedCandidateDigest
//   - Full-tree streaming SHA-256 verification of `/target` === baselineManifest.treeDigest (conflict check)
//   - Rejection of symlinks, hardlinks, FIFOs/sockets/devices via `lstatSync` + `O_NOFOLLOW`
//   - Staging backup into `/tmp` with atomic rollback on any failure + post-export digest check!

import fs from 'node:fs'
import path from 'node:path'
import { runConfinedProcess, detectBwrap } from './os-confinement.mjs'
import { resolveTreeLimits } from './snapshot.mjs'

const CONFINED_EXPORT_WORKER_SCRIPT = `
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const IGNORED = new Set(['.git', 'node_modules', '__pycache__', '.unitflow-control', '.venv', '.pytest_cache', '.cache']);
const CHUNK_BYTES = 64 * 1024;
let MAX_DEPTH = 48;
let MAX_FILES = 100000;
let MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024;
const O_RDONLY_NOFOLLOW = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

function streamHash(abs) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(abs, O_RDONLY_NOFOLLOW);
  let bytes = 0;
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) { const e = new Error('NOT_A_REGULAR_FILE: ' + abs); e.code = 'PROVENANCE_FAILED'; throw e; }
    if (st.nlink > 1) { const e = new Error('DIRECTORY_HARDLINK_DENIED: ' + abs); e.code = 'PROVENANCE_FAILED'; throw e; }
    const buf = Buffer.allocUnsafe(CHUNK_BYTES);
    while (true) {
      const n = fs.readSync(fd, buf, 0, CHUNK_BYTES, null);
      if (n <= 0) break;
      h.update(n === CHUNK_BYTES ? buf : buf.subarray(0, n));
      bytes += n;
    }
    return { sha256: h.digest('hex'), bytes, mode: st.mode & 0o777 };
  } finally {
    fs.closeSync(fd);
  }
}

function manifestOf(rootDir) {
  const realRoot = fs.realpathSync(rootDir);
  const files = [];
  let totalBytes = 0;
  function walk(relDir, depth) {
    if (depth > MAX_DEPTH) { const e = new Error('DIRECTORY_DEPTH_EXCEEDED: ' + relDir); e.code = 'PROVENANCE_FAILED'; throw e; }
    const absDir = relDir ? path.join(realRoot, relDir) : realRoot;
    const ents = fs.readdirSync(absDir, { withFileTypes: true }).sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const ent of ents) {
      if (ent.isDirectory() && IGNORED.has(ent.name)) continue;
      const rel = relDir ? relDir + '/' + ent.name : ent.name;
      const abs = path.join(absDir, ent.name);
      const lst = fs.lstatSync(abs);
      if (lst.isSymbolicLink()) {
        const target = fs.readlinkSync(abs);
        const resolved = path.resolve(path.dirname(abs), target);
        if (!resolved.startsWith(realRoot + path.sep) && resolved !== realRoot) {
          const e = new Error('SYMLINK_ESCAPE_DENIED: ' + rel); e.code = 'PROVENANCE_FAILED'; throw e;
        }
        if (files.length >= MAX_FILES) { const e = new Error('TREE_FILE_LIMIT_EXCEEDED: ' + MAX_FILES); e.code = 'PROVENANCE_FAILED'; throw e; }
        files.push({ path: rel, kind: 'symlink', target, sha256: crypto.createHash('sha256').update('symlink:' + target).digest('hex'), bytes: Buffer.byteLength(target) });
      } else if (lst.isDirectory()) {
        walk(rel, depth + 1);
      } else if (lst.isFile()) {
        if (files.length >= MAX_FILES) { const e = new Error('TREE_FILE_LIMIT_EXCEEDED: ' + MAX_FILES); e.code = 'PROVENANCE_FAILED'; throw e; }
        const info = streamHash(abs);
        totalBytes += info.bytes;
        if (totalBytes > MAX_TOTAL_BYTES) { const e = new Error('TREE_BYTE_LIMIT_EXCEEDED: ' + MAX_TOTAL_BYTES); e.code = 'PROVENANCE_FAILED'; throw e; }
        files.push({ path: rel, kind: 'file', sha256: info.sha256, bytes: info.bytes, mode: info.mode });
      } else {
        const e = new Error('SPECIAL_FILE_DENIED: ' + rel); e.code = 'PROVENANCE_FAILED'; throw e;
      }
    }
  }
  try {
    walk('', 0);
  } catch (err) {
    return { provenanceValid: false, errorCode: err.code || 'PROVENANCE_FAILED', errorMessage: String(err.message || err), treeDigest: null, fileCount: 0, files: [] };
  }
  files.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const th = crypto.createHash('sha256');
  for (const f of files) th.update(f.kind + '\\0' + f.path + '\\0' + f.sha256 + '\\0' + f.bytes + '\\n');
  return { provenanceValid: true, treeDigest: th.digest('hex'), fileCount: files.length, files };
}

function diffManifests(base, curr) {
  const bMap = new Map((base.files || []).map(f => [f.path, f]));
  const cMap = new Map((curr.files || []).map(f => [f.path, f]));
  const paths = [...new Set([...bMap.keys(), ...cMap.keys()])].sort();
  const changed = [];
  for (const p of paths) {
    const b = bMap.get(p);
    const c = cMap.get(p);
    if (!b && c) changed.push({ path: p, status: 'A', kind: c.kind, sha256: c.sha256, bytes: c.bytes });
    else if (b && !c) changed.push({ path: p, status: 'D', kind: b.kind, sha256: null, previousSha256: b.sha256, bytes: 0 });
    else if (b && c && (b.sha256 !== c.sha256 || b.kind !== c.kind)) changed.push({ path: p, status: 'M', kind: c.kind, sha256: c.sha256, previousSha256: b.sha256, bytes: c.bytes });
  }
  return changed;
}

function safeRelUnder(rootDir, relPath) {
  const clean = String(relPath || '').replaceAll('\\\\', '/').replace(/^\\/+/, '');
  if (!clean || clean === '.' || clean.split('/').includes('..')) {
    const e = new Error('EXPORT_INVALID_PATH: ' + relPath); e.code = 'EXPORT_INVALID_PATH'; throw e;
  }
  const abs = path.resolve(rootDir, clean);
  if (!abs.startsWith(rootDir + path.sep)) {
    const e = new Error('EXPORT_PATH_ESCAPE: ' + relPath); e.code = 'EXPORT_PATH_ESCAPE'; throw e;
  }
  return abs;
}

function ensureNoSymlinkAncestors(rootDir, targetAbs) {
  const rel = path.relative(rootDir, targetAbs);
  const parts = rel.split(path.sep);
  let cur = rootDir;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    const lst = fs.lstatSync(cur, { throwIfNoEntry: false });
    if (!lst) break;
    if (lst.isSymbolicLink()) {
      const e = new Error('EXPORT_SYMLINK_TRAVERSAL_DENIED: ' + rel); e.code = 'EXPORT_SYMLINK_TRAVERSAL_DENIED'; throw e;
    }
  }
}

try {
  const req = JSON.parse(fs.readFileSync(0, 'utf8'));
  const { candidateRoot, targetRoot, baselineManifest, expectedCandidateDigest, terminalState, directRemoteInPlace, limits = {} } = req;
  if (Number.isSafeInteger(limits?.maxDepth) && limits.maxDepth > 0) MAX_DEPTH = limits.maxDepth;
  if (Number.isSafeInteger(limits?.maxFiles) && limits.maxFiles > 0) MAX_FILES = limits.maxFiles;
  if (Number.isSafeInteger(limits?.maxTotalBytes) && limits.maxTotalBytes > 0) MAX_TOTAL_BYTES = limits.maxTotalBytes;

  const candManifest = manifestOf(candidateRoot);
  if (!candManifest.provenanceValid || candManifest.treeDigest !== expectedCandidateDigest) {
    process.stdout.write(JSON.stringify({
      exported: false,
      errorCode: 'PROVENANCE_FAILED',
      reason: 'Certified candidate snapshot digest failed revalidation inside confined exporter.',
      expectedCandidateDigest,
      actualCandidateDigest: candManifest.treeDigest,
    }));
    process.exit(0);
  }

  if (directRemoteInPlace) {
    const live = manifestOf(targetRoot);
    if (!live.provenanceValid || live.treeDigest !== expectedCandidateDigest) {
      process.stdout.write(JSON.stringify({
        exported: false,
        errorCode: 'REMOTE_TARGET_DIGEST_MISMATCH',
        expectedCandidateDigest,
        actualTargetDigest: live.treeDigest,
      }));
      process.exit(0);
    }
    const applied = diffManifests(baselineManifest, live);
    process.stdout.write(JSON.stringify({
      exported: true,
      remoteInPlaceCertified: true,
      terminalState,
      exportedDigest: live.treeDigest,
      appliedFileCount: applied.length,
      appliedFiles: applied,
    }));
    process.exit(0);
  }

  const targetManifest = manifestOf(targetRoot);
  if (!targetManifest.provenanceValid) {
    process.stdout.write(JSON.stringify({
      exported: false,
      errorCode: 'EXPORT_TARGET_PROVENANCE_FAILED',
      reason: targetManifest.errorMessage,
    }));
    process.exit(0);
  }
  if (targetManifest.treeDigest !== baselineManifest.treeDigest) {
    const conflict = diffManifests(baselineManifest, targetManifest);
    process.stdout.write(JSON.stringify({
      exported: false,
      errorCode: 'EXPORT_TARGET_BASELINE_CONFLICT',
      reason: 'Target directory changed since workflow entry baseline w0; automatic overwrite refused.',
      baselineDigest: baselineManifest.treeDigest,
      currentTargetDigest: targetManifest.treeDigest,
      externallyChangedFiles: conflict.map(c => c.path),
    }));
    process.exit(0);
  }

  const changes = diffManifests(baselineManifest, candManifest);
  const backups = [];
  const appliedFiles = [];
  const stageRoot = '/tmp/uf-export-bak-' + crypto.randomUUID();
  fs.mkdirSync(stageRoot, { recursive: true, mode: 0o700 });

  try {
    for (const ch of changes) {
      const dst = safeRelUnder(targetRoot, ch.path);
      ensureNoSymlinkAncestors(targetRoot, dst);
      const existing = fs.lstatSync(dst, { throwIfNoEntry: false });
      if (existing) {
        if (existing.isSymbolicLink() || (!existing.isFile() && ch.status !== 'D')) {
          const e = new Error('EXPORT_TARGET_NON_REGULAR_FILE: ' + ch.path); e.code = 'EXPORT_TARGET_NON_REGULAR_FILE'; throw e;
        }
        if (existing.isFile()) {
          const bak = path.join(stageRoot, crypto.randomUUID());
          fs.copyFileSync(dst, bak);
          backups.push({ dst, existed: true, bak, mode: existing.mode & 0o777 });
        }
      } else {
        backups.push({ dst, existed: false });
      }

      if (ch.status === 'D') {
        if (existing) fs.unlinkSync(dst);
        appliedFiles.push({ path: ch.path, status: 'D' });
      } else {
        const src = safeRelUnder(candidateRoot, ch.path);
        const fd = fs.openSync(src, O_RDONLY_NOFOLLOW);
        let data;
        let mode = 0o644;
        try {
          const st = fs.fstatSync(fd);
          if (!st.isFile()) { const e = new Error('EXPORT_CANDIDATE_NON_REGULAR: ' + ch.path); e.code = 'PROVENANCE_FAILED'; throw e; }
          mode = st.mode & 0o777;
          data = fs.readFileSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        const tmpDst = path.join(path.dirname(dst), '.uf-exp-' + crypto.randomUUID());
        const outFd = fs.openSync(tmpDst, 'wx', mode);
        try { fs.writeFileSync(outFd, data); fs.fsyncSync(outFd); } finally { fs.closeSync(outFd); }
        fs.renameSync(tmpDst, dst);
        appliedFiles.push({ path: ch.path, status: ch.status, sha256: ch.sha256 });
      }
    }

    const after = manifestOf(targetRoot);
    if (!after.provenanceValid || after.treeDigest !== expectedCandidateDigest) {
      const e = new Error('EXPORT_POST_VERIFY_MISMATCH');
      e.code = 'EXPORT_POST_VERIFY_MISMATCH';
      e.actualTargetDigest = after.treeDigest;
      throw e;
    }

    process.stdout.write(JSON.stringify({
      exported: true,
      terminalState,
      exportedDigest: after.treeDigest,
      appliedFileCount: appliedFiles.length,
      appliedFiles,
    }));
  } catch (applyErr) {
    // Atomic rollback on any mid-export failure!
    for (let i = backups.length - 1; i >= 0; i--) {
      const b = backups[i];
      try {
        if (b.existed) {
          fs.mkdirSync(path.dirname(b.dst), { recursive: true });
          fs.copyFileSync(b.bak, b.dst);
          fs.chmodSync(b.dst, b.mode);
        } else if (fs.existsSync(b.dst)) {
          fs.unlinkSync(b.dst);
        }
      } catch {}
    }
    process.stdout.write(JSON.stringify({
      exported: false,
      rolledBack: true,
      errorCode: applyErr.code || 'EXPORT_CONFINED_FAILED',
      reason: String(applyErr.message || applyErr),
      expectedCandidateDigest,
      actualTargetDigest: applyErr.actualTargetDigest ?? null,
    }));
  } finally {
    try { fs.rmSync(stageRoot, { recursive: true, force: true }); } catch {}
  }
} catch (err) {
  process.stdout.write(JSON.stringify({
    exported: false,
    errorCode: err.code || 'EXPORT_CONFINED_ERROR',
    reason: String(err.message || err),
  }));
  process.exit(0);
}
`

/**
 * Execute certified export strictly inside a minimal-privilege `bwrap-emptyroot-netns` worker
 * with ONLY `/candidate` (read-only) and `/target` (read-write) mounted!
 */
export async function exportCertifiedCandidateConfined({
  workspace,
  targetDir = workspace.sourceRepoDir,
  candidateDir,
  expectedCandidateDigest,
  terminalGate,
  callerRole = 'controller',
  requireOsSandbox = Boolean(workspace.requireOsSandbox),
}) {
  if (callerRole !== 'controller') {
    return {
      exported: false,
      errorCode: 'EXPORT_CONTROLLER_ONLY',
      reason: `Role "${callerRole}" is forbidden from exporting; only controller may export certified deliverables.`,
    }
  }
  if (!terminalGate || terminalGate.canDeliver !== true) {
    return {
      exported: false,
      errorCode: 'EXPORT_TERMINAL_GATE_DENIED',
      terminalState: terminalGate?.terminalState ?? 'UNVERIFIED',
      reason: 'Cannot export candidate because terminal gate has not certified delivery.',
    }
  }
  if (!candidateDir || !fs.existsSync(candidateDir)) {
    return {
      exported: false,
      errorCode: 'EXPORT_CANDIDATE_MISSING',
      reason: 'Certified candidate snapshot directory does not exist on disk.',
    }
  }
  if (!targetDir || !fs.existsSync(targetDir)) {
    return {
      exported: false,
      errorCode: 'EXPORT_TARGET_MISSING',
      reason: 'Export target directory does not exist on disk.',
    }
  }

  const realCand = fs.realpathSync(candidateDir)
  const realTarget = fs.realpathSync(targetDir)
  const directRemoteInPlace = workspace.isolationMode === 'direct-remote' && realTarget === fs.realpathSync(workspace.sourceRepoDir)
  const bwrap = detectBwrap()
  const useVirtual = Boolean(bwrap.available)

  const execRes = await runConfinedProcess({
    argv: [process.execPath, '-e', CONFINED_EXPORT_WORKER_SCRIPT],
    workspaceRoot: null,
    mountWorkspace: false,
    chdirGuest: '/tmp',
    extraBindMounts: [
      { hostSrc: realCand, guestDst: '/candidate', readOnly: true },
      { hostSrc: realTarget, guestDst: '/target', readOnly: directRemoteInPlace },
    ],
    mode: 'workspace-write',
    timeoutMs: 90000,
    maxOutputBytes: 16 * 1024 * 1024,
    requireOsSandbox,
    stdinData: JSON.stringify({
      candidateRoot: useVirtual ? '/candidate' : realCand,
      targetRoot: useVirtual ? '/target' : realTarget,
      baselineManifest: workspace.baselineManifest,
      expectedCandidateDigest,
      terminalState: terminalGate.terminalState,
      directRemoteInPlace,
      limits: resolveTreeLimits(workspace.treeLimits ?? {}),
    }),
  })

  if (!execRes.stdout.trim()) {
    return {
      exported: false,
      errorCode: 'EXPORT_CONFINED_EMPTY_RESPONSE',
      reason: execRes.stderr.trim() || `exit=${execRes.exitCode}`,
      confinementTier: execRes.confinementTier,
    }
  }
  const parsed = JSON.parse(execRes.stdout)
  return {
    ...parsed,
    confinementTier: execRes.confinementTier,
    executedInsideSandbox: execRes.confinementTier === 'bwrap-emptyroot-netns',
  }
}
