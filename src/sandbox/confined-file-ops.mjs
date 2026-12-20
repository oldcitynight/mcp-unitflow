// SPDX-License-Identifier: GPL-3.0-only
// Post-Compromise TCB Reduction (S-P0-2): In-Sandbox Confined File & Manifest Operations Helper.
// Runs `read`, `grep`, `glob`, `write`, `edit`, `apply_patch_ops`, `manifest`, and `diff_preview`
// strictly INSIDE the empty-root `/workspace` bwrap child process so the host Node server NEVER
// directly traverses, hashes, opens, or writes agent-mutated files in the host mount namespace!

import { runConfinedProcess, VIRTUAL_WORKSPACE_ROOT } from './os-confinement.mjs'
import { resolveTreeLimits } from './snapshot.mjs'

const CONFINED_FS_WORKER_SCRIPT = `
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = process.cwd();
const IGNORED = new Set(['.git', 'node_modules', '__pycache__', '.unitflow-control', '.venv', '.pytest_cache', '.cache']);
const SENSITIVE_RE = /(?:^|\\/)(?:\\.git|\\.dsh|\\.agents|\\.env.*|credentials\\.json|auth\\.json|tokens?\\.json|[^/]+\\.(?:key|pem|p12))$/i;
const CHUNK_BYTES = 64 * 1024;
let MAX_DEPTH = 48;
let MAX_FILES = 100000;
let MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024;
const O_RDONLY_NOFOLLOW = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

function normRel(p) {
  const c = String(p ?? '').replaceAll('\\\\', '/').replace(/^\\/+/, '').replace(/\\/+/g, '/');
  if (!c || c === '.' || c.split('/').includes('..')) {
    const e = new Error('INVALID_WORKSPACE_PATH: ' + p); e.code = 'INVALID_WORKSPACE_PATH'; throw e;
  }
  if (SENSITIVE_RE.test(c)) {
    const e = new Error('PRIVATE_PATH_DENIED: ' + c); e.code = 'PRIVATE_PATH_DENIED'; throw e;
  }
  const abs = path.resolve(ROOT, c);
  if (!abs.startsWith(ROOT + path.sep) && abs !== ROOT) {
    const e = new Error('PATH_ESCAPE_DENIED: ' + p); e.code = 'PATH_ESCAPE_DENIED'; throw e;
  }
  return { rel: c, abs };
}

function checkAllowed(rel, allowedPaths) {
  if (Array.isArray(allowedPaths) && allowedPaths.length > 0) {
    if (!allowedPaths.some(p => rel === p || rel.startsWith(p.replace(/\\/+$/, '') + '/'))) {
      const e = new Error('WRITE_OUTSIDE_UNIT_SCOPE: ' + rel); e.code = 'WRITE_OUTSIDE_UNIT_SCOPE'; throw e;
    }
  }
}

function readRegularUtf8Bounded(abs, maxBytes = 8 * 1024 * 1024) {
  const fd = fs.openSync(abs, O_RDONLY_NOFOLLOW);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      const e = new Error('NOT_A_REGULAR_FILE: ' + abs); e.code = 'NOT_A_REGULAR_FILE'; throw e;
    }
    const toRead = Math.min(st.size, maxBytes);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs.readSync(fd, buf, offset, toRead - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    return { text: buf.subarray(0, offset).toString('utf8'), bytes: st.size, truncated: st.size > maxBytes };
  } finally {
    fs.closeSync(fd);
  }
}

function streamHashFile(abs) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(abs, O_RDONLY_NOFOLLOW);
  let totalBytes = 0;
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      const e = new Error('NOT_A_REGULAR_FILE: ' + abs); e.code = 'PROVENANCE_FAILED'; throw e;
    }
    if (st.nlink > 1) {
      const e = new Error('DIRECTORY_HARDLINK_DENIED: ' + abs); e.code = 'PROVENANCE_FAILED'; throw e;
    }
    const buf = Buffer.allocUnsafe(CHUNK_BYTES);
    while (true) {
      const n = fs.readSync(fd, buf, 0, CHUNK_BYTES, null);
      if (n <= 0) break;
      hash.update(n === CHUNK_BYTES ? buf : buf.subarray(0, n));
      totalBytes += n;
    }
    return { sha256: hash.digest('hex'), bytes: totalBytes, mode: st.mode & 0o777 };
  } finally {
    fs.closeSync(fd);
  }
}

function atomicWrite(abs, content) {
  const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
  if (lst && lst.isSymbolicLink()) {
    const e = new Error('SYMLINK_WRITE_DENIED: ' + abs); e.code = 'SYMLINK_WRITE_DENIED'; throw e;
  }
  const dir = path.dirname(abs);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, '.uf-tmp-' + crypto.randomUUID());
  const buf = Buffer.from(String(content), 'utf8');
  const fd = fs.openSync(tmp, 'wx', (lst && lst.isFile()) ? (lst.mode & 0o777) : 0o644);
  try { fs.writeFileSync(fd, buf); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, abs);
  return { bytes: buf.byteLength, sha256: crypto.createHash('sha256').update(buf).digest('hex') };
}

function walkFiles(baseRel = '', depth = 0, out = []) {
  if (depth > MAX_DEPTH || out.length >= MAX_FILES) return out;
  const absDir = baseRel ? path.join(ROOT, baseRel) : ROOT;
  if (!fs.existsSync(absDir)) return out;
  for (const ent of fs.readdirSync(absDir, { withFileTypes: true }).sort((a,b) => a.name < b.name ? -1 : 1)) {
    if (out.length >= MAX_FILES) break;
    if (ent.isDirectory() && IGNORED.has(ent.name)) continue;
    const rel = baseRel ? baseRel + '/' + ent.name : ent.name;
    const abs = path.join(absDir, ent.name);
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink()) continue;
    if (lst.isDirectory()) walkFiles(rel, depth + 1, out);
    else if (lst.isFile() && !SENSITIVE_RE.test(rel)) out.push(rel);
  }
  return out;
}

function computeManifest(extraIgnoreDirs = []) {
  const ignore = new Set(IGNORED);
  for (const d of extraIgnoreDirs || []) ignore.add(String(d));
  const files = [];
  let totalBytes = 0;

  function walk(relDir, depth) {
    if (depth > MAX_DEPTH) {
      const e = new Error('DIRECTORY_DEPTH_EXCEEDED: ' + relDir); e.code = 'PROVENANCE_FAILED'; throw e;
    }
    const absDir = relDir ? path.join(ROOT, relDir) : ROOT;
    const entries = fs.readdirSync(absDir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      if (ent.isDirectory() && ignore.has(ent.name)) continue;
      const relPath = relDir ? relDir + '/' + ent.name : ent.name;
      const absPath = path.join(absDir, ent.name);
      const lst = fs.lstatSync(absPath);
      if (lst.isSymbolicLink()) {
        const target = fs.readlinkSync(absPath);
        const resolved = path.resolve(path.dirname(absPath), target);
        if (!resolved.startsWith(ROOT + path.sep) && resolved !== ROOT) {
          const e = new Error('SYMLINK_ESCAPE_DENIED: ' + relPath); e.code = 'PROVENANCE_FAILED'; throw e;
        }
        if (files.length >= MAX_FILES) {
          const e = new Error('TREE_FILE_LIMIT_EXCEEDED: ' + MAX_FILES); e.code = 'PROVENANCE_FAILED'; throw e;
        }
        files.push({
          path: relPath,
          kind: 'symlink',
          target,
          sha256: crypto.createHash('sha256').update('symlink:' + target).digest('hex'),
          bytes: Buffer.byteLength(target),
        });
        continue;
      }
      if (lst.isDirectory()) {
        walk(relPath, depth + 1);
        continue;
      }
      if (lst.isFile()) {
        if (files.length >= MAX_FILES) {
          const e = new Error('TREE_FILE_LIMIT_EXCEEDED: ' + MAX_FILES); e.code = 'PROVENANCE_FAILED'; throw e;
        }
        const info = streamHashFile(absPath);
        totalBytes += info.bytes;
        if (totalBytes > MAX_TOTAL_BYTES) {
          const e = new Error('TREE_BYTE_LIMIT_EXCEEDED: ' + MAX_TOTAL_BYTES); e.code = 'PROVENANCE_FAILED'; throw e;
        }
        files.push({
          path: relPath,
          kind: 'file',
          sha256: info.sha256,
          bytes: info.bytes,
          mode: info.mode,
        });
        continue;
      }
      const e = new Error('SPECIAL_FILE_DENIED: ' + relPath); e.code = 'PROVENANCE_FAILED'; throw e;
    }
  }

  try {
    walk('', 0);
  } catch (err) {
    return {
      ok: false,
      provenanceValid: false,
      errorCode: err.code || 'PROVENANCE_FAILED',
      errorMessage: String(err.message || err),
      treeDigest: null,
      fileCount: 0,
      totalBytes: 0,
      files: [],
    };
  }

  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const treeHash = crypto.createHash('sha256');
  for (const f of files) {
    treeHash.update(f.kind + '\\0' + f.path + '\\0' + f.sha256 + '\\0' + f.bytes + '\\n');
  }
  return {
    ok: true,
    provenanceValid: true,
    treeDigest: treeHash.digest('hex'),
    fileCount: files.length,
    totalBytes,
    files,
  };
}

try {
  const req = JSON.parse(fs.readFileSync(0, 'utf8'));
  const { op, args = {}, limits = {} } = req;
  if (Number.isSafeInteger(limits?.maxDepth) && limits.maxDepth > 0) MAX_DEPTH = limits.maxDepth;
  if (Number.isSafeInteger(limits?.maxFiles) && limits.maxFiles > 0) MAX_FILES = limits.maxFiles;
  if (Number.isSafeInteger(limits?.maxTotalBytes) && limits.maxTotalBytes > 0) MAX_TOTAL_BYTES = limits.maxTotalBytes;
  if (op === 'manifest') {
    process.stdout.write(JSON.stringify(computeManifest(args.extraIgnoreDirs)));
  } else if (op === 'diff_preview') {
    const reqPaths = Array.isArray(args.paths) ? args.paths.slice(0, 50) : [];
    const maxPreviewChars = Math.min(8000, Math.max(256, Number(args.maxPreviewChars) || 4000));
    const previews = {};
    for (const p of reqPaths) {
      try {
        const { rel, abs } = normRel(p);
        const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
        if (!lst || lst.isSymbolicLink() || !lst.isFile()) {
          previews[rel] = { exists: false, bytes: 0, preview: '' };
          continue;
        }
        const r = readRegularUtf8Bounded(abs, 256 * 1024);
        previews[rel] = { exists: true, bytes: r.bytes, preview: r.text.slice(0, maxPreviewChars) };
      } catch (err) {
        previews[String(p)] = { exists: false, bytes: 0, preview: '', errorCode: err.code || 'PREVIEW_DENIED' };
      }
    }
    process.stdout.write(JSON.stringify({ ok: true, previews }));
  } else if (op === 'read') {
    const { rel, abs } = normRel(args.filePath);
    const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
    if (!lst || lst.isSymbolicLink() || !lst.isFile()) {
      process.stdout.write(JSON.stringify({ ok: false, errorCode: 'ENOENT', error: 'File not found: ' + rel }));
      process.exit(0);
    }
    const raw = readRegularUtf8Bounded(abs).text;
    const lines = raw.split('\\n');
    const start = Math.max(0, (Number(args.offset) || 1) - 1);
    const take = Math.max(1, Math.min(2000, Number(args.limit) || 400));
    process.stdout.write(JSON.stringify({ ok: true, path: rel, totalLines: lines.length, offset: start + 1, content: lines.slice(start, start + take).join('\\n') }));
  } else if (op === 'grep') {
    const re = new RegExp(args.pattern);
    const sub = String(args.subPath ?? '').replace(/^\\/+/, '');
    const max = Number(args.maxResults) || 100;
    const matches = [];
    for (const rel of walkFiles()) {
      if (sub && !rel.startsWith(sub)) continue;
      let text; try { text = readRegularUtf8Bounded(path.join(ROOT, rel), 2 * 1024 * 1024).text; } catch { continue; }
      const lines = text.split('\\n');
      for (let i = 0; i < lines.length; i++) {
        if (re.test(lines[i])) {
          matches.push({ path: rel, line: i + 1, text: lines[i].slice(0, 240) });
          if (matches.length >= max) break;
        }
      }
      if (matches.length >= max) break;
    }
    process.stdout.write(JSON.stringify({ ok: true, count: matches.length, matches }));
  } else if (op === 'glob') {
    const max = Number(args.maxResults) || 500;
    const src = String(args.pattern ?? '*');
    let rx = '^';
    for (let i = 0; i < src.length; i++) {
      if (src[i] === '*' && src[i + 1] === '*') {
        if (src[i + 2] === '/') { rx += '(?:.*/)?'; i += 2; }
        else { rx += '.*'; i += 1; }
      } else if (src[i] === '*') {
        rx += '[^/]*';
      } else if (src[i] === '?') {
        rx += '[^/]';
      } else {
        rx += src[i].replace(/[.+^$(){}|[\\]\\\\]/g, '\\\\$&');
      }
    }
    const re = new RegExp(rx + '$');
    const files = walkFiles().filter(p => re.test(p)).slice(0, max);
    process.stdout.write(JSON.stringify({ ok: true, count: files.length, files }));
  } else if (op === 'write') {
    const { rel, abs } = normRel(args.filePath);
    checkAllowed(rel, args.allowedPaths);
    const w = atomicWrite(abs, args.content);
    process.stdout.write(JSON.stringify({ ok: true, path: rel, ...w }));
  } else if (op === 'edit') {
    const { rel, abs } = normRel(args.filePath);
    checkAllowed(rel, args.allowedPaths);
    const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
    if (!lst || lst.isSymbolicLink() || !lst.isFile()) {
      process.stdout.write(JSON.stringify({ ok: false, errorCode: 'ENOENT', error: 'File not found: ' + rel }));
      process.exit(0);
    }
    const orig = readRegularUtf8Bounded(abs).text;
    const parts = orig.split(args.oldString);
    const cnt = parts.length - 1;
    if (cnt === 0) { process.stdout.write(JSON.stringify({ ok: false, errorCode: 'EDIT_OLD_STRING_NOT_FOUND', error: 'oldString not found' })); process.exit(0); }
    if (cnt > 1 && !args.replaceAll) { process.stdout.write(JSON.stringify({ ok: false, errorCode: 'EDIT_OLD_STRING_NOT_UNIQUE', error: 'oldString not unique' })); process.exit(0); }
    const next = args.replaceAll ? parts.join(args.newString) : parts[0] + args.newString + parts.slice(1).join(args.oldString);
    const w = atomicWrite(abs, next);
    process.stdout.write(JSON.stringify({ ok: true, path: rel, replacements: args.replaceAll ? cnt : 1, ...w }));
  } else if (op === 'apply_patch_ops') {
    const staged = [];
    for (const p of args.ops) {
      const { rel, abs } = normRel(p.filePath);
      checkAllowed(rel, args.allowedPaths);
      if (p.kind === 'add') staged.push({ kind: 'write', rel, abs, content: p.content });
      else if (p.kind === 'delete') {
        const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
        if (!lst || lst.isSymbolicLink() || !lst.isFile()) { const e = new Error('PATCH_DELETE_MISSING: ' + rel); e.code = 'PATCH_DELETE_MISSING'; throw e; }
        staged.push({ kind: 'delete', rel, abs });
      } else if (p.kind === 'update') {
        const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
        if (!lst || lst.isSymbolicLink() || !lst.isFile()) { const e = new Error('PATCH_TARGET_MISSING: ' + rel); e.code = 'PATCH_TARGET_MISSING'; throw e; }
        let cur = readRegularUtf8Bounded(abs).text;
        for (const h of p.hunks) {
          if (!cur.includes(h.oldText)) { const e = new Error('PATCH_HUNK_NOT_FOUND: ' + rel); e.code = 'PATCH_HUNK_NOT_FOUND'; throw e; }
          cur = cur.replace(h.oldText, h.newText);
        }
        staged.push({ kind: 'write', rel, abs, content: cur });
      }
    }
    const applied = [];
    for (const s of staged) {
      if (s.kind === 'delete') { fs.unlinkSync(s.abs); applied.push({ path: s.rel, action: 'delete' }); }
      else { const w = atomicWrite(s.abs, s.content); applied.push({ path: s.rel, action: 'write', ...w }); }
    }
    process.stdout.write(JSON.stringify({ ok: true, applied }));
  } else {
    const e = new Error('UNKNOWN_CONFINED_FS_OP: ' + op); e.code = 'UNKNOWN_CONFINED_FS_OP'; throw e;
  }
} catch (err) {
  process.stdout.write(JSON.stringify({ ok: false, errorCode: err.code || 'CONFINED_FS_ERROR', error: String(err.message || err) }));
  process.exit(0);
}
`

export async function runConfinedFileOp({
  workspaceRoot,
  op,
  args = {},
  limits = null,
  mode = 'read-only',
  requireOsSandbox = false,
  timeoutMs = op === 'manifest' ? 60000 : 15000,
  maxOutputBytes = undefined,
}) {
  const resolvedLimits = resolveTreeLimits(limits ?? {})
  // Scale manifest output cap dynamically with configured maxTreeFiles (512 B/file headroom up to 256 MiB)
  const effectiveMaxOutputBytes = maxOutputBytes ?? (
    op === 'manifest'
      ? Math.max(32 * 1024 * 1024, Math.min(256 * 1024 * 1024, resolvedLimits.maxFiles * 512))
      : 512 * 1024
  )
  const execRes = await runConfinedProcess({
    argv: [process.execPath, '-e', CONFINED_FS_WORKER_SCRIPT],
    workspaceRoot,
    mode,
    timeoutMs,
    maxOutputBytes: effectiveMaxOutputBytes,
    requireOsSandbox,
    stdinData: JSON.stringify({ op, args, limits: resolvedLimits }),
  })
  if (execRes.truncated) {
    return {
      ok: false,
      provenanceValid: false,
      errorCode: op === 'manifest' ? 'MANIFEST_OUTPUT_TRUNCATED' : 'CONFINED_FS_OUTPUT_TRUNCATED',
      error: `Confined file op "${op}" output exceeded maxOutputBytes (${effectiveMaxOutputBytes}).`,
      confinementTier: execRes.confinementTier,
    }
  }
  if (!execRes.stdout.trim()) {
    return {
      ok: false,
      provenanceValid: false,
      errorCode: 'CONFINED_FS_EMPTY_RESPONSE',
      error: execRes.stderr.trim() || `exit=${execRes.exitCode}`,
      confinementTier: execRes.confinementTier,
    }
  }
  let parsed
  try {
    parsed = JSON.parse(execRes.stdout)
  } catch (err) {
    return {
      ok: false,
      provenanceValid: false,
      errorCode: 'CONFINED_FS_INVALID_RESPONSE',
      error: `Invalid JSON response from confined op "${op}": ${String(err?.message ?? err)}`,
      confinementTier: execRes.confinementTier,
    }
  }
  return {
    ...parsed,
    confinementTier: execRes.confinementTier,
    executedInsideSandbox: execRes.confinementTier === 'bwrap-emptyroot-netns',
    virtualWorkspaceRoot: execRes.virtualWorkspaceRoot ?? VIRTUAL_WORKSPACE_ROOT,
  }
}
