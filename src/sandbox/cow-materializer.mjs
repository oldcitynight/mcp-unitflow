// SPDX-License-Identifier: GPL-3.0-only
// Cross-Platform Workspace Materialization Engine (Linux / macOS / Windows).
// Supports:
//   - Linux:   Btrfs/XFS/bcachefs FICLONE reflink CoW, optional fuse-overlayfs detection, fallback precopy
//   - macOS:   APFS clonefile CoW (COPYFILE_FICLONE_FORCE), fallback precopy
//   - Windows: ReFS Dev Drive block-clone probe (FSCTL_DUPLICATE_EXTENTS_TO_FILE / FICLONE_FORCE);
//              standard NTFS cleanly falls back to verified precopy (NEVER unsafe NTFS hardlinks!)
//   - Optional split-host `direct-remote` mode: zero full-tree upfront copy with lazy-on-first-write backups.

import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { IGNORED_DIRS, DEFAULT_MAX_TREE_DEPTH } from './snapshot.mjs'

export const ISOLATION_MODES = Object.freeze({
  AUTO: 'auto',
  PRIVATE_COW: 'private-cow',
  PRIVATE_PRECOPY: 'private-precopy',
  PRIVATE_AUTHORITATIVE: 'private-authoritative', // alias -> auto (prefers CoW, falls back to precopy)
  DIRECT_REMOTE: 'direct-remote',
  SHARED_COMPAT: 'shared-compat',
})

/**
 * Probe OS & filesystem CoW capabilities between `srcDir` and `dstParentDir`.
 * Performs a real, zero-risk micro-probe file clone using `COPYFILE_FICLONE_FORCE`
 * so we NEVER guess based on OS name alone!
 */
export function probeCowCapabilities(srcDir, dstParentDir, { platform = process.platform } = {}) {
  fs.mkdirSync(dstParentDir, { recursive: true })
  if (srcDir === dstParentDir && !fs.existsSync(srcDir)) fs.mkdirSync(srcDir, { recursive: true })
  const realSrc = fs.realpathSync(srcDir)
  const realDst = fs.realpathSync(dstParentDir)

  const report = {
    platform,
    ficloneSupported: false,
    ficloneTier: null,
    fuseOverlayAvailable: false,
    windowsVolumeFs: null,
    recommendedTier: 'precopy-streaming',
    windowsOptionsExplored: platform === 'win32'
      ? {
          refsBlockClone: 'Supported on Windows 11 ReFS Dev Drive (FSCTL_DUPLICATE_EXTENTS_TO_FILE / FICLONE_FORCE)',
          ntfsHardlink: 'FORBIDDEN (shares inode; editing mutates baseline w0)',
          projFs: 'Viable only with optional Windows feature + native C provider; skipped in pure-Node adapter',
          vhdxDifferencing: 'Requires Hyper-V / Admin elevation; unsuitable for unprivileged CLI',
          fallback: 'precopy-streaming',
        }
      : undefined,
    probeDetail: '',
  }

  // 1. Check Linux fuse-overlayfs availability
  if (platform === 'linux') {
    const which = spawnSync('which', ['fuse-overlayfs'], { encoding: 'utf8', timeout: 2000 })
    report.fuseOverlayAvailable = which.status === 0 && Boolean(which.stdout.trim())
  }

  // 2. On Windows, inspect target volume filesystem (ReFS vs NTFS)
  if (platform === 'win32') {
    const drive = path.parse(realDst).root.replace(/\\+$/, '')
    const fsInfo = spawnSync('fsutil', ['fsinfo', 'volumeinfo', drive], { encoding: 'utf8', timeout: 3000 })
    const out = `${fsInfo.stdout ?? ''}\n${fsInfo.stderr ?? ''}`
    if (/File System Name\s*:\s*ReFS/i.test(out)) report.windowsVolumeFs = 'ReFS'
    else if (/File System Name\s*:\s*NTFS/i.test(out)) report.windowsVolumeFs = 'NTFS'
    else report.windowsVolumeFs = 'UNKNOWN'
  }

  // 3. Real kernel CoW micro-probe via COPYFILE_FICLONE_FORCE (Btrfs/XFS/bcachefs, APFS, ReFS)
  const probeSrc = path.join(realSrc, `.uf-cow-probe-src-${randomUUID().slice(0, 8)}`)
  const probeDst = path.join(realDst, `.uf-cow-probe-dst-${randomUUID().slice(0, 8)}`)
  // Avoid writing inside realSrc if realSrc might be read-only: pick an existing regular file in realSrc if available!
  let existingFile = null
  try {
    const entries = fs.readdirSync(realSrc, { withFileTypes: true })
    for (const e of entries) {
      if (e.isFile()) {
        existingFile = path.join(realSrc, e.name)
        break
      }
    }
  } catch {}

  let createdTempSrc = false
  let testSrc = existingFile
  try {
    if (!testSrc) {
      fs.writeFileSync(probeSrc, 'unitflow-cow-probe\n', 'utf8')
      testSrc = probeSrc
      createdTempSrc = true
    }
    const forceFlag = fs.constants.COPYFILE_FICLONE_FORCE
    if (typeof forceFlag === 'number' && forceFlag > 0) {
      fs.copyFileSync(testSrc, probeDst, forceFlag)
      report.ficloneSupported = true
      report.ficloneTier = platform === 'darwin'
        ? 'darwin-apfs-clonefile'
        : platform === 'win32'
          ? 'win32-refs-blockclone'
          : 'linux-ficlone-reflink'
      report.recommendedTier = report.ficloneTier
      report.probeDetail = `COPYFILE_FICLONE_FORCE succeeded (${report.ficloneTier}).`
    } else {
      report.probeDetail = 'Node runtime does not expose COPYFILE_FICLONE_FORCE.'
    }
  } catch (err) {
    report.ficloneSupported = false
    report.probeDetail = `CoW clone unavailable on this filesystem pair (${err?.code ?? err?.message}); falling back to precopy-streaming.`
  } finally {
    try { fs.rmSync(probeDst, { force: true }) } catch {}
    if (createdTempSrc) {
      try { fs.rmSync(probeSrc, { force: true }) } catch {}
    }
  }

  return report
}

/**
 * Materialize an isolated copy of `srcRoot` into `dstRoot`, using O(1) kernel CoW
 * (`COPYFILE_FICLONE` / `COPYFILE_FICLONE_FORCE`) when supported and cleanly falling back
 * to streaming/physical copy when the filesystem does not support CoW (ext4, tmpfs, NTFS).
 * Strictly preserves hardlink denial & symlink escape denial!
 */
export function materializeTreeWithStrategy(srcRoot, dstRoot, {
  strategy = 'auto', // 'auto' | 'cow' | 'precopy'
  requireCow = false,
  ignoreDirs = IGNORED_DIRS,
  maxDepth = DEFAULT_MAX_TREE_DEPTH,
  cowProbe = null,
} = {}) {
  const realSrc = fs.realpathSync(srcRoot)
  fs.mkdirSync(dstRoot, { recursive: true })
  const probe = cowProbe ?? probeCowCapabilities(realSrc, path.dirname(dstRoot))

  const wantCow = strategy === 'cow' || strategy === 'auto'
  const useFiclone = wantCow && probe.ficloneSupported
  if (requireCow && !useFiclone) {
    throw Object.assign(
      new Error(`COW_UNSUPPORTED_ON_FILESYSTEM: ${probe.probeDetail}`),
      { code: 'COW_UNSUPPORTED_ON_FILESYSTEM', probe },
    )
  }

  let filesCopied = 0
  let filesCowCloned = 0
  let filesPrecopied = 0

  const copyOne = (srcPath, dstPath, mode) => {
    if (useFiclone) {
      try {
        fs.copyFileSync(srcPath, dstPath, fs.constants.COPYFILE_FICLONE_FORCE)
        filesCowCloned++
        filesCopied++
        return
      } catch {
        if (requireCow) {
          throw Object.assign(new Error(`COW_CLONE_FAILED: ${srcPath}`), { code: 'COW_UNSUPPORTED_ON_FILESYSTEM' })
        }
      }
    }
    // Use non-forcing COPYFILE_FICLONE when strategy==='auto' (harmlessly falls back in libuv) or plain copy
    const flags = strategy === 'precopy' ? 0 : (fs.constants.COPYFILE_FICLONE ?? 0)
    fs.copyFileSync(srcPath, dstPath, flags)
    fs.chmodSync(dstPath, mode & 0o777)
    filesPrecopied++
    filesCopied++
  }

  const walk = (relDir, depth = 0) => {
    if (depth > maxDepth) {
      throw Object.assign(new Error(`DIRECTORY_DEPTH_EXCEEDED: ${relDir}`), { code: 'PROVENANCE_FAILED' })
    }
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
        walk(relPath, depth + 1)
      } else if (lst.isFile()) {
        if (lst.nlink > 1) {
          throw Object.assign(new Error(`DIRECTORY_HARDLINK_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
        }
        copyOne(srcPath, dstPath, lst.mode)
      } else {
        throw Object.assign(new Error(`SPECIAL_FILE_DENIED: ${relPath}`), { code: 'PROVENANCE_FAILED' })
      }
    }
  }
  walk('')

  return {
    effectiveTier: filesCowCloned > 0 ? probe.ficloneTier : 'precopy-streaming',
    cowUsed: filesCowCloned > 0,
    filesCopied,
    filesCowCloned,
    filesPrecopied,
    probe,
  }
}
