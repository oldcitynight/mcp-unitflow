// SPDX-License-Identifier: GPL-3.0-only
// F2 / F3 / F9 / MP-03 / MP-04: Isolated Immutable Snapshot Probe & Test Runner.
// NEVER executes probes against the live working directory!
// Materializes a fresh immutable snapshot copy of the target candidate, verifies
// its SHA-256 tree digest before AND after execution, runs inside OS confinement
// (`read-only` mount on the snapshot copy), and produces a server-signed structured receipt.

import fs from 'node:fs'
import path from 'node:path'
import { randomUUID, createHash } from 'node:crypto'
import { runConfinedProcess } from './os-confinement.mjs'
import { computeFullTreeManifest } from './snapshot.mjs'
import { materializeTreeWithStrategy } from './cow-materializer.mjs'
import { classifyProbeProvenance } from '../evidence/provenance.mjs'

export async function runIsolatedProbe({
  workspace,
  candidateDir = null, // defaults to cloning current workDir into a private immutable probe copy
  command = null,
  probeScript = null,
  interpreter = 'node', // 'node' | 'python3' | 'bash'
  targetPaths = [],
  timeoutMs = 30000,
  isIndependentAuditor = false,
  signal = null,
}) {
  const probeId = `probe_${randomUUID().slice(0, 12)}`
  const probeRoot = path.join(workspace.probesDir, probeId)
  const snapshotCopyDir = path.join(probeRoot, 'immutable_snapshot')
  fs.mkdirSync(probeRoot, { recursive: true, mode: 0o700 })

  // Capture source candidate inside read barrier so copying is race-free
  let beforeManifest
  let snapshotGeneration
  let diffManifest
  const readToken = await workspace.barrier.acquireRead()
  try {
    snapshotGeneration = readToken.generation
    const srcDir = candidateDir ?? workspace.workDir
    materializeTreeWithStrategy(srcDir, snapshotCopyDir, {
      strategy: 'auto',
      maxDepth: workspace.treeLimits?.maxDepth,
      cowProbe: workspace.cowProbe,
    })
    beforeManifest = await workspace.currentManifestAsync(snapshotCopyDir)
    diffManifest = await workspace.currentDiffAsync()
  } finally {
    readToken.release()
  }

  if (!beforeManifest.provenanceValid) {
    fs.rmSync(probeRoot, { recursive: true, force: true })
    return {
      ok: false,
      probeId,
      provenanceValid: false,
      errorCode: 'PROVENANCE_FAILED',
      reason: beforeManifest.errorMessage,
    }
  }

  const resolveWinPython = () => {
    const rawPath = Object.entries(process.env).find(([k]) => k.toLowerCase() === 'path')?.[1] || ''
    for (const dir of String(rawPath).split(path.delimiter).filter(Boolean)) {
      if (dir.toLowerCase().includes('windowsapps')) continue
      for (const exe of ['python3.exe', 'python.exe']) {
        const candidate = path.join(dir, exe)
        if (fs.existsSync(candidate)) return candidate
      }
    }
    return 'python'
  }
  const useContainerOrBwrap = Boolean(workspace.dockerImage && String(workspace.dockerImage).trim()) || Boolean(workspace.bwrapInfo?.available)
  let argv
  let extraEnv = {
    UNITFLOW_PROBE_ID: probeId,
    UNITFLOW_SNAPSHOT_DIGEST: beforeManifest.treeDigest,
  }
  try {
    if (probeScript && String(probeScript).trim()) {
      // Execute inline inside cwd=snapshotCopyDir so relative imports resolve naturally
      // against the immutable snapshot without writing ANY script file into the snapshot tree!
      if (interpreter === 'python3') {
        const pyBin = (!useContainerOrBwrap && process.platform === 'win32') ? resolveWinPython() : 'python3'
        argv = [pyBin, '-c', String(probeScript)]
      } else if (interpreter === 'bash') {
        argv = useContainerOrBwrap
          ? ['/bin/bash', '-c', String(probeScript)]
          : (process.platform === 'win32'
              ? [process.env.ComSpec || 'cmd.exe', '/d', '/s', '/c', String(probeScript)]
              : ['/bin/bash', '-c', String(probeScript)])
      } else {
        argv = [workspace.dockerImage ? 'node' : process.execPath, '--input-type=module', '-e', String(probeScript)]
      }
    } else if (command && String(command).trim()) {
      argv = useContainerOrBwrap
        ? ['/bin/bash', workspace.dockerImage ? '-c' : '-lc', String(command)]
        : (process.platform === 'win32'
            ? [process.env.ComSpec || 'cmd.exe', '/d', '/s', '/c', String(command)]
            : ['/bin/bash', '-c', String(command)])
    } else {
      throw Object.assign(new Error('PROBE_COMMAND_OR_SCRIPT_REQUIRED'), { code: 'PROBE_COMMAND_OR_SCRIPT_REQUIRED' })
    }

    // Run strictly under `mode: 'read-only'` mounted on `snapshotCopyDir`!
    // Even if a malicious probe attempts to overwrite files in the snapshot, OS confinement rejects it!
    const execRes = await runConfinedProcess({
      argv,
      workspaceRoot: snapshotCopyDir,
      controlPlaneDir: workspace.controlDir,
      roMountMappings: typeof workspace.getRoMountMappings === 'function' ? workspace.getRoMountMappings(snapshotCopyDir) : [],
      roToolchainPaths: workspace.roToolchainPaths ?? [],
      mode: 'read-only',
      timeoutMs,
      signal,
      requireOsSandbox: workspace.requireOsSandbox,
      dockerImage: workspace.dockerImage ?? null,
      envOverrides: extraEnv,
    })

    const afterManifest = await workspace.currentManifestAsync(snapshotCopyDir)
    const snapshotUntouched = afterManifest.provenanceValid && afterManifest.treeDigest === beforeManifest.treeDigest

    if (!snapshotUntouched) {
      return {
        ok: false,
        probeId,
        provenanceValid: false,
        errorCode: 'PROBE_MUTATED_IMMUTABLE_SNAPSHOT',
        candidateDigest: beforeManifest.treeDigest,
        afterDigest: afterManifest.treeDigest,
        snapshotGeneration,
        ...execRes,
      }
    }

    const classification = classifyProbeProvenance({
      probeScript: probeScript ?? '',
      command: command ?? '',
      targetPaths,
      baselineManifest: workspace.baselineManifest,
      diffManifest,
      workspaceDir: snapshotCopyDir,
      exitCode: execRes.exitCode,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
      isIndependentAuditor,
    })

    const receiptPayload = {
      probeId,
      verifiedByServer: true,
      snapshotUntouched: true,
      isolatedSnapshot: true,
      candidateDigest: beforeManifest.treeDigest,
      baselineDigest: workspace.baselineManifest.treeDigest,
      snapshotGeneration,
      confinementTier: execRes.confinementTier,
      command: command ?? `${interpreter} <inline-probe>`,
      exitCode: execRes.exitCode,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
      durationMs: execRes.durationMs,
      classification,
    }
    const receiptSha256 = createHash('sha256').update(JSON.stringify(receiptPayload)).digest('hex')

    return {
      ok: execRes.exitCode === 0,
      provenanceValid: true,
      ...receiptPayload,
      receiptSha256,
      structuredVerification: {
        verifiedByServer: true,
        kind: classification.kind,
        provenance: classification.tier,
        anchored: classification.anchored,
        ...(classification.runner ? { runner: classification.runner } : {}),
        ...(classification.ephemeralTmpScript ? { ephemeralTmpScript: true } : {}),
        exitCode: execRes.exitCode,
        passed: classification.passed,
        targetPaths: classification.targetPaths ?? classification.referencedRepoFiles ?? [],
        candidateDigest: beforeManifest.treeDigest,
        snapshotGeneration,
        receiptSha256,
      },
    }
  } finally {
    try { fs.rmSync(probeRoot, { recursive: true, force: true }) } catch {}
  }
}
