// SPDX-License-Identifier: GPL-3.0-only
// F3 & F9: Positive Repo-Caller / Fixture Anchoring & Structured Test-Runner Proof.
// - Replaces fragile Mock/Fake/Stub blacklist regexes with positive repository anchoring.
// - Positively verifies whether a probe invokes unmodified repository production modules,
//   unmodified repository callers/fixtures, or unmodified repo tests.
// - Rejects `echo pytest` / metadata-only (`--version`, `--help`, `--collect-only`, `-list`) spoofs.

import fs from 'node:fs'
import path from 'node:path'

const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|spec)\/|(?:^|\/)test_[^/]+\.[a-z0-9]+$|(?:\.|_)(?:test|spec)\.(?:[cm]?[jt]sx?|py|go|rb|rs)$|(?:^|\/)[A-Z][A-Za-z0-9_]*(?:Tests?|Spec)\.[a-z0-9]+$/
const REAL_RUNNER_HEAD_RE = /^(?:pytest|py\.test|unittest|go\s+test|npm\s+(?:--prefix\s+\S+\s+)?(?:run\s+)?test|pnpm\s+(?:(?:--dir|-C)\s+\S+\s+)?test|yarn\s+(?:--cwd\s+\S+\s+)?test|node\s+--test|vitest|jest|mocha|karma(?:\s+start)?|cargo\s+test|tox|rspec|phpunit|make\s+test|ctest|mvn\s+test|gradle\s+test)(?=$|[\s;&|<>)])/i
const LEADING_WRAPPER_RE = /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*)(?:(?:env|timeout\s+\S+|nice(?:\s+-n\s+\S+)?|uv\s+run|poetry\s+run|npx|pnpm\s+exec|pnpm\s+(?:--dir|-C)\s+\S+|yarn\s+exec|yarn(?:\s+--cwd\s+\S+)?|npm\s+--prefix\s+\S+|python3?(?:\.\d+)?\s+-m)\s+)*/i
const SPOOF_HEAD_RE = /^(?:echo|printf|cat|true|false|:|#)(?=$|[\s;&|<>)])/i
const METADATA_ONLY_RUNNER_FLAG_RE = /(?:^|\s)(?:--version|-V|--help|-h|--collect-only|--co|-list|--listTests|--list-tests|--no-run|-N)(?=$|\s|=)/

function splitShellSegmentsWithOps(rawCmd) {
  const src = String(rawCmd ?? '')
  const out = []
  let cur = ''
  let quote = null
  let escaped = false
  let op = 'START'
  const flush = nextOp => {
    const trimmed = cur.trim().replace(/^\(\s*/, '').replace(/\s*\)$/, '').trim()
    if (trimmed && !trimmed.startsWith('#')) {
      out.push({ op, text: trimmed })
      cur = ''
      op = nextOp
    } else {
      cur = ''
      if (nextOp !== '\n' || (op !== '&&' && op !== '||')) {
        op = nextOp
      }
    }
  }
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === '\\' && quote !== "'" && src[i + 1] === '\n') { i++; continue }
    if (ch === '\\' && quote !== "'") { cur += ch; escaped = true; continue }
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue }
    if (ch === '&' && src[i + 1] === '&') { flush('&&'); i++; continue }
    if (ch === '|' && src[i + 1] === '|') { flush('||'); i++; continue }
    if (ch === ';' || ch === '\n') { flush(ch); continue }
    cur += ch
  }
  flush('END')
  return out
}

const FLAGS_WITH_VALUE = new Set([
  '-c', '--config', '--cacheDirectory', '--reporters', '--reporter', '-k', '-m', '-t',
  '--testNamePattern', '--testPathIgnorePatterns', '--maxWorkers', '-o', '--cwd',
  '--prefix', '--dir', '-C', '-tags', '--tags', '-run', '-count', '-timeout', '-p',
  '--browsers', '--single-run', '--env', '--rootDir',
])

function stripExecDirPrefix(seg) {
  const m = seg.match(/^([^\s'"]+\/)([A-Za-z0-9_.-]+)(\s[\s\S]*)?$/)
  if (!m) return seg
  const candidate = `${m[2]}${m[3] ?? ''}`
  return REAL_RUNNER_HEAD_RE.test(candidate) ? candidate : seg
}

function normalizeRelDir(dir, base = '') {
  const clean = String(dir ?? '').trim().replace(/^['"]|['"]$/g, '').replaceAll('\\', '/')
  if (!clean || clean === '.') return base
  if (clean.startsWith('/app/')) return clean.slice(5).replace(/\/+$/, '')
  if (clean.startsWith('/workspace/')) return clean.slice(11).replace(/\/+$/, '')
  if (clean.startsWith('/')) return ''
  const joined = base ? `${base}/${clean}` : clean
  const norm = path.posix.normalize(joined).replace(/^\/+|\/+$/g, '')
  if (!norm || norm === '.' || norm.startsWith('..')) return ''
  return norm
}

function extractPositionalArgs(runnerSeg, runnerHead) {
  const rest = runnerSeg.slice(runnerHead.length).trim()
  if (!rest) return []
  const rawTokens = rest.match(/(?:"[^"]*"|'[^']*'|\S+)/g) ?? []
  const positional = []
  let skipNext = false
  for (const rawTok of rawTokens) {
    if (skipNext) { skipNext = false; continue }
    const tok = rawTok.replace(/^['"]|['"]$/g, '')
    if (!tok) continue
    if (tok === '--') continue
    if (tok.startsWith('-')) {
      if (!tok.includes('=') && FLAGS_WITH_VALUE.has(tok)) skipNext = true
      continue
    }
    positional.push(tok)
  }
  return positional
}

export const PROVENANCE_TIER = Object.freeze({
  REPO_NATIVE_TEST: 'REPO_NATIVE_TEST',
  REPO_ANCHORED_PROBE: 'REPO_ANCHORED_PROBE',
  EXECUTOR_SELF_TEST: 'EXECUTOR_SELF_TEST',
  SYNTHETIC_PROBE: 'SYNTHETIC_PROBE',
  UNVERIFIED: 'UNVERIFIED',
})

/**
 * Inspect whether a command string is a real executable test runner invocation
 * and NOT a spoofed `echo pytest` / `printf` / comment / no-op (F9 / MP-26).
 * Supports path-prefixed runners (e.g. `../../node_modules/.bin/jest`, `.venv/bin/pytest`),
 * `cd <subdir> && ...` / `yarn --cwd <subdir>` working directory tracking, and detects
 * ephemeral `/tmp` custom probe scripts created inline via shell redirection/heredoc.
 */
export function parseRealTestRunnerCommand(command, { isPassing = true } = {}) {
  const raw = String(command ?? '').trim()
  if (!raw || raw.startsWith('#')) return { isRealRunner: false, runner: null, reason: 'EMPTY_OR_COMMENT' }
  const writesEphemeralTmp = /(?:^|[\s&;|(])(?:>|>>)\s*['"]?\/(?:var\/)?tmp\/[^\s'"]+/i.test(raw)
  // Strip heredoc bodies before splitting on shell separators so heredoc JS/TS code never mimics runner segments
  const withoutHeredocs = raw.replace(/<<-?\s*['"]?([A-Za-z0-9_]+)['"]?[^\n]*\n[\s\S]*?\n\1(?=\s*(?:\n|$))/g, ' ')
  const segments = splitShellSegmentsWithOps(withoutHeredocs)
  let currentCwd = ''
  let chainDead = false
  for (let i = 0; i < segments.length; i++) {
    const { op, text: seg } = segments[i]
    if (op === ';' || op === '\n' || op === '||') chainDead = false
    if (!seg || seg.startsWith('#')) continue
    const cdMatch = seg.match(/^cd\s+(['"]?)([^'";&|]+)\1$/i)
    if (cdMatch) {
      currentCwd = normalizeRelDir(cdMatch[2], currentCwd)
      continue
    }
    if (SPOOF_HEAD_RE.test(seg)) {
      if (/^(?:false|exit\s+[1-9]\d*)(?=$|[\s;&|<>)])/i.test(seg)) chainDead = true
      continue
    }
    let segCwd = currentCwd
    const cwdFlag = seg.match(/(?:yarn\s+--cwd|npm\s+--prefix|pnpm\s+(?:--dir|-C))\s+(['"]?)([^\s'"]+)\1/i)
    if (cwdFlag) {
      segCwd = normalizeRelDir(cwdFlag[2], currentCwd)
    }
    let unwrapped = stripExecDirPrefix(seg)
    let m = unwrapped.match(REAL_RUNNER_HEAD_RE)
    if (!m) {
      const afterWrappers = seg.replace(LEADING_WRAPPER_RE, '').trim()
      if (!afterWrappers || SPOOF_HEAD_RE.test(afterWrappers)) {
        if (/^(?:false|exit\s+[1-9]\d*)(?=$|[\s;&|<>)])/i.test(seg)) chainDead = true
        continue
      }
      unwrapped = stripExecDirPrefix(afterWrappers)
      m = unwrapped.match(REAL_RUNNER_HEAD_RE)
    }
    if (m) {
      if (METADATA_ONLY_RUNNER_FLAG_RE.test(unwrapped)) continue
      if (isPassing) {
        if (op === '||') continue
        if (op === '&&' && chainDead) continue
        if (i + 1 < segments.length && segments[i + 1].op === '||') continue
      }
      const runner = m[0].toLowerCase().replace(/\s+/g, ' ')
      const positionalArgs = extractPositionalArgs(unwrapped, m[0])
      const targetsTmpFile = positionalArgs.some(a => /^\/(?:var\/)?tmp\//i.test(a))
      const targetsNonTmp = positionalArgs.some(a => !/^\/(?:var\/)?tmp\//i.test(a))
      const ephemeralTmpScript = Boolean(writesEphemeralTmp && targetsTmpFile && !targetsNonTmp)
      return {
        isRealRunner: true,
        runner,
        segment: unwrapped,
        cwdPrefix: segCwd,
        positionalArgs,
        ephemeralTmpScript,
      }
    }
    if (/^(?:false|exit\s+[1-9]\d*)(?=$|[\s;&|<>)])/i.test(seg)) chainDead = true
  }
  return { isRealRunner: false, runner: null, reason: 'NO_EXECUTABLE_TEST_RUNNER_HEAD' }
}

/**
 * Check whether test runner stdout/stderr contains genuine test-execution summary
 * rather than empty or trivially spoofed text.
 */
export function hasGenuineTestOutput(stdout = '', stderr = '') {
  const combined = `${stdout}\n${stderr}`.replace(/\x1b\[[0-9;]*m/g, '')
  if (!combined.trim()) return false
  // Strip lines that explicitly indicate failure (`not ok ...`) or empty Go runs (`[no tests to run]`) before checking pass markers.
  const passEligible = combined
    .split('\n')
    .filter(line => !/^\s*not\s+ok\b/i.test(line) && !/\[no tests to run\]/i.test(line))
    .join('\n')
  if (!passEligible.trim()) return false
  return /(?:^|\s)(?:(?:#|ℹ)\s*pass\s+[1-9]\d*|[1-9]\d*\s+passed|\bPASS\b|Ran\s+[1-9]\d*\s+tests?|✔\s+|Executed\s+[1-9]\d*\s+of\s+[1-9]\d*[^\n]*SUCCESS|TOTAL:\s+[1-9]\d*\s+SUCCESS|test result:\s*ok\.\s+[1-9]\d*\s+passed|100%\s+tests\s+passed,\s*0\s+tests\s+failed\s+out\s+of\s+[1-9]\d*|Tests run:\s*[1-9]\d*,\s*Failures:\s*0,\s*Errors:\s*0)|^\s*ok\s+\d+(?:\s|$)|^ok\s+\S+\s+\d+(?:\.\d+)?s/im.test(passEligible)
}

/**
 * Check whether a failing command's stdout/stderr contains a genuine test assertion/suite failure
 * (as opposed to an environmental / build-flag / EROFS / CLI-invocation error with zero failing tests).
 */
export function hasRealTestFailureOutput(stdout = '', stderr = '') {
  const combined = `${stdout}\n${stderr}`.replace(/\x1b\[[0-9;]*m/g, '')
  if (!combined.trim()) return false
  return /(?:^|\n)\s*(?:---\s*FAIL:|FAIL\t|FAIL\s+\S|FAILED\s+\S|✖\s+|not ok\s+\d+|AssertionError\b|AssertionFailedError\b|Test Suites:[^\n]*\b[1-9]\d*\s+failed\b|Tests:[^\n]*\b[1-9]\d*\s+failed\b|test result:\s*FAILED\.[^\n]*\b[1-9]\d*\s+failed\b|\d+%\s+tests\s+passed,\s*[1-9]\d*\s+tests\s+failed\s+out\s+of\b|Tests run:\s*\d+,\s*(?:Failures:\s*[1-9]\d*|Failures:\s*\d+,\s*Errors:\s*[1-9]\d*)|Executed\s+\d+\s+of\s+\d+\s+\([1-9]\d*\s+FAILED\)|TOTAL:\s+[1-9]\d*\s+FAILED|\b[1-9]\d*\s+failed\b[^\n]*(?:passed|in\s+\d)|FAILURES!|ERRORS!|FAILED\s*\((?:failures|errors)=[1-9])/m.test(combined)
}

/**
 * Positive Repo-Anchor Classifier (F3 / MP-14):
 * Classifies a probe script/command against the baseline manifest w0 and changedFiles diff:
 *
 * A probe earns `REPO_ANCHORED_PROBE` ONLY IF ALL THREE positive conditions hold:
 *   1. It references/imports at least one REAL repository production module or unmodified
 *      repository caller/fixture path existing in the workspace;
 *   2. It does NOT construct inline replacement classes/objects for core dependencies
 *      (e.g., `class DB`, `class BrokenDB`, `class FakeClient`, `const fakeDb = { ... }`,
 *      or monkey-patching the storage/transport contract with bespoke local doubles) WITHOUT
 *      anchoring to an unmodified repo test harness/fixture!
 *   3. It does NOT solely run executor-authored new/modified test files.
 *
 * Otherwise it is strictly classified as `SYNTHETIC_PROBE` (or `EXECUTOR_SELF_TEST`).
 */
export function classifyProbeProvenance({
  probeScript = '',
  command = '',
  targetPaths = [],
  baselineManifest,
  diffManifest,
  workspaceDir,
  exitCode = 1,
  stdout = '',
  stderr = '',
  isIndependentAuditor = false,
}) {
  const baselinePaths = new Set((baselineManifest?.files ?? []).map(f => f.path))
  const changedByPath = new Map((diffManifest?.changedFiles ?? []).map(f => [f.path, f]))
  const taintedTestPaths = new Set(
    (diffManifest?.changedFiles ?? [])
      .filter(f => TEST_FILE_RE.test(f.path))
      .map(f => f.path),
  )

  const runnerInfo = parseRealTestRunnerCommand(command, { isPassing: exitCode === 0 })
  const cleanTargets = (targetPaths ?? []).map(p => String(p).replace(/^\/+/, ''))

  const classifyAnchoredSource = (sourceText, { ephemeralTmpScript = false, runner = null } = {}) => {
    // Strip single-line comments so `# src/main.py` or `// src/main.py` never counts as production execution.
    const codeOnly = String(sourceText ?? '')
      .replace(/(?:^|\n)\s*(?:#|\/\/)[^\n]*/g, '\n')
    const escapeRe = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const hasBoundaryMatch = (haystack, needle) => {
      if (!needle || needle.length < 2) return false
      const re = new RegExp(`(?:^|[^A-Za-z0-9_.-]|\\.{1,2}/)${escapeRe(needle)}(?:$|[^A-Za-z0-9_.-])`)
      return re.test(haystack)
    }
    const NON_EXECUTABLE_META_RE = /(?:^|\/)(?:\.[^/]+|README(?:\.[^/]*)?|LICENSE(?:\.[^/]*)?|CHANGELOG(?:\.[^/]*)?|Makefile|Dockerfile|\.gitattributes|\.gitignore|\.editorconfig)$/i
    const allRepoPaths = [...new Set([...baselinePaths, ...(diffManifest?.changedFiles ?? []).map(f => f.path)])]
    const referencedRepoFiles = allRepoPaths.filter(p => {
      if (!p || NON_EXECUTABLE_META_RE.test(p)) return false
      const base = p.split('/').at(-1) ?? ''
      if (base.startsWith('.')) return false
      const noExt = p.replace(/\.[^/.]+$/, '')
      const dotted = noExt.replaceAll('/', '.')
      return hasBoundaryMatch(codeOnly, p)
        || (noExt.length >= 2 && hasBoundaryMatch(codeOnly, noExt))
        || (dotted.length >= 2 && hasBoundaryMatch(codeOnly, dotted))
    })
    const FIXTURE_OR_CALLER_RE = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|harness|callers?)\/|(?:\.|_)(?:test|spec|fixture|harness)\.|conftest\.py$/i
    const unmodifiedRepoFixtures = referencedRepoFiles.filter(p =>
      baselinePaths.has(p) && !changedByPath.has(p) && (TEST_FILE_RE.test(p) || FIXTURE_OR_CALLER_RE.test(p)),
    )
    const touchesTaintedTest = referencedRepoFiles.some(p => taintedTestPaths.has(p))
    const definesInlineClassOrDouble = /(?:^|\n)\s*(?:class\s+[A-Za-z_][A-Za-z0-9_]*\b|(?:const|let|var)\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*\{\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:\([^)]*\)\s*\{|:\s*(?:async\s+)?(?:\([^)]*\)\s*=>|function\b)))/m.test(codeOnly)
    const hasRealRepoAnchor = unmodifiedRepoFixtures.length > 0
    const hasProductionRef = referencedRepoFiles.some(p => !TEST_FILE_RE.test(p))
    const extra = {
      ...(ephemeralTmpScript ? { ephemeralTmpScript: true } : {}),
      ...(runner ? { runner } : {}),
    }

    if (touchesTaintedTest && !hasRealRepoAnchor) {
      return {
        tier: PROVENANCE_TIER.EXECUTOR_SELF_TEST,
        anchored: false,
        kind: 'tainted_probe',
        referencedRepoFiles,
        unmodifiedRepoFixtures,
        ...extra,
        reason: 'Probe imports executor-authored/modified test file (same-source taint).',
        passed: false,
      }
    }
    if (definesInlineClassOrDouble && !hasRealRepoAnchor) {
      return {
        tier: PROVENANCE_TIER.SYNTHETIC_PROBE,
        anchored: false,
        kind: 'synthetic_inline_double',
        referencedRepoFiles,
        unmodifiedRepoFixtures,
        ...extra,
        reason: 'Probe defines inline stand-in class/object double without anchoring to an unmodified repository fixture/caller.',
        passed: false,
      }
    }
    if (!hasProductionRef) {
      return {
        tier: PROVENANCE_TIER.SYNTHETIC_PROBE,
        anchored: false,
        kind: 'unanchored_probe',
        referencedRepoFiles,
        unmodifiedRepoFixtures,
        ...extra,
        reason: 'Probe does not positively reference any real repository production module.',
        passed: false,
      }
    }
    const passed = exitCode === 0 && (!ephemeralTmpScript || hasGenuineTestOutput(stdout, stderr))
    return {
      tier: PROVENANCE_TIER.REPO_ANCHORED_PROBE,
      anchored: true,
      kind: 'repo_anchored_probe',
      referencedRepoFiles,
      unmodifiedRepoFixtures,
      independentAuditor: Boolean(isIndependentAuditor),
      ...extra,
      reason: hasRealRepoAnchor
        ? `Positively anchored to unmodified repo module/fixture(s): ${unmodifiedRepoFixtures.join(', ')}.`
        : `Direct unmocked invocation of repository production module(s): ${referencedRepoFiles.join(', ')}.`,
      passed,
    }
  }

  // Case 1: Genuine repository native test suite run (or ephemeral /tmp custom probe via runner)!
  if (runnerInfo.isRealRunner) {
    // Subcase 1a: Exploratory custom test script written into /tmp or /var/tmp inside a shell command
    if (runnerInfo.ephemeralTmpScript) {
      if (exitCode !== 0 || !hasGenuineTestOutput(stdout, stderr)) {
        return {
          tier: PROVENANCE_TIER.UNVERIFIED,
          anchored: false,
          kind: 'ephemeral_probe_script',
          runner: runnerInfo.runner,
          ephemeralTmpScript: true,
          reason: exitCode !== 0
            ? `Ephemeral /tmp probe script exited with status ${exitCode}.`
            : 'Ephemeral /tmp probe script exited 0 without verifiable passing test summary.',
          targetPaths: [],
          passed: false,
        }
      }
      return classifyAnchoredSource(String(command ?? ''), { ephemeralTmpScript: true, runner: runnerInfo.runner })
    }

    // Subcase 1b: Repository native test runner — scope matching strictly to the runner segment + cwdPrefix!
    const runnerSeg = runnerInfo.segment ?? String(command ?? '')
    const cwdPrefix = runnerInfo.cwdPrefix ?? ''
    const positionalArgs = runnerInfo.positionalArgs ?? []
    const baselineTestPaths = [...baselinePaths].filter(p => TEST_FILE_RE.test(p))

    const matchBaselineFromArgs = () => {
      const matched = new Set()
      for (const p of baselineTestPaths) {
        if (runnerSeg.includes(p)) {
          matched.add(p)
        } else if (cwdPrefix && p.startsWith(`${cwdPrefix}/`) && runnerSeg.includes(p.slice(cwdPrefix.length + 1))) {
          matched.add(p)
        }
      }
      if (positionalArgs.length === 0) {
        for (const p of baselineTestPaths) {
          if (!cwdPrefix || p.startsWith(`${cwdPrefix}/`)) matched.add(p)
        }
        return [...matched]
      }
      for (const rawArg of positionalArgs) {
        const cleanArg = rawArg.replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/+$/, '')
        if (!cleanArg) continue
        if (cleanArg === '...' || cleanArg === '.') {
          for (const p of baselineTestPaths) {
            if (!cwdPrefix || p.startsWith(`${cwdPrefix}/`)) matched.add(p)
          }
          continue
        }
        if (cleanArg.endsWith('/...')) {
          const sub = normalizeRelDir(cleanArg.slice(0, -4), cwdPrefix)
          for (const p of baselineTestPaths) {
            if (!sub || p.startsWith(`${sub}/`)) matched.add(p)
          }
          continue
        }
        const relCandidate = normalizeRelDir(cleanArg, cwdPrefix)
        if (!relCandidate) continue
        for (const p of baselineTestPaths) {
          if (p === relCandidate || p.startsWith(`${relCandidate}/`)) {
            matched.add(p)
          }
        }
      }
      return [...matched]
    }

    const inferredTargets = cleanTargets.length ? cleanTargets : matchBaselineFromArgs()
    const touchesTainted = [...taintedTestPaths].some(tf => {
      const relFromCwd = cwdPrefix && tf.startsWith(`${cwdPrefix}/`) ? tf.slice(cwdPrefix.length + 1) : null
      return runnerSeg.includes(tf)
        || (relFromCwd && runnerSeg.includes(relFromCwd))
        || runnerSeg.includes(path.basename(tf))
        || inferredTargets.includes(tf)
    })
    const unmodifiedTargets = inferredTargets.filter(t => baselinePaths.has(t) && !taintedTestPaths.has(t))
    const targetsUnmodifiedRepoTest = inferredTargets.length > 0
      ? unmodifiedTargets.length > 0
      : !touchesTainted && baselineTestPaths.length > 0

    if (touchesTainted && unmodifiedTargets.length === 0) {
      return {
        tier: PROVENANCE_TIER.EXECUTOR_SELF_TEST,
        anchored: false,
        kind: 'executor_self_test',
        runner: runnerInfo.runner,
        reason: 'Test invocation targets executor-modified or newly added test file (tainted self-test).',
        targetPaths: inferredTargets,
        passed: exitCode === 0 && hasGenuineTestOutput(stdout, stderr),
      }
    }
    if (targetsUnmodifiedRepoTest && exitCode === 0 && hasGenuineTestOutput(stdout, stderr)) {
      return {
        tier: PROVENANCE_TIER.REPO_NATIVE_TEST,
        anchored: true,
        kind: 'repo_native_test',
        runner: runnerInfo.runner,
        reason: touchesTainted
          ? 'Verified execution including unmodified repository test suite alongside added/modified tests with genuine passing output.'
          : 'Verified execution of unmodified repository test suite with genuine passing output.',
        targetPaths: unmodifiedTargets.length > 0 ? unmodifiedTargets : inferredTargets,
        ...(touchesTainted ? { mixedWithSelfTests: true } : {}),
        passed: true,
      }
    }
    return {
      tier: PROVENANCE_TIER.UNVERIFIED,
      anchored: false,
      kind: 'repo_native_test_failed_or_empty',
      runner: runnerInfo.runner,
      reason: exitCode !== 0
        ? `Test runner exited with status ${exitCode}.`
        : 'Test runner exited 0 but produced no verifiable passing test summary.',
      targetPaths: inferredTargets,
      passed: false,
    }
  }

  // Case 2: Custom probe script — require POSITIVE repo-anchor check (F3 fix!)
  const source = String(probeScript ?? '')
  if (!source.trim()) {
    return {
      tier: PROVENANCE_TIER.UNVERIFIED,
      anchored: false,
      kind: 'empty_probe',
      reason: 'Neither a real test runner nor a probe script was provided.',
      passed: false,
    }
  }
  return classifyAnchoredSource(source)
}

/**
 * Shared receipt aggregator for a target `candidateDigest` across `core-driver`,
 * `handoff-coordinator`, and `compiler`:
 * - Excludes read-only sandbox `EROFS` noise.
 * - Supersedes failed exploratory inline `probeScript` and ephemeral `/tmp` probe scripts when
 *   followed in the same handoff on the same `candidateDigest` by a passing untainted verification.
 * - Supersedes non-test-assertion compound/invocation errors on a `REPO_NATIVE_TEST` command
 *   (e.g. `go: build output "scanner" already exists`, wrong CLI flag, zero failing assertions)
 *   ONLY when followed in the same handoff on the same `candidateDigest` by a passing
 *   `REPO_NATIVE_TEST` with the same runner.
 * - NEVER supersedes a genuine test assertion failure (`hasRealTestFailureOutput === true`) on
 *   the same `candidateDigest`!
 */
export function aggregateDigestReceipts(receipts = [], { candidateDigest = null, requireReceiptDigest = false } = {}) {
  const matchingReceipts = (receipts ?? []).filter(r => {
    if (!r || r.verifiedByServer !== true || !r.structuredVerification) return false
    const d = r.structuredVerification.candidateDigest ?? r.candidateDigest ?? null
    if (candidateDigest && d && d !== candidateDigest) return false
    if (candidateDigest && requireReceiptDigest && !d) return false
    return true
  })

  const isReadOnlyErofs = r => /EROFS|read-only file system/i.test(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)
  const lastUntaintedPassByHandoff = new Map()
  const lastNativePassByHandoffRunner = new Map()

  matchingReceipts.forEach((r, idx) => {
    const sv = r.structuredVerification
    const hKey = String(r.handoffId ?? '')
    if (sv.passed === true && (sv.provenance === PROVENANCE_TIER.REPO_NATIVE_TEST || sv.provenance === PROVENANCE_TIER.REPO_ANCHORED_PROBE)) {
      lastUntaintedPassByHandoff.set(hKey, idx)
    }
    if (sv.passed === true && sv.provenance === PROVENANCE_TIER.REPO_NATIVE_TEST) {
      const runner = sv.runner || parseRealTestRunnerCommand(r.arguments?.command ?? r.command ?? '').runner || ''
      lastNativePassByHandoffRunner.set(`${hKey}::${runner}`, idx)
    }
  })

  const nativePassList = []
  const nativeFailList = []
  const anchoredPassList = []
  const anchoredFailList = []

  matchingReceipts.forEach((r, idx) => {
    const sv = r.structuredVerification
    const hKey = String(r.handoffId ?? '')

    if (sv.provenance === PROVENANCE_TIER.REPO_NATIVE_TEST && sv.passed === true) {
      nativePassList.push(r)
      return
    }
    if (sv.provenance === PROVENANCE_TIER.REPO_ANCHORED_PROBE && sv.passed === true) {
      anchoredPassList.push(r)
      return
    }
    if (sv.passed !== false || isReadOnlyErofs(r)) return

    // Ephemeral /tmp probe scripts & inline probeScript failures
    const isAnchoredOrEphemeralFail = (
      sv.kind === 'repo_anchored_probe'
      || sv.kind === 'ephemeral_probe_script'
      || sv.provenance === PROVENANCE_TIER.REPO_ANCHORED_PROBE
    )
    if (isAnchoredOrEphemeralFail) {
      const isExploratory = Boolean(r.arguments?.probeScript) || sv.kind === 'ephemeral_probe_script' || sv.ephemeralTmpScript === true
      const laterPassIdx = lastUntaintedPassByHandoff.get(hKey) ?? -1
      if (isExploratory && laterPassIdx > idx) return
      // Note: unanchored ephemeral /tmp failures with zero real test assertions still block if never superseded!
      anchoredFailList.push(r)
      return
    }

    // Native test runner failures
    const isNativeFail = (
      sv.kind === 'repo_native_test'
      || sv.kind === 'repo_native_test_failed_or_empty'
      || sv.provenance === PROVENANCE_TIER.REPO_NATIVE_TEST
    )
    if (isNativeFail) {
      const runner = sv.runner || parseRealTestRunnerCommand(r.arguments?.command ?? r.command ?? '').runner || ''
      const laterSameRunnerPass = lastNativePassByHandoffRunner.get(`${hKey}::${runner}`) ?? -1
      const realTestAssertionFailed = hasRealTestFailureOutput(r.stdout ?? '', r.stderr ?? '')
      if (!realTestAssertionFailed && laterSameRunnerPass > idx) {
        return
      }
      nativeFailList.push(r)
    }
  })

  const nativePassed = nativePassList.length
  const nativeFailed = nativeFailList.length
  const anchoredPassed = anchoredPassList.length
  const anchoredFailed = anchoredFailList.length
  const totalFailed = nativeFailed + anchoredFailed
  const provenanceTier = nativePassed > 0
    ? PROVENANCE_TIER.REPO_NATIVE_TEST
    : anchoredPassed > 0
      ? PROVENANCE_TIER.REPO_ANCHORED_PROBE
      : PROVENANCE_TIER.UNVERIFIED
  const passingNativeCmd = nativePassList[0]?.arguments?.command ?? nativePassList[0]?.command ?? null
  const failingCallIds = [...nativeFailList, ...anchoredFailList].map(r => r.callId ?? r.probeId).filter(Boolean)

  return {
    matchingReceipts,
    nativePassed,
    nativeFailed,
    anchoredPassed,
    anchoredFailed,
    totalFailed,
    provenanceTier,
    passingNativeCmd,
    failingCallIds,
  }
}
