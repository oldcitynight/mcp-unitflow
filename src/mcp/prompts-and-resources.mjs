// SPDX-License-Identifier: GPL-3.0-only
// Standard MCP Prompts (short anti-conflict appended role briefs) & Authenticated Resources.

export const ROLE_PROMPTS = Object.freeze({
  'unitflow/executor': {
    name: 'unitflow/executor',
    description: 'Appended contract brief for an independent Agent entity claiming the UnitFlow executor role.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming the UnitFlow executor role for workflow ${workflowId}. Keep your own working style, but obey hard server boundaries: inspect and modify code ONLY via unitflow_* MCP sandbox tools (never local host shell/edit), run unmodified repository tests via unitflow_bash or unitflow_probe, and submit your structured semantic claim via unitflow_role_submit. The server compiles all SHA-256 artifacts and receipts mechanically.`,
  },
  'unitflow/result_check': {
    name: 'unitflow/result_check',
    description: 'Appended contract brief for an independent Agent entity claiming the read-only UnitFlow auditor role.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming the read-only UnitFlow result_check auditor role for workflow ${workflowId}. Independently verify immutable Layer-1 requirements against the candidate diff using ONLY read-only MCP sandbox tools and isolated unitflow_probe checks anchored to unmodified repository callers/fixtures. Do not reject over personal style preferences; tie every issue to a concrete reqId and observable defect. In core-unified mode submit ACCEPT (issues: []) or RETURN (with concrete JSON-Pointer issues and correction="WORK"|"REPORT"|"PLAN"; exhausted RETURN(WORK) commits honestly as FAILED). In sparse/standalone mode submit ACCEPT, RETURN, or FAIL.`,
  },
  'unitflow/result_work': {
    name: 'unitflow/result_work',
    description: 'Appended contract brief for rework after confirmed audit defects with <=2 KiB O5 falsification ledger.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming UnitFlow result_work rework for workflow ${workflowId}. Read the falsification ledger and confirmed audit issues carefully; fix root causes inside unitflow_* sandbox tools without repeating falsified hypotheses, re-run real repo tests, and submit via unitflow_role_submit.`,
  },
  'unitflow/preplanning': {
    name: 'unitflow/preplanning',
    description: 'Appended contract brief for read-only initial feasibility & planning.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming UnitFlow preplanning (read-only) for workflow ${workflowId}. Inspect basic workspace conditions with read-only unitflow_* tools, preserve every immutable Layer-1 requirement verbatim, and submit a concise root proposal via unitflow_role_submit.`,
  },
  'unitflow/reviewer': {
    name: 'unitflow/reviewer',
    description: 'Appended contract brief for independent preplanning review.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming UnitFlow reviewer (read-only) for workflow ${workflowId}. Verify the preplanning proposal covers 100% of immutable Layer-1 requirements without weakening acceptance criteria, then submit APPROVE or REJECT (in core-unified mode; APPROVE/RETURN/REJECT in sparse standalone mode) via unitflow_role_submit.`,
  },
  'unitflow/unit_router': {
    name: 'unitflow/unit_router',
    description: 'Appended contract brief for unit execution routing.',
    arguments: [{ name: 'workflowId', description: 'Workflow ID', required: false }],
    render: ({ workflowId = '<workflowId>' } = {}) =>
      `You are claiming UnitFlow unit_router (read-only) for workflow ${workflowId}. Decide whether the current unit executes cohesively (EXECUTE) or needs explicit scoped decomposition (PLAN), and submit via unitflow_role_submit.`,
  },
})

export function listPromptDescriptors() {
  return Object.values(ROLE_PROMPTS).map(({ name, description, arguments: args }) => ({
    name,
    description,
    arguments: args,
  }))
}

export function getPromptMessages(name, args = {}) {
  const entry = ROLE_PROMPTS[name]
  if (!entry) return null
  return {
    description: entry.description,
    messages: [
      {
        role: 'user',
        content: { type: 'text', text: entry.render(args) },
      },
    ],
  }
}

import { detectBwrap } from '../sandbox/os-confinement.mjs'
import { probeCowCapabilities } from '../sandbox/cow-materializer.mjs'
import { buildWorkflowUiSnapshotAsync } from '../bridge/ui-projection.mjs'

export function listWorkflowResources(coordinator) {
  const resources = [
    { uri: 'unitflow://server/capabilities', name: 'M-Proto server OS/CoW/sandbox capabilities', mimeType: 'application/json' },
    { uri: 'unitflow://server/config', name: 'M-Proto guarded server configuration', mimeType: 'application/json' },
  ]
  for (const wfId of coordinator.workflows.keys()) {
    resources.push(
      { uri: `unitflow://workflow/${wfId}/contract`, name: `${wfId} immutable contract`, mimeType: 'application/json' },
      { uri: `unitflow://workflow/${wfId}/status`, name: `${wfId} workflow status`, mimeType: 'application/json' },
      { uri: `unitflow://workflow/${wfId}/ui-snapshot`, name: `${wfId} frontend UI rendering view-model`, mimeType: 'application/json' },
      { uri: `unitflow://workflow/${wfId}/events`, name: `${wfId} live event stream log`, mimeType: 'application/json' },
      { uri: `unitflow://workflow/${wfId}/ledger`, name: `${wfId} falsification ledger`, mimeType: 'application/json' },
      { uri: `unitflow://workflow/${wfId}/candidate/best`, name: `${wfId} best candidate S_best`, mimeType: 'application/json' },
    )
  }
  return resources
}

export async function readWorkflowResource(coordinator, uri) {
  const rawUri = String(uri ?? '')
  const strict = Boolean(coordinator.remoteStrictMode)
  if (rawUri === 'unitflow://server/capabilities') {
    const bwrap = detectBwrap()
    const cowProbe = probeCowCapabilities(coordinator.sandboxBaseDir, coordinator.sandboxBaseDir)
    const caps = {
      protocol: 'unitflow.mproto.v3',
      platform: process.platform,
      remoteStrictMode: strict,
      osSandbox: strict
        ? { available: bwrap.available, tier: bwrap.tier, emptyRootNetns: bwrap.emptyRootNetns }
        : bwrap,
      cow: {
        platform: cowProbe.platform,
        supported: Boolean(cowProbe.ficloneSupported),
        ficloneSupported: Boolean(cowProbe.ficloneSupported),
        ficloneTier: cowProbe.ficloneTier,
        recommendedTier: cowProbe.recommendedTier,
      },
      supportedIsolationModes: strict
        ? ['auto', 'private-cow', 'private-precopy', 'direct-remote']
        : ['auto', 'private-cow', 'private-precopy', 'direct-remote', 'shared-compat'],
    }
    return { contents: [{ uri: rawUri, mimeType: 'application/json', text: JSON.stringify(caps, null, 2) }] }
  }
  if (rawUri === 'unitflow://server/config') {
    return {
      contents: [{
        uri: rawUri,
        mimeType: 'application/json',
        text: JSON.stringify(coordinator.configManager.getPublicConfig(), null, 2),
      }],
    }
  }
  const m = rawUri.match(/^unitflow:\/\/workflow\/([^/]+)\/(contract|status|ui-snapshot|events|ledger|candidate\/best)$/)
  if (!m) {
    throw Object.assign(new Error(`INVALID_RESOURCE_URI: ${uri}`), { code: -32602 })
  }
  const [, workflowId, kind] = m
  const wf = coordinator.workflows.get(workflowId)
  if (!wf) {
    throw Object.assign(new Error(`WORKFLOW_NOT_FOUND: ${workflowId}`), { code: -32002 })
  }
  let data
  if (kind === 'contract') {
    data = wf.contractHub.current
  } else if (kind === 'status') {
    data = await coordinator.getStatusAsync(workflowId)
  } else if (kind === 'ui-snapshot') {
    data = await buildWorkflowUiSnapshotAsync(coordinator, workflowId)
  } else if (kind === 'events') {
    data = coordinator.eventBus.listSince(0, { workflowId, limit: 200 })
  } else if (kind === 'ledger') {
    data = wf.falsificationLedger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 })
  } else if (kind === 'candidate/best') {
    const best = wf.candidatePool.bestCandidate ?? null
    data = best && strict
      ? { ...best, snapshot: { id: best.snapshot?.id, integrityDigest: best.snapshot?.integrityDigest } }
      : best
  }
  return {
    contents: [
      {
        uri: rawUri,
        mimeType: 'application/json',
        text: JSON.stringify(data, null, 2),
      },
    ],
  }
}
