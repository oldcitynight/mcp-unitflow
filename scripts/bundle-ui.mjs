#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Embeds shared `unitflow-ui` resource files into `vendor/unitflow-ui/` during npm packaging (`prepack`),
// so published `mcp-unitflow` packages work standalone without requiring an unpublished `unitflow-ui` npm package.

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..')
const UI_ITEMS = ['package.json', 'LICENSE', 'index.mjs', 'tokens', 'core', 'adapters', 'web', 'server']

function resolveUiSource() {
  const candidates = [
    process.env.UNITFLOW_UI_DIR,
    path.resolve(repoRoot, '../unitflow-ui'),
    path.join(repoRoot, 'node_modules', 'unitflow-ui'),
  ].filter(Boolean)
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, 'web', 'assets.mjs'))) return fs.realpathSync(c)
  }
  return null
}

function copyTree(src, dst) {
  const st = fs.lstatSync(src)
  if (st.isSymbolicLink()) return
  if (st.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true })
    for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === '.DS_Store' || ent.name === '__pycache__') continue
      copyTree(path.join(src, ent.name), path.join(dst, ent.name))
    }
    return
  }
  if (st.isFile()) {
    fs.mkdirSync(path.dirname(dst), { recursive: true })
    fs.copyFileSync(src, dst)
    fs.chmodSync(dst, 0o644)
  }
}

const uiSrc = resolveUiSource()
const dst = path.join(repoRoot, 'vendor', 'unitflow-ui')
if (!uiSrc) {
  throw new Error('UNITFLOW_UI_NOT_FOUND: set UNITFLOW_UI_DIR or check out sibling ../unitflow-ui before packing mcp-unitflow.')
}
fs.rmSync(dst, { recursive: true, force: true })
fs.mkdirSync(dst, { recursive: true })
for (const rel of UI_ITEMS) {
  const src = path.join(uiSrc, rel)
  if (fs.existsSync(src)) copyTree(src, path.join(dst, rel))
}
console.log(JSON.stringify({ ok: true, embeddedUiFrom: uiSrc, target: dst }))
