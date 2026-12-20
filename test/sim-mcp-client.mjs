// SPDX-License-Identifier: GPL-3.0-only
// Real Stdio MCP JSON-RPC 2.0 Client + Simulated Uncontrolled-System-Prompt External Agent Entities.

import { spawn } from 'node:child_process'
import readline from 'node:readline'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const SERVER_BIN = path.resolve(__dirname, '../bin/mcp-unitflow-server.mjs')

export class StdioMcpClient {
  constructor({ sandboxBaseDir, attestationSecret = null, requireOsSandbox = false }) {
    this.sandboxBaseDir = sandboxBaseDir
    this.attestationSecret = attestationSecret
    this.requireOsSandbox = requireOsSandbox
    this.child = null
    this.nextId = 1
    this.pending = new Map()
    this.notifications = []
  }

  async connect() {
    this.child = spawn(process.execPath, [SERVER_BIN], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        UNITFLOW_MPROTO_SANDBOX_DIR: this.sandboxBaseDir,
        ...(this.attestationSecret ? { UNITFLOW_MPROTO_ATTESTATION_SECRET: this.attestationSecret } : {}),
        UNITFLOW_MPROTO_REQUIRE_OS_SANDBOX: this.requireOsSandbox ? '1' : '0',
      },
    })
    const rl = readline.createInterface({ input: this.child.stdout, crlfDelay: Infinity })
    rl.on('line', line => {
      if (!line.trim()) return
      let msg
      try { msg = JSON.parse(line) } catch { return }
      if (msg.id === undefined && typeof msg.method === 'string') {
        this.notifications.push(msg)
        return
      }
      const entry = this.pending.get(msg.id)
      if (!entry) return
      this.pending.delete(msg.id)
      if (msg.error) entry.reject(Object.assign(new Error(msg.error.message), { rpcError: msg.error }))
      else entry.resolve(msg.result)
    })
    this.child.on('exit', () => {
      for (const { reject } of this.pending.values()) {
        reject(new Error('MCP_SERVER_EXITED'))
      }
      this.pending.clear()
    })
    const init = await this.request('initialize', {
      protocolVersion: '2024-11-05',
      clientInfo: { name: 'sim-mcp-agent-client', version: '1.0.0' },
      capabilities: {},
    })
    this.notify('notifications/initialized', {})
    return init
  }

  request(method, params = {}) {
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
    })
  }

  notify(method, params = {}) {
    this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n')
  }

  async callTool(name, args = {}) {
    const res = await this.request('tools/call', { name, arguments: args })
    return res.structuredContent ?? JSON.parse(res.content[0].text)
  }

  async listTools() {
    return this.request('tools/list', {})
  }

  async listPrompts() {
    return this.request('prompts/list', {})
  }

  async getPrompt(name, args = {}) {
    return this.request('prompts/get', { name, arguments: args })
  }

  async listResources() {
    return this.request('resources/list', {})
  }

  async readResource(uri) {
    const res = await this.request('resources/read', { uri })
    return JSON.parse(res.contents[0].text)
  }

  async close() {
    if (!this.child) return
    const p = new Promise(resolve => this.child.once('exit', resolve))
    this.child.stdin.end()
    this.child.kill('SIGTERM')
    await Promise.race([p, new Promise(r => setTimeout(r, 1500))])
    this.child = null
  }
}

/**
 * Simulates an independent external Agent entity with its own UNCONTROLLED pre-installed
 * system prompt (e.g. verbose Markdown wrapping, custom phrasing, distinct entity identity).
 */
export class SimulatedExternalAgent {
  constructor({
    client,
    entityId,
    connectionId,
    hostSystemPrompt = 'You are an independent coding agent. Always wrap final JSON outputs in ```json Markdown blocks with commentary.',
    signedAttestation = null,
    declaredModel = 'external-agent-v1',
  }) {
    this.client = client
    this.entityId = entityId
    this.connectionId = connectionId
    this.hostSystemPrompt = hostSystemPrompt
    this.signedAttestation = signedAttestation
    this.declaredModel = declaredModel
  }

  wrapOutputLikeUncontrolledHost(obj) {
    return `Here is my independent ${this.entityId} role submission following my host style:\n\n\`\`\`json\n${JSON.stringify(obj, null, 2)}\n\`\`\`\nDone!`
  }

  async claimNext(workflowId, expectedRole = null) {
    const { availableRoles } = await this.client.callTool('unitflow_next', { workflowId })
    const offer = expectedRole
      ? availableRoles.find(r => r.role === expectedRole)
      : availableRoles[0]
    if (!offer) throw new Error(`NO_AVAILABLE_ROLE_${expectedRole ?? 'ANY'}`)
    const claim = await this.client.callTool('unitflow_claim', {
      workflowId,
      handoffId: offer.handoffId,
      entityId: this.entityId,
      connectionId: this.connectionId,
      declaredModel: this.declaredModel,
      ...(this.signedAttestation ? { signedAttestation: this.signedAttestation } : {}),
    })
    return claim
  }
}
