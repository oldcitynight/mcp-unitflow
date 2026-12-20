// SPDX-License-Identifier: GPL-3.0-only
// Real-Time Monotonic Event Bus for Frontend Passthrough (MCP Notifications + HTTP SSE).

export class ProtocolEventBus {
  constructor({ maxBufferSize = 1000 } = {}) {
    this.maxBufferSize = Math.max(50, Number(maxBufferSize) || 1000)
    this.seq = 0
    this.events = []
    this.listeners = new Set()
  }

  setMaxBufferSize(size) {
    this.maxBufferSize = Math.max(50, Number(size) || 1000)
    if (this.events.length > this.maxBufferSize) {
      this.events.splice(0, this.events.length - this.maxBufferSize)
    }
  }

  emit(type, { workflowId = null, payload = {} } = {}) {
    const ev = {
      seq: ++this.seq,
      type: String(type),
      workflowId,
      at: Date.now(),
      payload: structuredClone(payload),
    }
    this.events.push(ev)
    if (this.events.length > this.maxBufferSize) {
      this.events.shift()
    }
    for (const fn of this.listeners) {
      try { fn(ev) } catch {}
    }
    return ev
  }

  listSince(sinceSeq = 0, { workflowId = null, limit = 100 } = {}) {
    const minSeq = Math.max(0, Number(sinceSeq) || 0)
    const maxItems = Math.max(1, Math.min(500, Number(limit) || 100))
    const filtered = this.events.filter(e =>
      e.seq > minSeq && (workflowId === null || e.workflowId === workflowId),
    )
    return {
      latestSeq: this.seq,
      count: Math.min(filtered.length, maxItems),
      hasMore: filtered.length > maxItems,
      events: filtered.slice(0, maxItems),
    }
  }

  listRecent(limit = 30, { workflowId = null } = {}) {
    const maxItems = Math.max(1, Math.min(500, Number(limit) || 30))
    const filtered = workflowId === null
      ? this.events
      : this.events.filter(e => e.workflowId === workflowId)
    const slice = filtered.slice(-maxItems)
    return {
      latestSeq: this.seq,
      count: slice.length,
      events: slice,
    }
  }

  subscribe(fn) {
    this.listeners.add(fn)
    return () => { this.listeners.delete(fn) }
  }
}
