// SPDX-License-Identifier: GPL-3.0-only
// F12 / P0-07: Drain-safe Read/Write Barrier with snapshotGeneration refcounting.
// Guarantees that an early rejection in a concurrent read batch NEVER releases
// the read barrier while sibling read operations are still executing.

export class ReadWriteBarrier {
  #activeReads = 0
  #activeWrite = false
  #writerQueue = []
  #readerQueue = []
  #generation = 0

  get generation() {
    return this.#generation
  }

  restoreGeneration(gen) {
    if (Number.isSafeInteger(gen) && gen > this.#generation) {
      this.#generation = gen
    }
    return this.#generation
  }

  get activeReads() {
    return this.#activeReads
  }

  get activeWrite() {
    return this.#activeWrite
  }

  #drain() {
    if (this.#activeWrite) return
    if (this.#writerQueue.length > 0) {
      if (this.#activeReads === 0) {
        const nextWriter = this.#writerQueue.shift()
        this.#activeWrite = true
        nextWriter()
      }
      return
    }
    while (this.#readerQueue.length > 0 && !this.#activeWrite && this.#writerQueue.length === 0) {
      const nextReader = this.#readerQueue.shift()
      this.#activeReads++
      nextReader()
    }
  }

  async acquireRead() {
    if (this.#activeWrite || this.#writerQueue.length > 0) {
      await new Promise(resolve => this.#readerQueue.push(resolve))
    } else {
      this.#activeReads++
    }
    const pinnedGeneration = this.#generation
    let released = false
    return {
      generation: pinnedGeneration,
      release: () => {
        if (released) return
        released = true
        this.#activeReads = Math.max(0, this.#activeReads - 1)
        this.#drain()
      },
    }
  }

  async acquireWrite() {
    if (this.#activeWrite || this.#activeReads > 0) {
      await new Promise(resolve => this.#writerQueue.push(resolve))
    } else {
      this.#activeWrite = true
    }
    let released = false
    return {
      generationBefore: this.#generation,
      advanceGeneration: () => {
        this.#generation++
        return this.#generation
      },
      release: () => {
        if (released) return
        released = true
        this.#activeWrite = false
        this.#drain()
      },
    }
  }

  /**
   * Execute a read batch concurrently on a single pinned snapshotGeneration.
   * Uses Promise.allSettled so the read barrier is ONLY released after EVERY
   * in-flight read has fully settled (F12 / MP-06 guarantee).
   */
  async runReadBatch(tasks) {
    const token = await this.acquireRead()
    try {
      const settled = await Promise.allSettled(tasks.map(fn => Promise.resolve().then(() => fn(token.generation))))
      return {
        generation: token.generation,
        settled,
      }
    } finally {
      token.release()
    }
  }

  async runWrite(fn) {
    const token = await this.acquireWrite()
    try {
      return await fn(token)
    } finally {
      token.release()
    }
  }
}
