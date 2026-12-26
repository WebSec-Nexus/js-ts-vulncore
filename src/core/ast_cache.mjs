// Role: High-Performance Incremental AST & Taint Analysis LRU Cache
// Flow: Source Code / Hash -> Cache Key Lookup -> Hit (Reuse AST & TaintEngine) / Miss (Evict LRU & Store)
// Invariant: Pure ESM; zero external runtime dependencies (native node:crypto); strictly bounded LRU eviction

import crypto from 'node:crypto';

export class AstCache {
  constructor(options = {}) {
    this.maxEntries = typeof options.maxEntries === 'number' && options.maxEntries > 0
      ? options.maxEntries
      : 1000;
    this.cache = new Map();
    this.hits = 0;
    this.misses = 0;
  }

  computeHash(sourceCode) {
    const content = typeof sourceCode === 'string' ? sourceCode : String(sourceCode ?? '');
    return crypto.createHash('sha256').update(content).digest('hex');
  }

  get(sourceCode, filename) {
    if (sourceCode === undefined || sourceCode === null) {
      this.misses++;
      return null;
    }

    const hash = (typeof sourceCode === 'string' && this.cache.has(sourceCode))
      ? sourceCode
      : this.computeHash(sourceCode);

    if (!this.cache.has(hash)) {
      this.misses++;
      return null;
    }

    this.hits++;
    const entry = this.cache.get(hash);

    // Refresh LRU order: delete and re-insert so it's placed at the end of Map iteration order
    this.cache.delete(hash);
    this.cache.set(hash, entry);

    if (filename) {
      if (entry.ast) entry.ast.filename = filename;
      if (entry.taintEngine) entry.taintEngine.filename = filename;
    }

    return {
      ast: entry.ast,
      tokens: entry.tokens,
      taintInfo: entry.taintInfo,
      taintEngine: entry.taintEngine || entry.taintInfo,
      findings: entry.findings ?? null,
      hash: entry.hash,
      timestamp: entry.timestamp
    };
  }

  set(sourceCode, filename, payload = {}) {
    const hash = payload?.hash || this.computeHash(sourceCode);
    const taintInfo = payload?.taintInfo ?? payload?.taintEngine ?? null;
    const entry = {
      ast: payload?.ast ?? null,
      tokens: payload?.tokens ?? null,
      taintInfo,
      taintEngine: payload?.taintEngine ?? taintInfo,
      findings: payload?.findings ?? null,
      hash,
      filename: filename || payload?.filename || '<anonymous>',
      timestamp: payload?.timestamp || Date.now()
    };

    if (this.cache.has(hash)) {
      this.cache.delete(hash);
    } else {
      while (this.cache.size >= this.maxEntries && this.maxEntries > 0) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey === undefined) break;
        this.cache.delete(oldestKey);
      }
    }

    this.cache.set(hash, entry);
    return entry;
  }

  has(sourceCode) {
    if (sourceCode === undefined || sourceCode === null) {
      return false;
    }
    if (typeof sourceCode === 'string' && this.cache.has(sourceCode)) {
      return true;
    }
    const hash = this.computeHash(sourceCode);
    return this.cache.has(hash);
  }

  clear() {
    this.cache.clear();
    this.hits = 0;
    this.misses = 0;
  }

  size() {
    return this.cache.size;
  }

  stats() {
    const total = this.hits + this.misses;
    const hitRate = total === 0 ? 0 : this.hits / total;
    return {
      hits: this.hits,
      misses: this.misses,
      entries: this.cache.size,
      maxEntries: this.maxEntries,
      hitRate
    };
  }
}
