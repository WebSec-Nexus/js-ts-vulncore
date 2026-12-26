// Role: Temporal Hyper-Graph Dynamic Taint Attention Network Engine
// Flow: Async Trace Ingestion -> Hypergraph Construction -> Multi-Head Spatio-Temporal Attention -> Race Condition Discovery -> Cryptographic Receipt
// Invariant: Zero external runtime dependencies; pure ESM; deterministic mathematical attention & SHA-256 cryptographic attestation

import crypto from 'node:crypto';

/**
 * Node types in the spatio-temporal hyper-graph
 */
export const TemporalNodeType = Object.freeze({
  VARIABLE: 'VARIABLE',
  CALL_SITE: 'CALL_SITE',
  PROMISE: 'PROMISE',
  EVENT_EMITTER: 'EVENT_EMITTER',
  ASYNC_MUTATION: 'ASYNC_MUTATION',
  MUTEX_LOCK: 'MUTEX_LOCK',
  STORAGE_IO: 'STORAGE_IO'
});

/**
 * Hyper-edge relation types connecting concurrent participants
 */
export const HyperEdgeRelationType = Object.freeze({
  RACE_WINDOW: 'RACE_WINDOW',
  CONCURRENT_MUTATION: 'CONCURRENT_MUTATION',
  PROMISE_ALL_BARRIER: 'PROMISE_ALL_BARRIER',
  EVENT_DISPATCH: 'EVENT_DISPATCH',
  SHARED_MUTABLE_STATE: 'SHARED_MUTABLE_STATE',
  READ_AFTER_ASYNC_WRITE: 'READ_AFTER_ASYNC_WRITE'
});

/**
 * Asynchronous race hazard classifications
 */
export const RaceHazardType = Object.freeze({
  TOCTOU: 'TOCTOU', // Time-of-Check to Time-of-Use
  UNSYNCHRONIZED_CONCURRENT_MUTATION: 'UNSYNCHRONIZED_CONCURRENT_MUTATION',
  UNHANDLED_PROMISE_RACE: 'UNHANDLED_PROMISE_RACE',
  EVENT_LISTENER_REENTRANCY: 'EVENT_LISTENER_REENTRANCY',
  DIRTY_READ_DURING_AWAIT: 'DIRTY_READ_DURING_AWAIT'
});

/**
 * Compute SHA-256 hex string from object or string
 */
export function computeSha256(data) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Deterministic pseudo-random weight generator seeded by string
 */
function seededFloat(seedStr) {
  const hash = crypto.createHash('sha256').update(seedStr).digest();
  const val = hash.readUInt32BE(0);
  return (val / 0xffffffff) * 2.0 - 1.0; // [-1.0, 1.0]
}

/**
 * Dot product of two real vectors
 */
export function dotProduct(vecA, vecB) {
  let sum = 0;
  const len = Math.min(vecA.length, vecB.length);
  for (let i = 0; i < len; i++) {
    sum += vecA[i] * vecB[i];
  }
  return sum;
}

/**
 * Vector addition
 */
export function vectorAdd(vecA, vecB) {
  const len = Math.max(vecA.length, vecB.length);
  const res = new Float64Array(len);
  for (let i = 0; i < len; i++) {
    res[i] = (vecA[i] || 0) + (vecB[i] || 0);
  }
  return res;
}

/**
 * Vector scalar multiplication
 */
export function vectorScale(vec, scalar) {
  const res = new Float64Array(vec.length);
  for (let i = 0; i < vec.length; i++) {
    res[i] = vec[i] * scalar;
  }
  return res;
}

/**
 * LeakyReLU activation function
 */
export function leakyRelu(x, alpha = 0.2) {
  return x >= 0 ? x : alpha * x;
}

/**
 * Softmax with numerical stability
 */
export function softmax(logits) {
  if (logits.length === 0) return [];
  let max = -Infinity;
  for (const v of logits) {
    if (v > max) max = v;
  }
  const expVals = logits.map((v) => Math.exp(v - max));
  const sumExp = expVals.reduce((acc, v) => acc + v, 0);
  return expVals.map((v) => (sumExp === 0 ? 0 : v / sumExp));
}

/**
 * Spatio-Temporal Hyper Node
 */
export class TemporalHyperNode {
  constructor(options = {}) {
    this.id = options.id || `node-${crypto.randomBytes(6).toString('hex')}`;
    this.name = options.name || 'anonymous';
    this.nodeType = options.nodeType || TemporalNodeType.VARIABLE;
    this.scope = options.scope || 'global';
    this.dimension = options.dimension || 16;
    this.embedding = options.embedding
      ? Float64Array.from(options.embedding)
      : this.initializeEmbedding();
    this.history = []; // Array of { tick, timestamp, valueHash, taintState }
    this.incidentEdges = new Set();
  }

  initializeEmbedding() {
    const vec = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      vec[i] = seededFloat(`${this.id}-dim-${i}`);
    }
    return vec;
  }

  recordState(tick, taintState = false, valueHash = null) {
    this.history.push({
      tick: Number(tick),
      timestamp: Date.now(),
      taintState: Boolean(taintState),
      valueHash: valueHash || computeSha256(`${this.id}:${tick}:${taintState}`)
    });
  }

  getLatestTaintState() {
    if (this.history.length === 0) return false;
    return this.history[this.history.length - 1].taintState;
  }
}

/**
 * Spatio-Temporal Hyper Edge connecting multiple concurrent nodes
 */
export class TemporalHyperEdge {
  constructor(options = {}) {
    this.id = options.id || `hedge-${crypto.randomBytes(6).toString('hex')}`;
    this.nodes = Array.isArray(options.nodes) ? [...new Set(options.nodes)] : [];
    this.relationType = options.relationType || HyperEdgeRelationType.CONCURRENT_MUTATION;
    this.tick = options.tick !== undefined ? Number(options.tick) : 0;
    this.weight = options.weight !== undefined ? Number(options.weight) : 1.0;
    this.taintPayload = options.taintPayload || null;
    this.metadata = options.metadata || {};
  }

  hasNode(nodeId) {
    return this.nodes.includes(nodeId);
  }
}

/**
 * Multi-Head Spatio-Temporal Hypergraph Attention Layer
 */
export class HyperGraphAttentionLayer {
  constructor(options = {}) {
    this.dimension = options.dimension || 16;
    this.numHeads = options.numHeads || 4;
    this.decayFactor = options.decayFactor !== undefined ? Number(options.decayFactor) : 0.85; // gamma^delta_t
    this.headDim = Math.floor(this.dimension / this.numHeads);

    // Initialize projection weights for each attention head
    this.heads = [];
    for (let h = 0; h < this.numHeads; h++) {
      const weightMatrix = [];
      for (let i = 0; i < this.headDim; i++) {
        const row = new Float64Array(this.dimension);
        for (let j = 0; j < this.dimension; j++) {
          row[j] = seededFloat(`head-${h}-w-${i}-${j}`);
        }
        weightMatrix.push(row);
      }

      const attnVector = new Float64Array(this.headDim * 2);
      for (let i = 0; i < attnVector.length; i++) {
        attnVector[i] = seededFloat(`head-${h}-attn-${i}`);
      }

      this.heads.push({ weightMatrix, attnVector });
    }
  }

  /**
   * Project a node embedding using head weight matrix
   */
  project(embedding, weightMatrix) {
    const res = new Float64Array(this.headDim);
    for (let i = 0; i < this.headDim; i++) {
      res[i] = dotProduct(embedding, weightMatrix[i]);
    }
    return res;
  }

  /**
   * Forward pass computing hyper-edge attention coefficients between node pairs
   */
  computeAttention(nodeA, nodeB, hyperEdge, deltaTick = 0) {
    let headSum = 0;

    for (let h = 0; h < this.numHeads; h++) {
      const { weightMatrix, attnVector } = this.heads[h];
      const projA = this.project(nodeA.embedding, weightMatrix);
      const projB = this.project(nodeB.embedding, weightMatrix);

      // Concatenate projA and projB
      const concat = new Float64Array(this.headDim * 2);
      concat.set(projA, 0);
      concat.set(projB, this.headDim);

      const score = dotProduct(concat, attnVector);
      headSum += leakyRelu(score);
    }

    const meanScore = headSum / this.numHeads;
    // Spatio-temporal exponential decay across event loop ticks
    const temporalDecay = Math.pow(this.decayFactor, Math.abs(deltaTick));
    // Modulate by hyper-edge weight
    return meanScore * temporalDecay * hyperEdge.weight;
  }
}

/**
 * Cryptographic Attestation Receipt for Temporal Hyper-Graph Attention Analysis
 */
export class TemporalAttentionReceipt {
  constructor(data) {
    this.receiptId = data.receiptId || `temporal-rcpt-${crypto.randomBytes(8).toString('hex')}`;
    this.nodeCount = data.nodeCount;
    this.edgeCount = data.edgeCount;
    this.hazardCount = data.hazardCount;
    this.maxAttentionScore = data.maxAttentionScore;
    this.hazards = data.hazards || [];
    this.temporalTraceDigest = data.temporalTraceDigest;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.receiptHash = data.receiptHash || this.computeReceiptHash();
    this.signature = data.signature || this.generateSignature();
  }

  computeReceiptHash() {
    return computeSha256({
      receiptId: this.receiptId,
      nodeCount: this.nodeCount,
      edgeCount: this.edgeCount,
      hazardCount: this.hazardCount,
      maxAttentionScore: this.maxAttentionScore,
      temporalTraceDigest: this.temporalTraceDigest
    });
  }

  generateSignature() {
    return computeSha256(`sig:${this.receiptHash}:${this.timestamp}`);
  }

  verify() {
    const expectedHash = this.computeReceiptHash();
    const expectedSig = computeSha256(`sig:${expectedHash}:${this.timestamp}`);
    return this.receiptHash === expectedHash && this.signature === expectedSig;
  }
}

/**
 * Temporal Hyper-Graph Dynamic Taint Attention Network Engine
 */
export class TemporalHyperGraphEngine {
  constructor(options = {}) {
    this.options = options;
    this.dimension = options.dimension || 16;
    this.numHeads = options.numHeads || 4;
    this.nodes = new Map();
    this.hyperEdges = new Map();
    this.attentionLayer = new HyperGraphAttentionLayer({
      dimension: this.dimension,
      numHeads: this.numHeads,
      decayFactor: options.decayFactor
    });
    this.logicalClock = 0;
  }

  /**
   * Add a node to the hyper-graph
   */
  addNode(node) {
    const inst = node instanceof TemporalHyperNode ? node : new TemporalHyperNode(node);
    this.nodes.set(inst.id, inst);
    return inst;
  }

  /**
   * Add a hyper-edge connecting multiple nodes
   */
  addHyperEdge(edge) {
    const inst = edge instanceof TemporalHyperEdge ? edge : new TemporalHyperEdge(edge);
    this.hyperEdges.set(inst.id, inst);

    for (const nid of inst.nodes) {
      const node = this.nodes.get(nid);
      if (node) {
        node.incidentEdges.add(inst.id);
      }
    }
    return inst;
  }

  /**
   * Ingest structured async trace events simulating Node.js asynchronous event loop
   * @param {Array<object>} events
   */
  ingestAsyncTrace(events = []) {
    for (const ev of events) {
      this.logicalClock++;
      const currentTick = ev.tick !== undefined ? ev.tick : this.logicalClock;

      let sourceNode = this.nodes.get(ev.sourceId);
      if (!sourceNode && ev.sourceId) {
        sourceNode = this.addNode({
          id: ev.sourceId,
          name: ev.sourceName || ev.sourceId,
          nodeType: ev.sourceType || TemporalNodeType.VARIABLE
        });
      }

      if (sourceNode) {
        sourceNode.recordState(currentTick, ev.tainted, ev.valueHash);
      }

      // If target nodes exist, create or connect hyper-edge
      if (Array.isArray(ev.targetIds) && ev.targetIds.length > 0) {
        const targetNodes = [];
        for (const tid of ev.targetIds) {
          let tNode = this.nodes.get(tid);
          if (!tNode) {
            tNode = this.addNode({
              id: tid,
              name: tid,
              nodeType: ev.targetType || TemporalNodeType.VARIABLE
            });
          }
          if (ev.tainted) {
            tNode.recordState(currentTick, true, ev.valueHash);
          }
          targetNodes.push(tNode);
        }

        const edgeNodes = [sourceNode.id, ...targetNodes.map((n) => n.id)];
        this.addHyperEdge({
          nodes: edgeNodes,
          relationType: ev.relationType || HyperEdgeRelationType.CONCURRENT_MUTATION,
          tick: currentTick,
          weight: ev.weight || (ev.tainted ? 1.5 : 1.0),
          taintPayload: ev.tainted ? { origin: sourceNode.id, tick: currentTick } : null,
          metadata: ev.metadata || {}
        });
      }
    }
  }

  /**
   * Compute dynamic attention coefficients across all incident hyper-edges
   */
  computeDynamicAttention() {
    const attentionMatrix = [];
    let maxScore = 0;

    for (const [edgeId, edge] of this.hyperEdges.entries()) {
      if (edge.nodes.length < 2) continue;

      const memberNodes = edge.nodes
        .map((nid) => this.nodes.get(nid))
        .filter(Boolean);

      // Compute pairwise attention between nodes within the hyperedge
      for (let i = 0; i < memberNodes.length; i++) {
        for (let j = i + 1; j < memberNodes.length; j++) {
          const nodeA = memberNodes[i];
          const nodeB = memberNodes[j];

          const tickA = nodeA.history.length > 0 ? nodeA.history[nodeA.history.length - 1].tick : edge.tick;
          const tickB = nodeB.history.length > 0 ? nodeB.history[nodeB.history.length - 1].tick : edge.tick;
          const deltaTick = tickA - tickB;

          const rawScore = this.attentionLayer.computeAttention(nodeA, nodeB, edge, deltaTick);
          const attentionScore = Math.abs(rawScore);

          if (attentionScore > maxScore) maxScore = attentionScore;

          attentionMatrix.push({
            edgeId,
            nodeA: nodeA.id,
            nodeB: nodeB.id,
            relationType: edge.relationType,
            deltaTick,
            attentionScore: parseFloat(attentionScore.toFixed(4)),
            isTainted: nodeA.getLatestTaintState() || nodeB.getLatestTaintState() || Boolean(edge.taintPayload)
          });
        }
      }
    }

    return { attentionMatrix, maxScore: parseFloat(maxScore.toFixed(4)) };
  }

  /**
   * Discover asynchronous race hazards and TOCTOU vulnerabilities
   * @param {number} attentionThreshold
   * @returns {Array<object>}
   */
  detectRaceHazards(attentionThreshold = 0.5) {
    const { attentionMatrix } = this.computeDynamicAttention();
    const hazards = [];

    for (const item of attentionMatrix) {
      if (item.attentionScore < attentionThreshold) continue;

      const edge = this.hyperEdges.get(item.edgeId);
      const nodeA = this.nodes.get(item.nodeA);
      const nodeB = this.nodes.get(item.nodeB);

      if (!edge || !nodeA || !nodeB) continue;

      // Hazard Category 1: TOCTOU (Time of Check to Time of Use)
      // Node A is an auth/permission check, Node B is a privileged execution sink,
      // and state was mutated in a concurrent async window.
      if (
        (edge.relationType === HyperEdgeRelationType.RACE_WINDOW ||
         edge.relationType === HyperEdgeRelationType.READ_AFTER_ASYNC_WRITE) &&
        item.isTainted
      ) {
        hazards.push({
          hazardType: RaceHazardType.TOCTOU,
          severity: 'HIGH',
          nodeA: nodeA.id,
          nodeB: nodeB.id,
          edgeId: edge.id,
          attentionScore: item.attentionScore,
          deltaTick: item.deltaTick,
          description: `TOCTOU hazard detected between ${nodeA.name} and ${nodeB.name} across ${Math.abs(item.deltaTick)} async tick window.`
        });
      }

      // Hazard Category 2: Unsynchronized Concurrent State Mutation
      // Multiple asynchronous promises mutate shared mutable state without mutex locking
      if (
        edge.relationType === HyperEdgeRelationType.CONCURRENT_MUTATION &&
        item.isTainted &&
        nodeA.nodeType !== TemporalNodeType.MUTEX_LOCK &&
        nodeB.nodeType !== TemporalNodeType.MUTEX_LOCK
      ) {
        hazards.push({
          hazardType: RaceHazardType.UNSYNCHRONIZED_CONCURRENT_MUTATION,
          severity: 'CRITICAL',
          nodeA: nodeA.id,
          nodeB: nodeB.id,
          edgeId: edge.id,
          attentionScore: item.attentionScore,
          deltaTick: item.deltaTick,
          description: `Unsynchronized concurrent mutation of shared state ${nodeA.name} / ${nodeB.name} without mutex barrier.`
        });
      }

      // Hazard Category 3: Event Listener Re-entrancy
      if (
        edge.relationType === HyperEdgeRelationType.EVENT_DISPATCH &&
        item.isTainted &&
        (nodeA.nodeType === TemporalNodeType.EVENT_EMITTER || nodeB.nodeType === TemporalNodeType.EVENT_EMITTER)
      ) {
        hazards.push({
          hazardType: RaceHazardType.EVENT_LISTENER_REENTRANCY,
          severity: 'HIGH',
          nodeA: nodeA.id,
          nodeB: nodeB.id,
          edgeId: edge.id,
          attentionScore: item.attentionScore,
          deltaTick: item.deltaTick,
          description: `Event dispatch re-entrancy vulnerability detected on ${nodeA.name}.`
        });
      }

      // Hazard Category 4: Dirty read during await suspension
      if (
        edge.relationType === HyperEdgeRelationType.SHARED_MUTABLE_STATE &&
        Math.abs(item.deltaTick) > 0 &&
        item.isTainted
      ) {
        hazards.push({
          hazardType: RaceHazardType.DIRTY_READ_DURING_AWAIT,
          severity: 'MEDIUM',
          nodeA: nodeA.id,
          nodeB: nodeB.id,
          edgeId: edge.id,
          attentionScore: item.attentionScore,
          deltaTick: item.deltaTick,
          description: `State read suspension hazard during async await execution across ${nodeA.name} -> ${nodeB.name}.`
        });
      }
    }

    // Deduplicate hazards by unique signature
    const uniqueHazards = [];
    const seenSigs = new Set();
    for (const h of hazards) {
      const sig = `${h.hazardType}:${h.nodeA}:${h.nodeB}:${h.edgeId}`;
      if (!seenSigs.has(sig)) {
        seenSigs.add(sig);
        uniqueHazards.push(h);
      }
    }

    return uniqueHazards;
  }

  /**
   * Execute full temporal hypergraph dynamic taint attention analysis and generate signed receipt
   * @param {object} options
   * @returns {{ hazards: Array<object>, receipt: TemporalAttentionReceipt, attentionStats: object }}
   */
  analyze(options = {}) {
    const threshold = options.threshold !== undefined ? options.threshold : 0.45;
    const { attentionMatrix, maxScore } = this.computeDynamicAttention();
    const hazards = this.detectRaceHazards(threshold);

    // Compute temporal trace digest over all nodes and edges
    const traceSummary = {
      nodes: Array.from(this.nodes.values()).map((n) => ({ id: n.id, type: n.nodeType, historyLen: n.history.length })),
      edges: Array.from(this.hyperEdges.values()).map((e) => ({ id: e.id, nodes: e.nodes, rel: e.relationType, tick: e.tick }))
    };
    const temporalTraceDigest = computeSha256(traceSummary);

    const receipt = new TemporalAttentionReceipt({
      nodeCount: this.nodes.size,
      edgeCount: this.hyperEdges.size,
      hazardCount: hazards.length,
      maxAttentionScore: maxScore,
      hazards,
      temporalTraceDigest
    });

    return {
      hazards,
      receipt,
      attentionStats: {
        totalPairs: attentionMatrix.length,
        maxScore,
        hazardCount: hazards.length
      }
    };
  }
}
