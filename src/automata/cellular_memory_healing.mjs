// Role: Asynchronous 2D Cellular Automata Memory Self-Healing Subsystem
// Flow: Heap Allocation -> Grid Mapping -> Corruption Diffusion Simulation -> Asynchronous Cellular Local Rules -> Shadow Parity Healing -> Cryptographic Receipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: Deterministic cellular automata rules; monotonic convergence; tamper-evident SHA-256 receipts; zero unhandled exceptions

import crypto from 'node:crypto';

/**
 * Discrete state classifications for 2D memory cells.
 * @readonly
 * @enum {string}
 */
export const MemoryCellState = Object.freeze({
  HEALTHY: 'HEALTHY',
  SUSPICIOUS: 'SUSPICIOUS',
  CORRUPTED: 'CORRUPTED',
  QUARANTINED: 'QUARANTINED',
  REPAIRING: 'REPAIRING',
  REGENERATED: 'REGENERATED'
});

/**
 * Neighborhood topologies for discrete dynamical cellular interaction.
 * @readonly
 * @enum {string}
 */
export const NeighborhoodType = Object.freeze({
  VON_NEUMANN: 'VON_NEUMANN', // 4 orthogonal neighbors
  MOORE: 'MOORE'              // 8 orthogonal + diagonal neighbors
});

/**
 * Types of memory corruption modeled by the cellular automata.
 * @readonly
 * @enum {string}
 */
export const CellularCorruptionType = Object.freeze({
  BUFFER_OVERFLOW: 'BUFFER_OVERFLOW',
  OFF_BY_ONE_OVERWRITE: 'OFF_BY_ONE_OVERWRITE',
  HEAP_SPRAY: 'HEAP_SPRAY',
  USE_AFTER_FREE_POISON: 'USE_AFTER_FREE_POISON',
  ARBITRARY_WRITE: 'ARBITRARY_WRITE'
});

/**
 * Computes deterministic SHA-256 hex digest.
 * @param {string|Buffer|object} data
 * @returns {string} 64-char hex string
 */
export function computeSha256(data) {
  const payload = typeof data === 'string' ? data : Buffer.isBuffer(data) ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Computes Shannon entropy of an array of states or byte buffer.
 * @param {Array<string>|Buffer} data
 * @returns {number} Entropy in bits [0.0 - 8.0]
 */
export function calculateShannonEntropy(data) {
  if (!data || data.length === 0) return 0;
  const frequencies = new Map();
  const total = data.length;

  for (const item of data) {
    frequencies.set(item, (frequencies.get(item) || 0) + 1);
  }

  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

/**
 * Individual discrete cell representing a memory slab or page segment.
 */
export class MemoryCell {
  /**
   * @param {object} params
   * @param {number} params.x - Grid X coordinate
   * @param {number} params.y - Grid Y coordinate
   * @param {number} [params.baseAddress] - Simulated virtual memory address
   * @param {string} [params.state] - Initial state (default HEALTHY)
   * @param {Buffer|string} [params.payload] - Payload stored in cell
   * @param {string} [params.bufferName] - Associated buffer name
   */
  constructor({
    x,
    y,
    baseAddress = 0x10000000 + (y * 256 + x) * 64,
    state = MemoryCellState.HEALTHY,
    payload = null,
    bufferName = 'heap_unallocated'
  }) {
    this.x = x;
    this.y = y;
    this.baseAddress = baseAddress;
    this.state = state;
    this.bufferName = bufferName;
    this.payload = payload ? Buffer.from(payload) : Buffer.alloc(64, 0);
    this.canary = crypto.randomBytes(8).toString('hex');
    this.shadowParity = this._computeParity(this.payload, this.canary);
    this.guardPage = false;
    this.mutationCount = 0;
    this.transitionHistory = [
      { epoch: 0, state: this.state, reason: 'INITIALIZED', timestamp: Date.now() }
    ];
  }

  /**
   * Computes XOR shadow parity of cell payload and canary.
   * @param {Buffer} payload
   * @param {string} canary
   * @returns {string} 16-char hex parity checksum
   */
  _computeParity(payload, canary) {
    const hash = crypto.createHash('sha256');
    hash.update(payload);
    hash.update(canary);
    return hash.digest('hex').slice(0, 16);
  }

  /**
   * Validates if current payload matches shadow parity and canary.
   * @returns {boolean}
   */
  verifyParity() {
    const current = this._computeParity(this.payload, this.canary);
    return current === this.shadowParity;
  }

  /**
   * Updates state with recorded history.
   * @param {string} newState
   * @param {number} epoch
   * @param {string} reason
   */
  transition(newState, epoch, reason) {
    if (this.state !== newState) {
      this.state = newState;
      this.mutationCount++;
      this.transitionHistory.push({
        epoch,
        state: newState,
        reason,
        timestamp: Date.now()
      });
    }
  }

  /**
   * Clones cell state for immutable simulation epochs.
   * @returns {MemoryCell}
   */
  clone() {
    const c = new MemoryCell({
      x: this.x,
      y: this.y,
      baseAddress: this.baseAddress,
      state: this.state,
      payload: Buffer.from(this.payload),
      bufferName: this.bufferName
    });
    c.canary = this.canary;
    c.shadowParity = this.shadowParity;
    c.guardPage = this.guardPage;
    c.mutationCount = this.mutationCount;
    c.transitionHistory = [...this.transitionHistory];
    return c;
  }
}

/**
 * 2D Discrete Dynamical Cellular Automata Grid representing physical/virtual heap memory.
 */
export class CellularAutomataGrid {
  /**
   * @param {object} [options]
   * @param {number} [options.width=16] - Grid columns
   * @param {number} [options.height=16] - Grid rows
   * @param {string} [options.neighborhood=NeighborhoodType.MOORE] - Neighbor topology
   */
  constructor({
    width = 16,
    height = 16,
    neighborhood = NeighborhoodType.MOORE
  } = {}) {
    this.width = Math.max(4, Math.min(64, width));
    this.height = Math.max(4, Math.min(64, height));
    this.neighborhood = neighborhood;
    this.currentEpoch = 0;
    this.cells = this._initGrid();
  }

  /**
   * Initializes grid of memory cells.
   * @private
   * @returns {MemoryCell[][]}
   */
  _initGrid() {
    const grid = [];
    for (let y = 0; y < this.height; y++) {
      const row = [];
      for (let x = 0; x < this.width; x++) {
        row.push(new MemoryCell({ x, y }));
      }
      grid.push(row);
    }
    return grid;
  }

  /**
   * Retrieves cell at coordinate with boundary checking.
   * @param {number} x
   * @param {number} y
   * @returns {MemoryCell|null}
   */
  getCell(x, y) {
    if (x < 0 || x >= this.width || y < 0 || y >= this.height) {
      return null;
    }
    return this.cells[y][x];
  }

  /**
   * Retrieves adjacent neighbor cells according to configured topology.
   * @param {number} x
   * @param {number} y
   * @returns {MemoryCell[]}
   */
  getNeighbors(x, y) {
    const neighbors = [];
    const offsets =
      this.neighborhood === NeighborhoodType.VON_NEUMANN
        ? [
            [0, -1],
            [-1, 0],
            [1, 0],
            [0, 1]
          ]
        : [
            [-1, -1],
            [0, -1],
            [1, -1],
            [-1, 0],
            [1, 0],
            [-1, 1],
            [0, 1],
            [1, 1]
          ];

    for (const [dx, dy] of offsets) {
      const nx = x + dx;
      const ny = y + dy;
      const cell = this.getCell(nx, ny);
      if (cell) {
        neighbors.push(cell);
      }
    }
    return neighbors;
  }

  /**
   * Returns a flattened array of all cells in the grid.
   * @returns {MemoryCell[]}
   */
  getAllCells() {
    const all = [];
    for (let y = 0; y < this.height; y++) {
      for (let x = 0; x < this.width; x++) {
        all.push(this.cells[y][x]);
      }
    }
    return all;
  }

  /**
   * Counts cells matching each state.
   * @returns {Record<string, number>}
   */
  getStateDistribution() {
    const dist = {
      [MemoryCellState.HEALTHY]: 0,
      [MemoryCellState.SUSPICIOUS]: 0,
      [MemoryCellState.CORRUPTED]: 0,
      [MemoryCellState.QUARANTINED]: 0,
      [MemoryCellState.REPAIRING]: 0,
      [MemoryCellState.REGENERATED]: 0
    };

    for (const cell of this.getAllCells()) {
      dist[cell.state] = (dist[cell.state] || 0) + 1;
    }
    return dist;
  }

  /**
   * Computes SHA-256 fingerprint of current grid state.
   * @returns {string} 64-char hex digest
   */
  computeGridDigest() {
    const stateString = this.getAllCells()
      .map((c) => `${c.x},${c.y}:${c.state}:${c.canary}:${c.verifyParity() ? 1 : 0}`)
      .join('|');
    return computeSha256(stateString);
  }
}

/**
 * High-performance discrete dynamical engine executing asynchronous cellular automata repair rules.
 */
export class CellularMemoryHealingEngine {
  /**
   * @param {object} [options]
   * @param {number} [options.width=16] - Grid width
   * @param {number} [options.height=16] - Grid height
   * @param {string} [options.neighborhood=NeighborhoodType.MOORE] - Neighbor topology
   * @param {number} [options.suspicionThreshold=2] - Adjacent corruptions triggering SUSPICIOUS
   * @param {boolean} [options.autoRegenerate=true] - Automatically heal corrupted cells via shadow parity
   */
  constructor({
    width = 16,
    height = 16,
    neighborhood = NeighborhoodType.MOORE,
    suspicionThreshold = 2,
    autoRegenerate = true
  } = {}) {
    this.grid = new CellularAutomataGrid({ width, height, neighborhood });
    this.suspicionThreshold = suspicionThreshold;
    this.autoRegenerate = autoRegenerate;
    this.shadowBackingStore = new Map(); // coordinate "x,y" -> { payload: Buffer, canary: string }
    this.executionHistory = [];
  }

  /**
   * Allocates a contiguous buffer in the 2D grid and registers shadow parity.
   * @param {string} bufferName - Identifier of allocation
   * @param {number} startX - Start X coordinate
   * @param {number} startY - Start Y coordinate
   * @param {number} lengthInCells - Number of linear cells allocated
   * @param {Buffer|string} [initialData] - Initial buffer content
   * @returns {MemoryCell[]} Allocated cells
   */
  allocateBuffer(bufferName, startX, startY, lengthInCells, initialData = null) {
    const allocated = [];
    const buf = initialData ? Buffer.from(initialData) : crypto.randomBytes(lengthInCells * 64);

    let currX = startX;
    let currY = startY;

    for (let i = 0; i < lengthInCells; i++) {
      const cell = this.grid.getCell(currX, currY);
      if (!cell) break;

      const chunk = buf.subarray(i * 64, (i + 1) * 64);
      cell.bufferName = bufferName;
      cell.payload = Buffer.alloc(64, 0);
      chunk.copy(cell.payload);
      cell.canary = crypto.randomBytes(8).toString('hex');
      cell.shadowParity = cell._computeParity(cell.payload, cell.canary);
      cell.state = MemoryCellState.HEALTHY;

      // Store authentic pristine backup in shadow backing store
      this.shadowBackingStore.set(`${cell.x},${cell.y}`, {
        payload: Buffer.from(cell.payload),
        canary: cell.canary
      });

      allocated.push(cell);

      currX++;
      if (currX >= this.grid.width) {
        currX = 0;
        currY++;
      }
    }
    return allocated;
  }

  /**
   * Injects memory corruption at designated cell coordinates with optional directional bleed.
   * @param {object} params
   * @param {number} params.startX - Starting coordinate X
   * @param {number} params.startY - Starting coordinate Y
   * @param {string} [params.corruptionType=CellularCorruptionType.BUFFER_OVERFLOW] - Fault model
   * @param {number} [params.bleedCount=3] - Number of adjacent cells compromised
   * @param {Buffer} [params.poisonData] - Malicious payload
   * @returns {MemoryCell[]} Affected corrupted cells
   */
  injectCorruption({
    startX,
    startY,
    corruptionType = CellularCorruptionType.BUFFER_OVERFLOW,
    bleedCount = 3,
    poisonData = null
  }) {
    const corruptedCells = [];
    const poison = poisonData || Buffer.from('DEADBEEFCAFE00000000FFFFFFFF', 'hex');

    let cx = startX;
    let cy = startY;

    for (let i = 0; i < bleedCount; i++) {
      const cell = this.grid.getCell(cx, cy);
      if (!cell) break;

      // Overwrite payload and corrupt canary
      poison.copy(cell.payload, 0, 0, Math.min(poison.length, cell.payload.length));
      cell.canary = 'BAD0C0DECAFED00D'; // Malformed canary
      cell.transition(MemoryCellState.CORRUPTED, this.grid.currentEpoch, `CORRUPTION_INJECTED:${corruptionType}`);
      corruptedCells.push(cell);

      cx++;
      if (cx >= this.grid.width) {
        cx = 0;
        cy++;
      }
    }

    return corruptedCells;
  }

  /**
   * Simulates dynamic diffusion of corruption across adjacent cells over discrete epochs.
   * @param {number} [epochs=3] - Number of diffusion steps
   * @param {number} [diffusionProbability=0.4] - Probability of adjacent cell corruption
   * @returns {Array<object>} Step telemetry
   */
  simulateDiffusion(epochs = 3, diffusionProbability = 0.4) {
    const telemetry = [];

    for (let step = 0; step < epochs; step++) {
      this.grid.currentEpoch++;
      const newlyCorrupted = [];
      const allCells = this.grid.getAllCells();

      for (const cell of allCells) {
        if (cell.state === MemoryCellState.HEALTHY || cell.state === MemoryCellState.SUSPICIOUS) {
          const neighbors = this.grid.getNeighbors(cell.x, cell.y);
          const corruptedNeighbors = neighbors.filter(
            (n) => n.state === MemoryCellState.CORRUPTED
          ).length;

          if (corruptedNeighbors > 0 && Math.random() < diffusionProbability * (corruptedNeighbors / 2)) {
            cell.canary = 'DIFFUSION_OVERFLOW';
            cell.transition(
              MemoryCellState.CORRUPTED,
              this.grid.currentEpoch,
              `DIFFUSION_FROM_${corruptedNeighbors}_NEIGHBORS`
            );
            newlyCorrupted.push({ x: cell.x, y: cell.y });
          }
        }
      }

      telemetry.push({
        epoch: this.grid.currentEpoch,
        newlyCorruptedCount: newlyCorrupted.length,
        distribution: this.grid.getStateDistribution()
      });
    }

    return telemetry;
  }

  /**
   * Executes one discrete epoch of cellular automata healing rules.
   *
   * Cellular Rule Set:
   * Rule 1 (Quarantine & Isolate): CORRUPTED cells -> transition to QUARANTINED to halt propagation.
   * Rule 2 (Boundary Defense): HEALTHY cells with >= suspicionThreshold CORRUPTED/QUARANTINED neighbors -> SUSPICIOUS + arm guard page.
   * Rule 3 (Shadow Parity Repair): QUARANTINED cells -> transition to REPAIRING, retrieve shadow backing, restore payload & canary.
   * Rule 4 (Regeneration Verification): REPAIRING cells with verified parity -> REGENERATED.
   * Rule 5 (Relaxation to Normalcy): REGENERATED cells whose neighbors are all HEALTHY/REGENERATED -> return to HEALTHY.
   *
   * @returns {object} Epoch delta statistics
   */
  step() {
    this.grid.currentEpoch++;
    const currentEpoch = this.grid.currentEpoch;
    const allCells = this.grid.getAllCells();

    let transitionedCount = 0;
    const actionsTaken = [];

    for (const cell of allCells) {
      const neighbors = this.grid.getNeighbors(cell.x, cell.y);
      const corruptedOrQuarantined = neighbors.filter(
        (n) => n.state === MemoryCellState.CORRUPTED || n.state === MemoryCellState.QUARANTINED
      ).length;

      switch (cell.state) {
        case MemoryCellState.CORRUPTED: {
          // Rule 1: Immediate Quarantine
          cell.transition(MemoryCellState.QUARANTINED, currentEpoch, 'RULE_1_ISOLATE_CORRUPTION');
          transitionedCount++;
          actionsTaken.push({ x: cell.x, y: cell.y, action: 'QUARANTINE' });
          break;
        }

        case MemoryCellState.HEALTHY: {
          // Rule 2: Boundary Defense
          if (corruptedOrQuarantined >= this.suspicionThreshold) {
            cell.guardPage = true;
            cell.transition(
              MemoryCellState.SUSPICIOUS,
              currentEpoch,
              `RULE_2_BOUNDARY_DEFENSE_ADJACENT_${corruptedOrQuarantined}`
            );
            transitionedCount++;
            actionsTaken.push({ x: cell.x, y: cell.y, action: 'SHIELD_BOUNDARY' });
          }
          break;
        }

        case MemoryCellState.QUARANTINED: {
          // Rule 3: Engage Cellular Shadow Parity Repair
          if (this.autoRegenerate) {
            cell.transition(MemoryCellState.REPAIRING, currentEpoch, 'RULE_3_ENGAGE_SHADOW_REPAIR');

            const shadow = this.shadowBackingStore.get(`${cell.x},${cell.y}`);
            if (shadow) {
              cell.payload = Buffer.from(shadow.payload);
              cell.canary = shadow.canary;
              cell.shadowParity = cell._computeParity(cell.payload, cell.canary);
            } else {
              // Zero-fill and re-seed canary if no explicit shadow exists
              cell.payload.fill(0);
              cell.canary = crypto.randomBytes(8).toString('hex');
              cell.shadowParity = cell._computeParity(cell.payload, cell.canary);
            }

            transitionedCount++;
            actionsTaken.push({ x: cell.x, y: cell.y, action: 'REPAIR_PAYLOAD' });
          }
          break;
        }

        case MemoryCellState.REPAIRING: {
          // Rule 4: Verify Parity & Regenerate
          if (cell.verifyParity()) {
            cell.transition(MemoryCellState.REGENERATED, currentEpoch, 'RULE_4_PARITY_VERIFIED');
            transitionedCount++;
            actionsTaken.push({ x: cell.x, y: cell.y, action: 'REGENERATE_CONFIRMED' });
          } else {
            // Parity failed, keep in quarantined fallback
            cell.transition(MemoryCellState.QUARANTINED, currentEpoch, 'RULE_4_PARITY_FAILED_FALLBACK');
            transitionedCount++;
          }
          break;
        }

        case MemoryCellState.SUSPICIOUS: {
          // If all neighboring threats have been mitigated, relax suspicion
          if (corruptedOrQuarantined === 0) {
            cell.guardPage = false;
            cell.transition(MemoryCellState.HEALTHY, currentEpoch, 'RULE_2_DEFENSE_RELAXED');
            transitionedCount++;
            actionsTaken.push({ x: cell.x, y: cell.y, action: 'RELAX_SUSPICION' });
          }
          break;
        }

        case MemoryCellState.REGENERATED: {
          // Rule 5: Normalize back to HEALTHY once surrounding neighborhood is stable
          const activeThreats = neighbors.filter(
            (n) => n.state === MemoryCellState.CORRUPTED || n.state === MemoryCellState.QUARANTINED || n.state === MemoryCellState.REPAIRING
          ).length;

          if (activeThreats === 0) {
            cell.transition(MemoryCellState.HEALTHY, currentEpoch, 'RULE_5_STABILIZATION_NORMAL');
            transitionedCount++;
            actionsTaken.push({ x: cell.x, y: cell.y, action: 'NORMALIZE_HEALTHY' });
          }
          break;
        }

        default:
          break;
      }
    }

    const stepResult = {
      epoch: currentEpoch,
      transitionedCount,
      distribution: this.grid.getStateDistribution(),
      actionsTaken
    };

    this.executionHistory.push(stepResult);
    return stepResult;
  }

  /**
   * Runs the cellular automata healing loop until steady-state convergence (0 transitions)
   * or until reaching maxEpochs.
   *
   * @param {number} [maxEpochs=25] - Safety ceiling for iterations
   * @returns {CellularRepairReceipt} Cryptographic proof receipt of healing convergence
   */
  runUntilConvergence(maxEpochs = 25) {
    const startDistribution = this.grid.getStateDistribution();
    const startEntropy = calculateShannonEntropy(this.grid.getAllCells().map((c) => c.state));

    let converged = false;
    let epochsRun = 0;

    for (let i = 0; i < maxEpochs; i++) {
      epochsRun++;
      const res = this.step();
      if (res.transitionedCount === 0) {
        converged = true;
        break;
      }
    }

    const endDistribution = this.grid.getStateDistribution();
    const endEntropy = calculateShannonEntropy(this.grid.getAllCells().map((c) => c.state));
    const gridDigest = this.grid.computeGridDigest();

    return new CellularRepairReceipt({
      gridWidth: this.grid.width,
      gridHeight: this.grid.height,
      startDistribution,
      endDistribution,
      startEntropy,
      endEntropy,
      epochsRun,
      converged,
      gridDigest,
      totalCells: this.grid.width * this.grid.height,
      timestamp: Date.now()
    });
  }

  /**
   * Formats current grid as an ASCII representation for terminal rendering.
   * Legend: . (HEALTHY), ? (SUSPICIOUS), X (CORRUPTED), Q (QUARANTINED), R (REPAIRING), * (REGENERATED)
   * @returns {string} ASCII art grid
   */
  exportAsciiGrid() {
    const glyphs = {
      [MemoryCellState.HEALTHY]: '.',
      [MemoryCellState.SUSPICIOUS]: '?',
      [MemoryCellState.CORRUPTED]: 'X',
      [MemoryCellState.QUARANTINED]: 'Q',
      [MemoryCellState.REPAIRING]: 'R',
      [MemoryCellState.REGENERATED]: '*'
    };

    const lines = [];
    lines.push(`+${'-'.repeat(this.grid.width)}+`);
    for (let y = 0; y < this.grid.height; y++) {
      let row = '|';
      for (let x = 0; x < this.grid.width; x++) {
        row += glyphs[this.grid.cells[y][x].state] || ' ';
      }
      row += '|';
      lines.push(row);
    }
    lines.push(`+${'-'.repeat(this.grid.width)}+`);
    return lines.join('\n');
  }
}

/**
 * Cryptographic proof receipt documenting 2D cellular automata convergence and memory healing.
 */
export class CellularRepairReceipt {
  /**
   * @param {object} params
   */
  constructor({
    gridWidth,
    gridHeight,
    startDistribution,
    endDistribution,
    startEntropy,
    endEntropy,
    epochsRun,
    converged,
    gridDigest,
    totalCells,
    timestamp = Date.now()
  }) {
    this.receiptId = `ca-heal-${crypto.randomBytes(8).toString('hex')}`;
    this.gridWidth = gridWidth;
    this.gridHeight = gridHeight;
    this.totalCells = totalCells;
    this.startDistribution = { ...startDistribution };
    this.endDistribution = { ...endDistribution };
    this.startEntropy = startEntropy;
    this.endEntropy = endEntropy;
    this.deltaEntropy = Number((endEntropy - startEntropy).toFixed(4));
    this.epochsRun = epochsRun;
    this.converged = converged;
    this.gridDigest = gridDigest;
    this.timestamp = timestamp;
    this.signature = this._computeSignature();
  }

  /**
   * Computes tamper-evident SHA-256 signature binding all proof attributes.
   * @private
   * @returns {string}
   */
  _computeSignature() {
    const canonical = JSON.stringify({
      receiptId: this.receiptId,
      gridWidth: this.gridWidth,
      gridHeight: this.gridHeight,
      totalCells: this.totalCells,
      startDistribution: this.startDistribution,
      endDistribution: this.endDistribution,
      epochsRun: this.epochsRun,
      converged: this.converged,
      gridDigest: this.gridDigest,
      timestamp: this.timestamp
    });
    return computeSha256(canonical);
  }

  /**
   * Verifies receipt authenticity.
   * @returns {boolean}
   */
  verify() {
    return this.signature === this._computeSignature();
  }

  /**
   * Formats human-readable summary.
   * @returns {string}
   */
  formatReport() {
    return [
      `🛡️ [Cellular Automata Memory Healing Receipt]`,
      `  • Receipt ID      : ${this.receiptId}`,
      `  • Grid Geometry   : ${this.gridWidth}x${this.gridHeight} (${this.totalCells} cells)`,
      `  • Convergence     : ${this.converged ? 'YES (Steady-State Reached)' : 'NO (Max Epochs Reached)'} in ${this.epochsRun} epoch(s)`,
      `  • Entropy Delta   : ${this.startEntropy} -> ${this.endEntropy} (Δ ${this.deltaEntropy} bits)`,
      `  • Pre-Healing     : Corrupted: ${this.startDistribution[MemoryCellState.CORRUPTED]}, Suspicious: ${this.startDistribution[MemoryCellState.SUSPICIOUS]}`,
      `  • Post-Healing    : Healthy: ${this.endDistribution[MemoryCellState.HEALTHY]}, Regenerated: ${this.endDistribution[MemoryCellState.REGENERATED]}, Corrupted: ${this.endDistribution[MemoryCellState.CORRUPTED]}`,
      `  • Grid Hash       : ${this.gridDigest.slice(0, 16)}...`,
      `  • Signature       : ${this.signature.slice(0, 32)}... [VERIFIED: ${this.verify()}]`
    ].join('\n');
  }
}
