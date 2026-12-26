import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CellularMemoryHealingEngine,
  CellularAutomataGrid,
  MemoryCellState,
  NeighborhoodType,
  CellularCorruptionType,
  calculateShannonEntropy,
  CellularRepairReceipt
} from '../src/automata/cellular_memory_healing.mjs';

describe('Asynchronous 2D Cellular Automata Memory Self-Healing Suite', () => {
  it('initializes grid with correct dimensions and healthy cell default states', () => {
    const grid = new CellularAutomataGrid({ width: 8, height: 8 });
    assert.equal(grid.width, 8);
    assert.equal(grid.height, 8);
    assert.equal(grid.getAllCells().length, 64);

    const dist = grid.getStateDistribution();
    assert.equal(dist[MemoryCellState.HEALTHY], 64);
    assert.equal(dist[MemoryCellState.CORRUPTED], 0);

    // Boundary check
    assert.equal(grid.getCell(-1, 0), null);
    assert.equal(grid.getCell(8, 8), null);
    assert.ok(grid.getCell(0, 0));
  });

  it('correctly resolves Moore vs Von Neumann neighborhoods', () => {
    const gridMoore = new CellularAutomataGrid({
      width: 5,
      height: 5,
      neighborhood: NeighborhoodType.MOORE
    });
    const centerMoore = gridMoore.getNeighbors(2, 2);
    assert.equal(centerMoore.length, 8);

    const cornerMoore = gridMoore.getNeighbors(0, 0);
    assert.equal(cornerMoore.length, 3);

    const gridVon = new CellularAutomataGrid({
      width: 5,
      height: 5,
      neighborhood: NeighborhoodType.VON_NEUMANN
    });
    const centerVon = gridVon.getNeighbors(2, 2);
    assert.equal(centerVon.length, 4);

    const cornerVon = gridVon.getNeighbors(0, 0);
    assert.equal(cornerVon.length, 2);
  });

  it('allocates buffers and maintains shadow backing parity', () => {
    const engine = new CellularMemoryHealingEngine({ width: 8, height: 8 });
    const cells = engine.allocateBuffer('user_session', 1, 1, 4, 'INITIAL_AUTHENTIC_DATA');
    assert.equal(cells.length, 4);

    for (const cell of cells) {
      assert.equal(cell.state, MemoryCellState.HEALTHY);
      assert.equal(cell.bufferName, 'user_session');
      assert.equal(cell.verifyParity(), true);
    }
  });

  it('injects corruption, flags corrupted state and invalidates parity', () => {
    const engine = new CellularMemoryHealingEngine({ width: 8, height: 8 });
    engine.allocateBuffer('vulnerable_chunk', 2, 2, 4);

    const corrupted = engine.injectCorruption({
      startX: 2,
      startY: 2,
      corruptionType: CellularCorruptionType.BUFFER_OVERFLOW,
      bleedCount: 2
    });

    assert.equal(corrupted.length, 2);
    assert.equal(corrupted[0].state, MemoryCellState.CORRUPTED);
    assert.equal(corrupted[0].verifyParity(), false);

    const dist = engine.grid.getStateDistribution();
    assert.equal(dist[MemoryCellState.CORRUPTED], 2);
  });

  it('simulates diffusion over discrete epochs', () => {
    const engine = new CellularMemoryHealingEngine({ width: 8, height: 8 });
    engine.injectCorruption({ startX: 3, startY: 3, bleedCount: 1 });

    const telemetry = engine.simulateDiffusion(2, 0.9);
    assert.equal(telemetry.length, 2);
    assert.ok(telemetry[0].epoch >= 1);
  });

  it('executes cellular automata repair rules to reach convergence', () => {
    const engine = new CellularMemoryHealingEngine({
      width: 8,
      height: 8,
      suspicionThreshold: 1,
      autoRegenerate: true
    });

    engine.allocateBuffer('crypto_keys', 2, 2, 3, 'PRISTINE_KEY_MATERIAL');
    engine.injectCorruption({ startX: 2, startY: 2, bleedCount: 2 });

    const receipt = engine.runUntilConvergence(20);
    assert.ok(receipt instanceof CellularRepairReceipt);
    assert.equal(receipt.converged, true);
    assert.ok(receipt.epochsRun >= 2);
    assert.equal(receipt.endDistribution[MemoryCellState.CORRUPTED], 0);
    assert.equal(receipt.endDistribution[MemoryCellState.QUARANTINED], 0);
    assert.equal(receipt.verify(), true);

    const report = receipt.formatReport();
    assert.ok(report.includes('Cellular Automata Memory Healing Receipt'));
    assert.ok(report.includes('VERIFIED: true'));
  });

  it('exports valid ASCII visualization grid', () => {
    const engine = new CellularMemoryHealingEngine({ width: 6, height: 6 });
    engine.injectCorruption({ startX: 1, startY: 1, bleedCount: 1 });
    const ascii = engine.exportAsciiGrid();
    assert.ok(ascii.includes('+------+'));
    assert.ok(ascii.includes('X')); // CORRUPTED glyph
    assert.ok(ascii.includes('.')); // HEALTHY glyph
  });

  it('computes Shannon entropy correctly', () => {
    const zeroEntropy = calculateShannonEntropy(['A', 'A', 'A', 'A']);
    assert.equal(zeroEntropy, 0);

    const highEntropy = calculateShannonEntropy(['A', 'B', 'C', 'D']);
    assert.ok(highEntropy > 1.5);
  });
});
