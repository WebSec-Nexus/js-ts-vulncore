// Role: Quantum Spin-Glass Ising Annealing Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AstNodeType,
  AnnealingScheduleType,
  AstGraphNode,
  AstGraphEdge,
  IsingModel,
  AstIsingMapper,
  QuantumAnnealer,
  ExploitPathMinimizer,
  QuantumAnnealingReceipt
} from '../src/ising/ising_quantum_annealer.mjs';

test('Quantum Spin-Glass Ising Annealing Suite', async (t) => {
  await t.test('AstGraphNode and AstGraphEdge data structure integrity', () => {
    const node = new AstGraphNode({
      id: 'src_1',
      name: 'req.query.cmd',
      type: AstNodeType.SOURCE,
      baseTaint: 0.95
    });

    assert.equal(node.id, 'src_1');
    assert.equal(node.name, 'req.query.cmd');
    assert.equal(node.type, AstNodeType.SOURCE);
    assert.equal(node.baseTaint, 0.95);

    assert.throws(() => new AstGraphNode({}), /requires a non-empty string id/);

    const edge = new AstGraphEdge({
      from: 'src_1',
      to: 'sink_1',
      weight: 1.5,
      transferRate: 0.9
    });
    assert.equal(edge.from, 'src_1');
    assert.equal(edge.to, 'sink_1');
    assert.equal(edge.weight, 1.5);
    assert.equal(edge.transferRate, 0.9);

    assert.throws(() => new AstGraphEdge({}), /requires valid "from" and "to"/);
  });

  await t.test('IsingModel energy calculations and O(N) delta energy consistency', () => {
    const model = new IsingModel(['n1', 'n2', 'n3']);
    assert.equal(model.nodeCount, 3);

    // Set couplings and fields
    model.setCoupling('n1', 'n2', 1.0);
    model.setCoupling('n2', 'n3', -0.5);
    model.setField('n1', 2.0);
    model.setField('n3', -1.0);

    const spins = new Int8Array([1, 1, -1]);
    // Classical Energy:
    // Interactions:
    // -(J12 * s1 * s2) = -(1.0 * 1 * 1) = -1.0
    // -(J13 * s1 * s3) = 0
    // -(J23 * s2 * s3) = -(-0.5 * 1 * -1) = -0.5
    // Fields:
    // -(h1 * s1) = -(2.0 * 1) = -2.0
    // -(h2 * s2) = 0
    // -(h3 * s3) = -(-1.0 * -1) = -1.0
    // Total = -1.0 - 0.5 - 2.0 - 1.0 = -4.5
    const energy = model.calculateEnergy(spins);
    assert.ok(Math.abs(energy - (-4.5)) < 1e-6, `Energy was ${energy}, expected -4.5`);

    // Verify delta energy on flipping spin 0 (n1): from +1 to -1
    const delta0 = model.calculateDeltaEnergy(spins, 0);
    const flippedSpins = new Int8Array([-1, 1, -1]);
    const energyFlipped = model.calculateEnergy(flippedSpins);
    assert.ok(Math.abs((energyFlipped - energy) - delta0) < 1e-6, `Delta mismatch: ${energyFlipped - energy} vs ${delta0}`);
  });

  await t.test('AstIsingMapper sets appropriate fields and couplings for call-graph semantics', () => {
    const astTrace = {
      nodes: [
        { id: 'src', type: AstNodeType.SOURCE, baseTaint: 1.0 },
        { id: 'san', type: AstNodeType.SANITIZER },
        { id: 'hop', type: AstNodeType.PROPAGATION },
        { id: 'sink', type: AstNodeType.SINK }
      ],
      edges: [
        { from: 'src', to: 'san', weight: 1.0, transferRate: 0.9 },
        { from: 'src', to: 'hop', weight: 1.0, transferRate: 0.9 },
        { from: 'hop', to: 'sink', weight: 1.0, transferRate: 0.9 },
        { from: 'san', to: 'sink', weight: 1.0, transferRate: 0.9 }
      ]
    };

    const { model } = AstIsingMapper.mapCallGraph(astTrace);
    const srcIdx = model.nodeIndexMap.get('src');
    const sanIdx = model.nodeIndexMap.get('san');
    const sinkIdx = model.nodeIndexMap.get('sink');

    assert.ok(model.h[srcIdx] > 0, 'Source must have positive incentive');
    assert.ok(model.h[sinkIdx] > 0, 'Sink must have positive incentive');
    assert.ok(model.h[sanIdx] < 0, 'Sanitizer must have negative penalty');
  });

  await t.test('QuantumAnnealer traverses transverse field schedules and converges', () => {
    const model = new IsingModel(['a', 'b', 'c', 'd']);
    // Strongly ferromagnetic chain: a - b - c - d
    model.setCoupling('a', 'b', 2.0);
    model.setCoupling('b', 'c', 2.0);
    model.setCoupling('c', 'd', 2.0);
    model.setField('a', 3.0);
    model.setField('d', 3.0);

    const annealer = new QuantumAnnealer({
      trotterSlices: 8,
      steps: 100,
      scheduleType: AnnealingScheduleType.COSINE,
      seed: 999
    });

    const res = annealer.anneal(model);
    assert.equal(res.bestSpins.length, 4);
    assert.ok(res.tunnelingFidelity >= 0.0 && res.tunnelingFidelity <= 1.0);
    assert.ok(res.bestEnergy < 0, 'Ground state energy must be negative for ferromagnetic chain');
    assert.deepEqual(res.bestSpins, [1, 1, 1, 1]);
  });

  await t.test('ExploitPathMinimizer finds minimal unsanitized exploit path', () => {
    // Graph with two paths:
    // Path 1 (Sanitized): src -> san -> sink
    // Path 2 (Vulnerable): src -> hop1 -> hop2 -> sink
    const astTrace = {
      nodes: [
        { id: 'src', type: AstNodeType.SOURCE, baseTaint: 1.0 },
        { id: 'san', type: AstNodeType.SANITIZER },
        { id: 'hop1', type: AstNodeType.PROPAGATION },
        { id: 'hop2', type: AstNodeType.PROPAGATION },
        { id: 'sink', type: AstNodeType.SINK }
      ],
      edges: [
        { from: 'src', to: 'san', weight: 1.0, transferRate: 0.95 },
        { from: 'san', to: 'sink', weight: 1.0, transferRate: 0.95 },
        { from: 'src', to: 'hop1', weight: 1.2, transferRate: 0.95 },
        { from: 'hop1', to: 'hop2', weight: 1.2, transferRate: 0.95 },
        { from: 'hop2', to: 'sink', weight: 1.2, transferRate: 0.95 }
      ]
    };

    const result = ExploitPathMinimizer.minimize(astTrace, {
      trotterSlices: 16,
      steps: 150,
      seed: 12345
    });

    assert.ok(result.isExploitable, 'Vulnerable path must be identified as exploitable');
    assert.ok(result.exploitPath.includes('src'));
    assert.ok(result.exploitPath.includes('sink'));
    assert.ok(!result.exploitPath.includes('san'), 'Exploit path must avoid sanitizer node');
    assert.ok(result.receipt instanceof QuantumAnnealingReceipt);
    assert.ok(result.receipt.verify(), 'Receipt signature must verify');
  });

  await t.test('QuantumAnnealingReceipt tampering detection and summary formatting', () => {
    const receipt = new QuantumAnnealingReceipt({
      graphId: 'GRAPH-TEST-01',
      nodeCount: 10,
      edgeCount: 15,
      trotterSlices: 16,
      steps: 200,
      groundStateEnergy: -14.25,
      energyGap: 0.85,
      tunnelingFidelity: 0.98,
      selectedNodeIds: ['src', 'hop1', 'sink'],
      exploitPath: ['src', 'hop1', 'sink'],
      isExploitable: true
    });

    assert.ok(receipt.verify(), 'Original receipt must be valid');

    // Tamper with energy
    const tampered = new QuantumAnnealingReceipt({
      ...receipt,
      groundStateEnergy: 99.99
    });
    assert.equal(tampered.verify(), false, 'Tampered receipt must fail verification');

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Quantum Spin-Glass Ising Annealing Receipt'));
    assert.ok(summary.includes('VALID'));
    assert.ok(summary.includes('src ➔ hop1 ➔ sink'));
  });
});
