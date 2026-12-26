// Role: Milestone 5.4 SDK Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createScanner,
  OpticalWavelength,
  PhotonicTaintAccelerator,
  ByzantineValidatorNode,
  MerkleStateTransition,
  ValidatorRole,
  LatticeSnarkParams
} from '../src/index.mjs';

test('JsTsScanner Milestone 5.4 SDK Integration Suite', async (t) => {
  await t.test('Scanner executes photonic matrix taint acceleration', () => {
    const scanner = createScanner();
    const trace = {
      nodes: [
        { id: 'source0', name: 'req.query.cmd', type: 'source_input', initialTaint: 1.0 },
        { id: 'inter0', name: 'concat', type: 'transformer' },
        { id: 'sink0', name: 'eval', type: 'sink_target' }
      ],
      edges: [
        { from: 'source0', to: 'inter0', weight: 0.9 },
        { from: 'inter0', to: 'sink0', weight: 0.9 }
      ]
    };

    const sim = scanner.simulatePhotonicTaint(trace, {
      detectionThreshold: 0.05,
      enableShotNoise: false
    });

    assert.ok(sim);
    assert.ok(sim.receipt);
    assert.equal(sim.receipt.verifyIntegrity(), true);
    assert.equal(sim.reachability, true);
    assert.ok(sim.executionLatencyPs > 0);
  });

  await t.test('Scanner executes Byzantine codebase consensus round', async () => {
    const scanner = createScanner();
    const engine = scanner.createByzantineConsensusEngine({
      epoch: 2,
      blockHeight: 10
    });

    for (let i = 1; i <= 4; i++) {
      engine.registerValidator(new ByzantineValidatorNode({
        validatorId: `v-${i}`,
        role: ValidatorRole.HONEST
      }));
    }

    const transition = MerkleStateTransition.create({
      previousStateRoot: engine.currentStateRoot,
      mutationBatch: [
        { filePath: 'src/core/ast.js', astType: 'Identifier', patchDiff: '+const valid = true;' }
      ]
    });

    const round = await scanner.executeByzantineConsensus(transition, { engine });
    assert.ok(round);
    assert.equal(round.success, true);
    assert.ok(round.receipt);
    assert.equal(round.receipt.verifyIntegrity(), true);
    assert.equal(round.receipt.blockHeight, 10);
    assert.equal(round.receipt.quorumSize, 3);
  });

  await t.test('Scanner verifies AST safe patch via post-quantum lattice zk-SNARK', () => {
    const scanner = createScanner();
    const safePatch = {
      patchId: 'PATCH-CVE-2026-1111',
      sinkTaint: 0,
      syntaxValid: 1,
      deltaMagnitude: 12
    };

    const res = scanner.verifyLatticeSnarkPatch(safePatch);
    assert.ok(res);
    assert.equal(res.verified, true);
    assert.ok(res.proof);
    assert.ok(res.receipt);
    assert.equal(res.receipt.verifyIntegrity(), true);
    assert.equal(res.receipt.ringDimension, LatticeSnarkParams.RING_DEGREE);
    assert.equal(res.receipt.modulus, LatticeSnarkParams.MODULUS_Q);
  });
});
