// Role: Unit & Integration Test Suite for Zero-Knowledge Multi-Party Verifiable Computation & Blind Taint Rollup
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BN254_MODULUS,
  fieldAdd,
  fieldSub,
  fieldMul,
  fieldExp,
  fieldInv,
  RollupStatus,
  TaintReachabilityStatus,
  BeaverTriple,
  MpcWorkerNode,
  BlindTaintRollupReceipt,
  BlindTaintRollupEngine,
  computeSha256
} from '../src/rollup_mpc/zk_blind_taint_rollup.mjs';

test('Zero-Knowledge Multi-Party Verifiable Computation & Blind Taint Rollup Suite', async (t) => {
  await t.test('BN254 finite field arithmetic compliance', () => {
    const a = 123456789n;
    const b = 987654321n;

    assert.equal(fieldAdd(a, b), 1111111110n);
    assert.equal(fieldSub(b, a), 864197532n);
    assert.equal(fieldSub(a, b), BN254_MODULUS - 864197532n);

    const invA = fieldInv(a);
    assert.equal(fieldMul(a, invA), 1n);

    // Fermat's Little Theorem: a^(p-1) == 1 mod p
    assert.equal(fieldExp(a, BN254_MODULUS - 1n), 1n);
  });

  await t.test('Beaver Triple secret sharing and reconstruction', () => {
    const triple = BeaverTriple.generateRandom();
    assert.equal(fieldMul(triple.a, triple.b), triple.c);

    const n = 3;
    const { aShares, bShares, cShares } = triple.splitShares(n);

    let sumA = 0n;
    let sumB = 0n;
    let sumC = 0n;
    for (let i = 0; i < n; i++) {
      sumA = fieldAdd(sumA, aShares[i]);
      sumB = fieldAdd(sumB, bShares[i]);
      sumC = fieldAdd(sumC, cShares[i]);
    }

    assert.equal(sumA, triple.a);
    assert.equal(sumB, triple.b);
    assert.equal(sumC, triple.c);
  });

  await t.test('Engine evaluates honest multi-worker MPC taint rollup with verified correctness', () => {
    const engine = new BlindTaintRollupEngine({ workerCount: 3, thresholdK: 2 });

    // 3-node AST graph:
    // Node 0 (Source): req.query
    // Node 1 (Middle): userCmd
    // Node 2 (Sink): child_process.exec
    // Transition matrix T:
    // Node 0 -> Node 1 (row 1, col 0 = 1)
    // Node 1 -> Node 2 (row 2, col 1 = 1)
    const transitionMatrix = [
      [0, 0, 0],
      [1, 0, 0],
      [0, 1, 0]
    ];
    // Source active at node 0
    const sourceVector = [1, 0, 0];
    const sinkLabels = ['source_input', 'sanitized_middle', 'sink_exec'];

    const result = engine.executeRollup({
      transitionMatrix,
      sourceVector,
      sinkLabels
    });

    assert.ok(result);
    assert.equal(result.receipt.status, RollupStatus.VERIFIED_ROLLUP);
    assert.equal(result.receipt.workerQuorumCount, 3);
    assert.equal(result.receipt.verifyIntegrity(), true);

    // Product T * s = [0, 1, 0]
    assert.equal(result.reconstructedVector[0], 0n);
    assert.equal(result.reconstructedVector[1], 1n);
    assert.equal(result.reconstructedVector[2], 0n);

    assert.equal(result.reachabilityMap['sanitized_middle'], TaintReachabilityStatus.REACHABLE_TAINTED);
    assert.equal(result.reachabilityMap['sink_exec'], TaintReachabilityStatus.UNREACHABLE_SAFE);
  });

  await t.test('Engine detects Byzantine defecting worker and sets QUORUM_DEFECT_DETECTED', () => {
    const engine = new BlindTaintRollupEngine({ workerCount: 3, thresholdK: 2 });
    const transitionMatrix = [
      [1, 0],
      [0, 1]
    ];
    const sourceVector = [1, 1];
    const sinkLabels = ['sink_a', 'sink_b'];

    // Worker 1 is malicious and injects corrupt arithmetic
    const result = engine.executeRollup({
      transitionMatrix,
      sourceVector,
      sinkLabels,
      maliciousWorkerIndices: [1]
    });

    assert.equal(result.receipt.status, RollupStatus.QUORUM_DEFECT_DETECTED);
    assert.equal(result.receipt.verifyIntegrity(), true);
  });

  await t.test('Receipt formatting and tamper resistance', () => {
    const receipt = new BlindTaintRollupReceipt({
      batchNumber: 42,
      workerQuorumCount: 5,
      thresholdK: 3,
      taintMatrixDimension: 4,
      aggregatedSinksEvaluated: 4,
      reachableSinksCount: 2,
      reachabilityMap: { 'sink1': 'REACHABLE_TAINTED', 'sink2': 'UNREACHABLE_SAFE' },
      merkleCommitmentRoot: computeSha256('root'),
      fiatShamirChallenge: computeSha256('challenge'),
      zkProofHash: computeSha256('proof'),
      status: RollupStatus.VERIFIED_ROLLUP
    });

    assert.equal(receipt.verifyIntegrity(), true);
    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Blind Taint Rollup Receipt'));
    assert.ok(summary.includes('Worker Quorum:      5 nodes'));

    // Tamper test
    receipt.reachableSinksCount = 999;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
