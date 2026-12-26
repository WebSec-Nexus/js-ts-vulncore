// Role: Automated Unit & Integration Tests for zk-STARK Multi-Prover Engine
// Flow: Finite Field Ops -> Merkle Tree Commitments -> FRI Protocol Rounds -> STARK Trace Proving & Verification
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  STARK_PRIME,
  STARK_GENERATOR,
  fAdd,
  fSub,
  fMul,
  fPow,
  fInv,
  getRootOfUnity,
  MerkleTraceTree,
  ExecutionTrace,
  AirConstraintSystem,
  FriProtocol,
  ZkStarkEngine,
  StarkProofReceipt
} from '../src/stark/zk_stark_engine.mjs';

test('Zero-Knowledge zk-STARK Multi-Prover Engine Suite', async (t) => {
  await t.test('Finite field arithmetic in F_p', () => {
    // Addition
    assert.equal(fAdd(5n, 10n), 15n);
    assert.equal(fAdd(STARK_PRIME - 5n, 10n), 5n);

    // Subtraction
    assert.equal(fSub(10n, 5n), 5n);
    assert.equal(fSub(5n, 10n), STARK_PRIME - 5n);

    // Multiplication
    assert.equal(fMul(10n, 20n), 200n);

    // Inversion & Fermat's Little Theorem
    const a = 1234567n;
    const invA = fInv(a);
    assert.equal(fMul(a, invA), 1n);

    // Exponentiation
    assert.equal(fPow(2n, 10n), 1024n);

    // Roots of unity
    const omega8 = getRootOfUnity(8);
    assert.equal(fPow(omega8, 8n), 1n);
    assert.equal(fPow(omega8, 4n), STARK_PRIME - 1n); // omega^(N/2) == -1
  });

  await t.test('MerkleTraceTree construction, root generation, and proof verification', () => {
    const leaves = [100n, 200n, 300n, 400n];
    const tree = new MerkleTraceTree(leaves);
    const root = tree.getRoot();

    assert.ok(typeof root === 'string' && root.length === 64);

    // Verify proofs for each leaf
    for (let i = 0; i < leaves.length; i++) {
      const proof = tree.getProof(i);
      const valid = MerkleTraceTree.verifyProof(root, leaves[i], i, proof);
      assert.equal(valid, true);

      // Tampered value must fail
      const invalid = MerkleTraceTree.verifyProof(root, 999999n, i, proof);
      assert.equal(invalid, false);
    }
  });

  await t.test('ExecutionTrace & AirConstraintSystem transition and boundary evaluation', () => {
    const trace = new ExecutionTrace(8, 4);
    assert.equal(trace.length, 8);
    assert.equal(trace.width, 4);

    trace.set(0, 0, 0n);
    trace.set(0, 3, 0n);
    assert.equal(trace.get(0, 0), 0n);

    const air = new AirConstraintSystem();
    const currRow = [0n, 0n, 100n, 100n];
    const nextRow = [1n, 0n, 200n, fAdd(fMul(100n, 31n), 100n)];

    const constraints = air.evaluateTransition(currRow, nextRow);
    assert.equal(constraints[0], 0n); // step transition satisfied
    assert.equal(constraints[1], 0n); // accumulator transition satisfied
  });

  await t.test('FriProtocol polynomial evaluation and round folding', () => {
    const fri = new FriProtocol({ blowupFactor: 4, numQueries: 4 });
    const domain = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n];
    const coeffs = [5n, 3n, 2n]; // 5 + 3x + 2x^2

    const evals = fri.evaluatePolynomialOverDomain(coeffs, domain);
    assert.equal(evals.length, 8);
    // P(1) = 5 + 3 + 2 = 10
    assert.equal(evals[0], 10n);
    // P(2) = 5 + 6 + 8 = 19
    assert.equal(evals[1], 19n);

    const rounds = fri.proveRounds(evals, domain);
    assert.ok(rounds.commitments.length >= 2);
    assert.ok(rounds.trees.length >= 2);

    const decommitments = fri.queryDecommitments(rounds.trees, domain.length);
    assert.equal(decommitments.length, 4);
    assert.ok(decommitments[0].rounds.length >= 2);
  });

  await t.test('ZkStarkEngine: proves SAST execution trace and verifies receipt', () => {
    const engine = new ZkStarkEngine({ blowupFactor: 4, numQueries: 4 });

    const traceData = [
      { step: 0, pc: 10, nodeHash: 111, taint: 0 },
      { step: 1, pc: 11, nodeHash: 222, taint: 0 },
      { step: 2, pc: 12, nodeHash: 333, taint: 1 },
      { step: 3, pc: 13, nodeHash: 444, taint: 1 }
    ];

    const receipt = engine.proveTrace(traceData);
    assert.equal(receipt.boundaryValid, true);
    assert.ok(receipt.friCommitments.length > 0);
    assert.ok(receipt.queryProofs.length > 0);
    assert.ok(receipt.verifyIntegrity());

    const isVerified = engine.verifyReceipt(receipt);
    assert.equal(isVerified, true);
  });

  await t.test('StarkProofReceipt: detects tampering of proof commitments', () => {
    const receipt = new StarkProofReceipt({
      traceLength: 8,
      registersCount: 4,
      blowupFactor: 4,
      boundaryValid: true,
      friCommitments: ['hash1', 'hash2'],
      queryProofs: [{ q: 1 }]
    });

    assert.equal(receipt.verifyIntegrity(), true);

    // Tamper with boundaryValid flag
    receipt.boundaryValid = false;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
