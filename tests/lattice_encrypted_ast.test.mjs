// Role: Unit & Integration Test Suite for Post-Quantum Lattice Zero-Leak Taint Obfuscation
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LatticeCryptoParams,
  EncryptedTaintState,
  LatticePolynomial,
  LatticeCiphertext,
  LatticeKeypair,
  EncryptedAstNode,
  EncryptedEvaluationReceipt,
  EncryptedTaintEvaluator,
  computeSha256
} from '../src/lattice/lattice_encrypted_ast.mjs';

test('Post-Quantum Lattice Zero-Leak Taint Obfuscation Suite', async (t) => {
  await t.test('Polynomial arithmetic modulo (X^n + 1) and modulo q', () => {
    const p1 = new LatticePolynomial([1, 2, 3], 4, 17);
    const p2 = new LatticePolynomial([4, 5, 6], 4, 17);

    // Addition
    const sum = p1.add(p2);
    assert.deepEqual(sum.toArray(), [5, 7, 9, 0]);

    // Subtraction
    const diff = p2.subtract(p1);
    assert.deepEqual(diff.toArray(), [3, 3, 3, 0]);

    // Scalar multiplication
    const scaled = p1.scalarMultiply(2);
    assert.deepEqual(scaled.toArray(), [2, 4, 6, 0]);

    // Polynomial multiplication: (1 + 2X) * (3 + 4X) in degree 2, mod (X^2 + 1)
    // = 3 + 4X + 6X + 8X^2 = 3 + 10X - 8 = -5 + 10X = 12 + 10X (mod 17)
    const polyA = new LatticePolynomial([1, 2], 2, 17);
    const polyB = new LatticePolynomial([3, 4], 2, 17);
    const prod = polyA.multiply(polyB);
    assert.deepEqual(prod.toArray(), [12, 10]);
  });

  await t.test('Ring-LWE encryption, homomorphic operations, and decryption correctness', () => {
    const keypair = new LatticeKeypair();

    // Encrypt clean (0) and tainted (1)
    const cClean = keypair.encrypt(EncryptedTaintState.CLEAN);
    const cTainted = keypair.encrypt(EncryptedTaintState.TAINTED);

    assert.equal(keypair.decrypt(cClean), EncryptedTaintState.CLEAN);
    assert.equal(keypair.decrypt(cTainted), EncryptedTaintState.TAINTED);

    // Homomorphic scalar multiplication of tainted message (weight = 1)
    const cScaled = cTainted.homomorphicScalarMultiply(1);
    assert.equal(keypair.decrypt(cScaled), EncryptedTaintState.TAINTED);

    // Homomorphic addition: Clean + Tainted = Tainted
    const cCombined = cClean.homomorphicAdd(cTainted);
    assert.equal(keypair.decrypt(cCombined), EncryptedTaintState.TAINTED);
  });

  await t.test('EncryptedTaintEvaluator propagates taint through obfuscated AST without plaintext leakage', () => {
    const evaluator = new EncryptedTaintEvaluator();

    const traceNodes = [
      { id: 'n_source', identifier: 'req.query.cmd', type: 'MemberExpression', isSource: true, isSink: false },
      { id: 'n_var', identifier: 'localCommand', type: 'Identifier', isSource: false, isSink: false },
      { id: 'n_sink', identifier: 'child_process.exec', type: 'CallExpression', isSource: false, isSink: true }
    ];

    const traceEdges = [
      { from: 'n_source', to: 'n_var', weight: 1 },
      { from: 'n_var', to: 'n_sink', weight: 1 }
    ];

    evaluator.buildFromTrace(traceNodes, traceEdges);
    const receipt = evaluator.evaluateHomomorphicTaint();

    assert.ok(receipt instanceof EncryptedEvaluationReceipt);
    assert.equal(receipt.totalNodesEvaluated, 3);
    assert.equal(receipt.totalEdgesEvaluated, 2);
    assert.equal(receipt.taintedSinksDetected, 1);
    assert.ok(receipt.minNoiseBudgetBits > 0);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('EncryptedEvaluationReceipt detects tampering', () => {
    const evaluator = new EncryptedTaintEvaluator();
    evaluator.buildFromTrace([
      { id: 's1', identifier: 'src', type: 'Identifier', isSource: true },
      { id: 'k1', identifier: 'snk', type: 'Call', isSink: true }
    ], [{ from: 's1', to: 'k1' }]);

    const receipt = evaluator.evaluateHomomorphicTaint();
    assert.equal(receipt.verifyIntegrity(), true);

    // Alter field
    receipt.taintedSinksDetected = 999;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
