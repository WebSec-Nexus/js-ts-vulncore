import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ProofStepType,
  ProofStatus,
  InductiveProofStep,
  InductiveProofObligation,
  InductiveProofSynthesizer,
  MerkleTree,
  LedgerBlock,
  ProofLedgerReceipt,
  ZkVerificationLedger,
  computeSha256
} from '../src/ledger/autonomous_proof_ledger.mjs';

test('Subsystem 60: Self-Evolving Autonomous Proof Synthesizer & Zero-Knowledge Verification Ledger', async (t) => {
  await t.test('ProofStepType and ProofStatus enums', () => {
    assert.strictEqual(ProofStepType.BASE_CASE, 'BASE_CASE');
    assert.strictEqual(ProofStepType.INDUCTIVE_STEP, 'INDUCTIVE_STEP');
    assert.strictEqual(ProofStepType.SAFETY_INVARIANT, 'SAFETY_INVARIANT');
    assert.strictEqual(ProofStepType.TERMINATION_MEASURE, 'TERMINATION_MEASURE');

    assert.strictEqual(ProofStatus.SOUND, 'SOUND');
    assert.strictEqual(ProofStatus.REFUTED, 'REFUTED');
  });

  await t.test('InductiveProofObligation creation and soundness verification', () => {
    const obligation = new InductiveProofObligation({
      obligationId: 'test-obl-01',
      targetFindingId: 'JS-SEC-003',
      steps: [
        new InductiveProofStep({ stepNumber: 1, type: ProofStepType.BASE_CASE, formula: 'Entry(S_0)' }),
        new InductiveProofStep({ stepNumber: 2, type: ProofStepType.INDUCTIVE_STEP, formula: 'Step(S_k, S_{k+1})' }),
        new InductiveProofStep({ stepNumber: 3, type: ProofStepType.SAFETY_INVARIANT, formula: 'Safe(Sink)' })
      ],
      status: ProofStatus.SOUND,
      soundnessScore: 1.0
    });

    assert.strictEqual(obligation.verifySoundness(), true);
    assert.ok(obligation.computeDigest().length === 64);

    // Incomplete obligation without Base Case fails soundness
    const brokenObl = new InductiveProofObligation({
      steps: [
        new InductiveProofStep({ stepNumber: 2, type: ProofStepType.INDUCTIVE_STEP, formula: 'Step' })
      ]
    });
    assert.strictEqual(brokenObl.verifySoundness(), false);
  });

  await t.test('InductiveProofSynthesizer automated proof synthesis', () => {
    const synthesizer = new InductiveProofSynthesizer();
    const proof = synthesizer.synthesizeProof({
      findingId: 'CWE-78-COMMAND-INJECTION',
      source: 'req.body.command',
      sink: 'child_process.exec'
    });

    assert.ok(proof instanceof InductiveProofObligation);
    assert.strictEqual(proof.status, ProofStatus.SOUND);
    assert.strictEqual(proof.verifySoundness(), true);
    assert.strictEqual(proof.steps.length, 4);
    assert.strictEqual(proof.steps[0].type, ProofStepType.BASE_CASE);
    assert.strictEqual(proof.steps[1].type, ProofStepType.INDUCTIVE_STEP);
    assert.strictEqual(proof.steps[2].type, ProofStepType.SAFETY_INVARIANT);
    assert.strictEqual(proof.steps[3].type, ProofStepType.TERMINATION_MEASURE);
  });

  await t.test('MerkleTree inclusion proof generation and cryptographic verification', () => {
    const leaves = [
      computeSha256('receipt-1'),
      computeSha256('receipt-2'),
      computeSha256('receipt-3'),
      computeSha256('receipt-4')
    ];

    const tree = new MerkleTree(leaves);
    const root = tree.getRoot();
    assert.ok(root.length === 64);

    // Verify inclusion for leaf 2
    const proof = tree.getProof(2);
    assert.ok(proof.length > 0);
    const isValid = MerkleTree.verifyProof(leaves[2], proof, root);
    assert.strictEqual(isValid, true);

    // Tampered leaf hash fails verification
    const tamperedValid = MerkleTree.verifyProof(computeSha256('tampered-leaf'), proof, root);
    assert.strictEqual(tamperedValid, false);
  });

  await t.test('LedgerBlock self-verification and block header hashing', () => {
    const block = new LedgerBlock({
      blockHeight: 1,
      prevBlockHash: computeSha256('genesis-block'),
      transactions: [{ id: 'tx-1' }, { id: 'tx-2' }]
    });

    assert.strictEqual(block.verify(), true);
    assert.ok(block.blockHash.length === 64);
    assert.ok(block.merkleRoot.length === 64);
  });

  await t.test('ProofLedgerReceipt Merkle verification and tamper detection', () => {
    const leaves = [computeSha256('leaf-a'), computeSha256('leaf-b')];
    const tree = new MerkleTree(leaves);
    const proof = tree.getProof(0);

    const receipt = new ProofLedgerReceipt({
      receiptId: 'rec-test-01',
      blockHeight: 2,
      leafIndex: 0,
      proofHash: leaves[0],
      merkleRoot: tree.getRoot(),
      merkleProof: proof
    });

    assert.strictEqual(receipt.verify(), true);

    // Tamper with receipt blockHeight
    receipt.blockHeight = 999;
    assert.strictEqual(receipt.verify(), false);
  });

  await t.test('ZkVerificationLedger full blockchain commit, block sealing, and audit trail', () => {
    const ledger = new ZkVerificationLedger({ maxBatchSize: 2 });
    assert.strictEqual(ledger.getHeight(), 0); // Genesis block only

    const synthesizer = new InductiveProofSynthesizer();
    const proof1 = synthesizer.synthesizeProof({ findingId: 'FINDING-1' });
    const proof2 = synthesizer.synthesizeProof({ findingId: 'FINDING-2' });

    // Commit proof 1 (autoFlush = true default seals a block)
    const receipt1 = ledger.commitProof(proof1);
    assert.ok(receipt1 instanceof ProofLedgerReceipt);
    assert.strictEqual(receipt1.verify(), true);
    assert.strictEqual(ledger.getHeight(), 1);

    // Commit proof 2
    const receipt2 = ledger.commitProof(proof2);
    assert.ok(receipt2 instanceof ProofLedgerReceipt);
    assert.strictEqual(receipt2.verify(), true);
    assert.strictEqual(ledger.getHeight(), 2);

    // Full chain audit trail verification
    const audit = ledger.verifyAuditTrail();
    assert.strictEqual(audit.valid, true);
    assert.strictEqual(audit.auditedBlocks, 3); // Genesis + 2 blocks
  });
});
