// Role: Byzantine Codebase Consensus Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ConsensusPhase,
  ValidatorRole,
  MerkleStateNode,
  MerkleStateTransition,
  ByzantineVoteMessage,
  ByzantineValidatorNode,
  ByzantineCodebaseConsensusEngine,
  ByzantineConsensusReceipt,
  computeSha256,
  computeLeafHash,
  computeParentHash
} from '../src/byzantine/byzantine_codebase_consensus.mjs';

test('Byzantine Codebase Consensus Subsystem Suite', async (t) => {
  await t.test('computes RFC 6962 compliant Merkle leaves and internal hashes', () => {
    const leafItem = {
      filePath: 'src/core/taint_engine.mjs',
      astType: 'CallExpression',
      oldAstHash: '0'.repeat(64),
      newAstHash: '1'.repeat(64),
      patchDiff: '--- a/src/core/taint_engine.mjs\n+++ b/src/core/taint_engine.mjs\n@@ -1 +1 @@'
    };
    const leafHash = computeLeafHash(leafItem);
    assert.equal(typeof leafHash, 'string');
    assert.equal(leafHash.length, 64);

    const parentHash = computeParentHash(leafHash, leafHash);
    assert.equal(typeof parentHash, 'string');
    assert.equal(parentHash.length, 64);
  });

  await t.test('MerkleStateTransition constructs binary tree, root, and inclusion proofs', () => {
    const mutations = [
      { filePath: 'src/a.js', astType: 'Identifier', patchDiff: 'fix1' },
      { filePath: 'src/b.js', astType: 'FunctionDeclaration', patchDiff: 'fix2' },
      { filePath: 'src/c.js', astType: 'BinaryExpression', patchDiff: 'fix3' },
      { filePath: 'src/d.js', astType: 'ReturnStatement', patchDiff: 'fix4' }
    ];

    const transition = MerkleStateTransition.create({
      transitionId: 'trans-01',
      previousStateRoot: computeSha256('root-0'),
      mutationBatch: mutations
    });

    assert.ok(transition.newStateRoot);
    assert.equal(transition.newStateRoot.length, 64);

    const invariant = transition.verifyInvariant();
    assert.equal(invariant.valid, true);

    // Verify inclusion proof for leaf 1
    const proof = transition.generateInclusionProof(1);
    assert.ok(proof.length > 0);
    assert.equal(transition.verifyInclusionProof(mutations[1], proof), true);
  });

  await t.test('ByzantineValidatorNode signs and verifies Ed25519 votes', () => {
    const validator = new ByzantineValidatorNode({
      validatorId: 'val-01',
      role: ValidatorRole.HONEST,
      stake: 500
    });

    const vote = validator.signVote({
      epoch: 1,
      round: 0,
      phase: ConsensusPhase.PREPARE,
      blockHeight: 1,
      proposedStateRoot: computeSha256('state-root-1')
    });

    assert.ok(vote);
    assert.equal(vote.validatorId, 'val-01');
    assert.equal(vote.phase, ConsensusPhase.PREPARE);
    assert.equal(vote.verify(validator.publicKeyHex), true);
  });

  await t.test('executes normal consensus round with 4 honest validators (N=4, f=1, quorum=3)', async () => {
    const engine = new ByzantineCodebaseConsensusEngine({
      epoch: 1,
      blockHeight: 1
    });

    for (let i = 1; i <= 4; i++) {
      engine.registerValidator(new ByzantineValidatorNode({
        validatorId: `val-${i}`,
        role: ValidatorRole.HONEST
      }));
    }

    const { N, f, quorum } = engine.calculateFaultTolerance();
    assert.equal(N, 4);
    assert.equal(f, 1);
    assert.equal(quorum, 3);

    const transition = MerkleStateTransition.create({
      transitionId: 'trans-block-1',
      previousStateRoot: engine.currentStateRoot,
      mutationBatch: [
        { filePath: 'src/safe.js', astType: 'Program', patchDiff: '+const x = 1;' }
      ]
    });

    const result = await engine.executeConsensusRound(transition);
    assert.equal(result.success, true);
    assert.equal(result.phase, ConsensusPhase.COMMIT);
    assert.ok(result.receipt);
    assert.equal(result.receipt.verifyIntegrity(), true);
    assert.equal(result.receipt.quorumSize, 3);
    assert.ok(result.receipt.toFormattedSummary().includes('VERIFIED (PASS)'));
  });

  await t.test('achieves consensus with 1 faulty node offline (N=4, f=1)', async () => {
    const engine = new ByzantineCodebaseConsensusEngine({
      epoch: 1,
      blockHeight: 2
    });

    for (let i = 1; i <= 3; i++) {
      engine.registerValidator(new ByzantineValidatorNode({
        validatorId: `val-${i}`,
        role: ValidatorRole.HONEST
      }));
    }
    // 4th node is offline
    engine.registerValidator(new ByzantineValidatorNode({
      validatorId: 'val-offline',
      role: ValidatorRole.BYZANTINE_FAULTY
    }));

    const transition = MerkleStateTransition.create({
      transitionId: 'trans-block-2',
      previousStateRoot: engine.currentStateRoot,
      mutationBatch: [
        { filePath: 'src/patch.js', astType: 'Identifier', patchDiff: 'fix' }
      ]
    });

    const result = await engine.executeConsensusRound(transition);
    assert.equal(result.success, true);
    assert.equal(result.phase, ConsensusPhase.COMMIT);
    assert.equal(result.receipt.participatingValidators.length, 3);
  });

  await t.test('detects tampered/invalid mutation proposal and rejects consensus', async () => {
    const engine = new ByzantineCodebaseConsensusEngine({
      epoch: 1,
      blockHeight: 3
    });

    for (let i = 1; i <= 4; i++) {
      engine.registerValidator(new ByzantineValidatorNode({
        validatorId: `val-${i}`,
        role: ValidatorRole.HONEST
      }));
    }

    const invalidTransition = MerkleStateTransition.create({
      transitionId: 'trans-tampered',
      previousStateRoot: engine.currentStateRoot,
      mutationBatch: [
        { filePath: 'src/exploit.js', astType: 'CallExpression', tampered: true }
      ],
      tamperWithRoot: true
    });

    const result = await engine.executeConsensusRound(invalidTransition);
    assert.equal(result.success, false);
    assert.equal(result.reason, 'PROPOSED_INVALID_STATE');
  });

  await t.test('detects equivocation (double-signing) and slashes validator', () => {
    const validator = new ByzantineValidatorNode({
      validatorId: 'malicious-val',
      role: ValidatorRole.BYZANTINE_MALICIOUS,
      stake: 1000
    });

    const rootA = computeSha256('root-A');
    const rootB = computeSha256('root-B');

    const voteA = validator.signVote({
      epoch: 1,
      round: 0,
      phase: ConsensusPhase.PREPARE,
      blockHeight: 1,
      proposedStateRoot: rootA
    });

    const voteB = validator.equivocateVote({
      epoch: 1,
      round: 0,
      phase: ConsensusPhase.PREPARE,
      blockHeight: 1,
      conflictingStateRoot: rootB
    });

    const check = ByzantineValidatorNode.detectEquivocation(voteA, voteB, validator.publicKeyHex);
    assert.equal(check.isEquivocation, true);
    assert.ok(check.reason.includes('VALIDATOR_DOUBLE_SIGNED'));

    validator.slash(check.reason);
    assert.equal(validator.isSlashed, true);
    assert.equal(validator.stake, 0);
    assert.equal(validator.reputation, 0);
  });

  await t.test('receipt tamper detection rejects modified receipts', () => {
    const receipt = new ByzantineConsensusReceipt({
      receiptId: 'rcpt-test-99',
      epoch: 1,
      blockHeight: 5,
      previousStateRoot: computeSha256('prev'),
      newStateRoot: computeSha256('new'),
      validatorCount: 4,
      honestCount: 4,
      byzantineCount: 0,
      quorumSize: 3,
      participatingValidators: ['v1', 'v2', 'v3'],
      signatures: [{ validatorId: 'v1', phase: 'PRECOMMIT', signature: 'deadbeef' }],
      slashedValidators: [],
      consensusDurationMs: 12
    });

    assert.equal(receipt.verifyIntegrity(), true);

    // Tamper with blockHeight
    receipt.blockHeight = 999;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
