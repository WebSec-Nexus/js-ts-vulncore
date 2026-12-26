import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  RollupType,
  RollupProofFamily,
  getRollupProofFamily,
  RollupStateCommitment,
  CrossRollupMessageProof,
  CrossRollupAttestationReceipt,
  RecursiveSnarkVerifier,
  CrossRollupStateBridge,
  BN254_SCALAR_FIELD
} from '../src/rollup/zk_cross_rollup_bridge.mjs';

test('Heterogeneous Zero-Knowledge Cross-Rollup State Attestation Bridge Suite', async (t) => {
  await t.test('getRollupProofFamily accurately classifies optimistic vs ZK rollups', () => {
    assert.equal(getRollupProofFamily(RollupType.ARBITRUM_NITRO), RollupProofFamily.OPTIMISTIC_FRAUD_PROOF);
    assert.equal(getRollupProofFamily(RollupType.OPTIMISM_BEDROCK), RollupProofFamily.OPTIMISTIC_FRAUD_PROOF);
    assert.equal(getRollupProofFamily(RollupType.ZKSYNC_ERA), RollupProofFamily.ZK_SNARK_VALIDITY);
    assert.equal(getRollupProofFamily(RollupType.POLYGON_ZKEVM), RollupProofFamily.ZK_SNARK_VALIDITY);
    assert.equal(getRollupProofFamily(RollupType.SCROLL), RollupProofFamily.ZK_SNARK_VALIDITY);
    assert.equal(getRollupProofFamily(RollupType.STARKNET_CAIRO), RollupProofFamily.ZK_STARK_VALIDITY);
  });

  await t.test('RollupStateCommitment computes deterministic commitmentHash', () => {
    const commitment = new RollupStateCommitment({
      rollupType: RollupType.ARBITRUM_NITRO,
      chainId: 42161,
      blockNumber: 15000000,
      stateRoot: '0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
      transactionRoot: '0xfedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321'
    });

    assert.equal(commitment.chainId, 42161);
    assert.equal(commitment.blockNumber, 15000000);
    assert.ok(commitment.commitmentHash);
    assert.equal(commitment.commitmentHash.length, 64);
  });

  await t.test('RecursiveSnarkVerifier validates pairing relations over BN254 scalar field', () => {
    const verifier = new RecursiveSnarkVerifier();

    // Valid synthetic proof conforming to (a * 3 + 7) mod BN254
    const a = 123456789n;
    const b = (a * 3n + 7n) % BN254_SCALAR_FIELD;

    const validProof = {
      protocol: 'RECURSIVE-NOVA-SNARK',
      accumulatorA: a.toString(16),
      accumulatorB: b.toString(16),
      proofHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    };
    assert.equal(verifier.verifyRecursiveProof(validProof), true);

    // Invalid relation
    const invalidProof = {
      protocol: 'RECURSIVE-NOVA-SNARK',
      accumulatorA: a.toString(16),
      accumulatorB: (b + 1n).toString(16),
      proofHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    };
    assert.equal(verifier.verifyRecursiveProof(invalidProof), false);
  });

  await t.test('CrossRollupStateBridge relays state attestation across optimistic and ZK rollups', () => {
    const bridge = new CrossRollupStateBridge({ fraudProofWindowBlocks: 32 });

    // Register Arbitrum Nitro state root at block 1000
    bridge.registerRollupState({
      rollupType: RollupType.ARBITRUM_NITRO,
      chainId: 42161,
      blockNumber: 1000,
      stateRoot: '0xarb_state_root_1000',
      transactionRoot: '0xarb_tx_root_1000'
    });

    // Create cross-rollup transfer from Arbitrum to zkSync Era
    const message = new CrossRollupMessageProof({
      messageId: 'MSG-ARB-ZKSYNC-001',
      sourceRollup: RollupType.ARBITRUM_NITRO,
      targetRollup: RollupType.ZKSYNC_ERA,
      sourceBlockNumber: 1000,
      senderContract: '0xTokenBridgeArb',
      targetContract: '0xTokenBridgeZkSync',
      payload: { action: 'MINT', amount: 1000000, recipient: '0xUserAddress' }
    });

    const receipt = bridge.relayAttestation(message, {
      currentSourceHeadBlock: 1050 // Window of 32 passed (1050 - 1000 = 50 > 32)
    });

    assert.ok(receipt.receiptId.startsWith('ROLLUP-ATTEST-'));
    assert.equal(receipt.messageId, 'MSG-ARB-ZKSYNC-001');
    assert.equal(receipt.sourceRollup, RollupType.ARBITRUM_NITRO);
    assert.equal(receipt.targetRollup, RollupType.ZKSYNC_ERA);
    assert.equal(receipt.fraudProofWindowPassed, true);
    assert.equal(receipt.validityAttested, true);
    assert.equal(CrossRollupAttestationReceipt.verify(receipt), true);
  });

  await t.test('CrossRollupStateBridge blocks message replay attacks', () => {
    const bridge = new CrossRollupStateBridge();

    bridge.registerRollupState({
      rollupType: RollupType.ZKSYNC_ERA,
      chainId: 324,
      blockNumber: 500,
      stateRoot: '0xzksync_state_root_500',
      transactionRoot: '0xzksync_tx_root_500'
    });

    const message = new CrossRollupMessageProof({
      messageId: 'MSG-REPLAY-TARGET',
      sourceRollup: RollupType.ZKSYNC_ERA,
      targetRollup: RollupType.ARBITRUM_NITRO,
      sourceBlockNumber: 500,
      senderContract: '0xSender',
      targetContract: '0xRecipient',
      payload: 'Transfer 500 USDC'
    });

    // First relay succeeds
    bridge.relayAttestation(message);

    // Second relay of identical message must throw replay error
    assert.throws(() => {
      bridge.relayAttestation(message);
    }, /Replay attack detected/);
  });

  await t.test('CrossRollupStateBridge rejects premature optimistic relay before fraud proof window elapses', () => {
    const bridge = new CrossRollupStateBridge({ fraudProofWindowBlocks: 64 });

    bridge.registerRollupState({
      rollupType: RollupType.OPTIMISM_BEDROCK,
      chainId: 10,
      blockNumber: 200,
      stateRoot: '0xop_state_root_200',
      transactionRoot: '0xop_tx_root_200'
    });

    const message = new CrossRollupMessageProof({
      messageId: 'MSG-PREMATURE-OP',
      sourceRollup: RollupType.OPTIMISM_BEDROCK,
      targetRollup: RollupType.SCROLL,
      sourceBlockNumber: 200,
      senderContract: '0xOpBridge',
      targetContract: '0xScrollBridge',
      payload: 'Withdrawal claim'
    });

    // Current head is 220, window is 64 blocks (220 - 200 = 20 < 64)
    assert.throws(() => {
      bridge.relayAttestation(message, { currentSourceHeadBlock: 220 });
    }, /Optimistic fraud proof window not elapsed/);
  });

  await t.test('CrossRollupAttestationReceipt detects tampering', () => {
    const receipt = new CrossRollupAttestationReceipt({
      receiptId: 'ROLLUP-ATTEST-TEST',
      messageId: 'MSG-001',
      sourceRollup: RollupType.ARBITRUM_NITRO,
      targetRollup: RollupType.ZKSYNC_ERA,
      sourceStateRoot: '0x1111',
      targetStateRoot: '0x2222',
      payloadHash: '0x3333',
      recursiveProofHash: '0x4444',
      fraudProofWindowPassed: true,
      validityAttested: true
    });

    assert.equal(CrossRollupAttestationReceipt.verify(receipt), true);

    const tampered = { ...receipt, targetRollup: RollupType.OPTIMISM_BEDROCK };
    assert.equal(CrossRollupAttestationReceipt.verify(tampered), false);
  });
});
