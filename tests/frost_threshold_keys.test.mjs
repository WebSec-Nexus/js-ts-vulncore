// Role: Automated Unit & Integration Tests for FROST Threshold Signatures
// Flow: Ed25519 Curve Arithmetic -> DKG Share Exchange -> FROST Two-Round Signing -> Validator Quorum Consensus
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ED25519_PRIME_Q,
  ED25519_ORDER_L,
  ED25519_G,
  modQ,
  modL,
  edwardsAdd,
  edwardsScalarMul,
  encodePointHex,
  FrostParticipantNode,
  FrostAggregator,
  ValidatorQuorum,
  ChainEnvelopeType,
  FrostSignatureReceipt
} from '../src/frost/frost_threshold_keys.mjs';

test('FROST Threshold Signatures & Cross-Chain Keys Suite', async (t) => {
  await t.test('Ed25519 modular arithmetic and point operations', () => {
    assert.equal(modQ(ED25519_PRIME_Q + 5n), 5n);
    assert.equal(modL(ED25519_ORDER_L + 12n), 12n);

    // G + G == 2 * G
    const doubleG = edwardsAdd(ED25519_G, ED25519_G);
    const mul2G = edwardsScalarMul(2n, ED25519_G);

    assert.equal(doubleG.x, mul2G.x);
    assert.equal(doubleG.y, mul2G.y);

    // Point encoding
    const hex = encodePointHex(ED25519_G);
    assert.ok(typeof hex === 'string' && hex.length === 64);
  });

  await t.test('FrostParticipantNode DKG secret sharing and verification', () => {
    const tVal = 2;
    const nVal = 3;
    const node1 = new FrostParticipantNode(1, tVal, nVal);
    const node2 = new FrostParticipantNode(2, tVal, nVal);

    // Node 1 shares with Node 2
    const share1to2 = node1.computeShareFor(2);
    const valid = node2.receiveShare(1, share1to2, node1.commitments);
    assert.equal(valid, true);

    // Corrupted share fails verification
    const invalid = node2.receiveShare(1, share1to2 + 999n, node1.commitments);
    assert.equal(invalid, false);
  });

  await t.test('FrostAggregator: group key computation and binding factor derivation', () => {
    const agg = new FrostAggregator(2, 3);
    const node1 = new FrostParticipantNode(1, 2, 3);
    const node2 = new FrostParticipantNode(2, 2, 3);

    const groupKey = agg.computeGroupPublicKey([node1.commitments, node2.commitments]);
    assert.ok(groupKey && groupKey.x && groupKey.y);

    const commList = [
      { id: 1, D: ED25519_G, E: ED25519_G },
      { id: 2, D: ED25519_G, E: ED25519_G }
    ];
    const rho = agg.computeBindingFactor(1, 'test-message', commList);
    assert.ok(rho > 0n && rho < ED25519_ORDER_L);
  });

  await t.test('ValidatorQuorum: end-to-end 3-of-5 threshold signing and verification', () => {
    const quorum = new ValidatorQuorum({ threshold: 3, totalCount: 5 });
    const message = 'SAST_SCAN_REPORT_DIGEST_SHA256_A1B2C3D4E5F6';

    const receipt = quorum.signAttestation(message, {
      participatingIds: [1, 2, 3],
      envelopeType: ChainEnvelopeType.ETHEREUM_EIP712
    });

    assert.equal(receipt.verified, true);
    assert.equal(receipt.threshold, 3);
    assert.equal(receipt.activeSigners.length, 3);
    assert.equal(receipt.envelopeType, ChainEnvelopeType.ETHEREUM_EIP712);
    assert.ok(receipt.verifyIntegrity());

    const isVerified = quorum.verifyReceipt(receipt);
    assert.equal(isVerified, true);
  });

  await t.test('ValidatorQuorum: signing with different quorum subsets (2, 4, 5)', () => {
    const quorum = new ValidatorQuorum({ threshold: 3, totalCount: 5 });
    const message = 'CROSS_CHAIN_SECURITY_AUDIT_ATTESTATION';

    // Different set of signers: [2, 4, 5]
    const receipt = quorum.signAttestation(message, {
      participatingIds: [2, 4, 5],
      envelopeType: ChainEnvelopeType.SOLANA_INSTRUCTION
    });

    assert.equal(receipt.verified, true);
    assert.deepEqual(receipt.activeSigners, [2, 4, 5]);
    assert.equal(receipt.envelopeType, ChainEnvelopeType.SOLANA_INSTRUCTION);
    assert.ok(receipt.verifyIntegrity());
  });

  await t.test('ValidatorQuorum: throws error when quorum threshold is not met', () => {
    const quorum = new ValidatorQuorum({ threshold: 3, totalCount: 5 });
    const message = 'INSUFFICIENT_QUORUM_ATTEMPT';

    assert.throws(
      () => {
        quorum.signAttestation(message, { participatingIds: [1, 2] }); // only 2 signers, requires 3
      },
      {
        message: /Insufficient quorum/
      }
    );
  });

  await t.test('FrostSignatureReceipt: detects tampering of signature parameters', () => {
    const receipt = new FrostSignatureReceipt({
      message: 'test-payload',
      groupPublicKeyHex: 'pubkey123',
      groupCommitmentRHex: 'r123',
      challengeScalarHex: 'c123',
      signatureZHex: 'z123',
      threshold: 3,
      totalCount: 5,
      activeSigners: [1, 2, 3],
      envelopeType: ChainEnvelopeType.COSMOS_IBC,
      verified: true
    });

    assert.equal(receipt.verifyIntegrity(), true);

    // Tamper with signature
    receipt.signatureZHex = 'tampered_z';
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
