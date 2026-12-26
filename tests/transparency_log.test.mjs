// Role: Unit & Integration Tests for Decentralized Multi-Cloud Attestation Consensus & Transparency Log
// Flow: Test Merkle Transparency Tree -> Test Multi-Cloud Witnesses -> Test Rekor Engine -> Test Inclusion & Consensus Verification

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  RFC6962_LEAF_PREFIX,
  RFC6962_NODE_PREFIX,
  CloudWitnessProvider,
  MerkleTransparencyTree,
  CloudWitnessNode,
  MultiCloudConsensusCoordinator,
  TransparencyLogEngine,
  TransparencyReceipt,
  canonicalizeJson
} from '../src/transparency/transparency_log.mjs';

describe('Decentralized Multi-Cloud Transparency Log Suite', () => {
  describe('MerkleTransparencyTree (RFC 6962 / RFC 9162)', () => {
    test('computes deterministic root hashes for empty and multi-leaf trees', () => {
      const tree = new MerkleTransparencyTree();
      assert.equal(tree.size(), 0);
      assert.ok(tree.getRootHash(0));

      const idx0 = tree.append('leaf-0');
      const idx1 = tree.append('leaf-1');
      const idx2 = tree.append('leaf-2');

      assert.equal(idx0, 0);
      assert.equal(idx1, 1);
      assert.equal(idx2, 2);
      assert.equal(tree.size(), 3);

      const rootHash = tree.getRootHash();
      assert.equal(typeof rootHash, 'string');
      assert.equal(rootHash.length, 64);
    });

    test('generates and verifies RFC 6962 inclusion proofs for all leaves in odd and even trees', () => {
      const tree = new MerkleTransparencyTree();
      const testItems = ['entry-alpha', 'entry-beta', 'entry-gamma', 'entry-delta', 'entry-epsilon'];

      for (const item of testItems) {
        tree.append(item);
      }
      assert.equal(tree.size(), 5);

      const rootHash = tree.getRootHash();

      for (let i = 0; i < testItems.length; i++) {
        const proof = tree.generateInclusionProof(i, 5);
        const valid = MerkleTransparencyTree.verifyInclusionProof(
          testItems[i],
          i,
          5,
          rootHash,
          proof
        );
        assert.equal(valid, true, `Inclusion proof for leaf ${i} must verify successfully`);
      }
    });

    test('rejects tampered leaf content or tampered root in inclusion verification', () => {
      const tree = new MerkleTransparencyTree();
      tree.append('legitimate-data-1');
      tree.append('legitimate-data-2');
      const rootHash = tree.getRootHash();

      const proof = tree.generateInclusionProof(0, 2);
      // Tampered data
      const tamperedValid = MerkleTransparencyTree.verifyInclusionProof(
        'tampered-data-1',
        0,
        2,
        rootHash,
        proof
      );
      assert.equal(tamperedValid, false);

      // Tampered root
      const fakeRoot = '0000000000000000000000000000000000000000000000000000000000000000';
      const badRootValid = MerkleTransparencyTree.verifyInclusionProof(
        'legitimate-data-1',
        0,
        2,
        fakeRoot,
        proof
      );
      assert.equal(badRootValid, false);
    });

    test('generates and verifies consistency proofs across expanding tree sizes', () => {
      const tree = new MerkleTransparencyTree();
      for (let i = 0; i < 4; i++) {
        tree.append(`entry-${i}`);
      }
      const root4 = tree.getRootHash(4);

      for (let i = 4; i < 8; i++) {
        tree.append(`entry-${i}`);
      }
      const root8 = tree.getRootHash(8);

      const consistencyProof = tree.generateConsistencyProof(4, 8);
      assert.ok(Array.isArray(consistencyProof));

      const validConsistency = MerkleTransparencyTree.verifyConsistencyProof(
        4,
        8,
        root4,
        root8,
        consistencyProof
      );
      assert.equal(validConsistency, true);
    });
  });

  describe('CloudWitnessNode & MultiCloudConsensusCoordinator', () => {
    test('witness signs checkpoints and verifies signature integrity', () => {
      const witness = new CloudWitnessNode(CloudWitnessProvider.AWS);
      const checkpoint = {
        origin: 'test-log',
        treeSize: 10,
        rootHash: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
      };

      const sig = witness.signCheckpoint(checkpoint);
      assert.equal(sig.providerId, CloudWitnessProvider.AWS);
      assert.ok(sig.signature);

      const isValid = CloudWitnessNode.verifyWitnessSignature(checkpoint, sig.signature, sig.publicKeyPem);
      assert.equal(isValid, true);

      // Alter checkpoint
      const altered = { ...checkpoint, treeSize: 11 };
      const isAlteredValid = CloudWitnessNode.verifyWitnessSignature(altered, sig.signature, sig.publicKeyPem);
      assert.equal(isAlteredValid, false);
    });

    test('reaches quorum across multi-cloud witness providers (AWS, GCP, Azure, Cloudflare)', () => {
      const coordinator = new MultiCloudConsensusCoordinator({ quorumRatio: 0.75 });
      const checkpoint = {
        origin: 'multi-cloud-log',
        treeSize: 42,
        rootHash: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef'
      };

      const consensus = coordinator.gatherConsensus(checkpoint);
      assert.equal(consensus.consensusReached, true);
      assert.equal(consensus.quorumCount, 4);
      assert.equal(consensus.totalWitnesses, 4);
      assert.equal(consensus.quorumThreshold, 3);

      const isVerified = coordinator.verifyConsensus(checkpoint, consensus.signatures);
      assert.equal(isVerified, true);
    });
  });

  describe('TransparencyLogEngine & Sigstore/Rekor Schema', () => {
    test('appends attestation receipt and produces verifiable Rekor schema entry', () => {
      const engine = new TransparencyLogEngine();
      const sastReceipt = {
        scanner: 'js-ts-vulncore',
        version: '4.0.0',
        findingsCount: 0,
        integrityHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      };

      const receipt = engine.appendReceipt(sastReceipt, {
        signature: 'mock-sig-abc',
        publicKey: 'mock-pub-key-xyz'
      });

      assert.ok(receipt instanceof TransparencyReceipt);
      assert.equal(receipt.logIndex, 0);
      assert.equal(receipt.treeSize, 1);
      assert.ok(receipt.entryUUID);
      assert.equal(receipt.rekorEntry.kind, 'hashedrekord');
      assert.equal(receipt.consensus.consensusReached, true);

      // Verify receipt
      const verification = engine.verifyReceipt(receipt);
      assert.equal(verification.validInclusion, true);
      assert.equal(verification.validConsensus, true);
      assert.equal(verification.verified, true);
    });

    test('maintains audit trail and verifies multiple sequential entries', () => {
      const engine = new TransparencyLogEngine();
      const receipts = [];

      for (let i = 0; i < 6; i++) {
        const rcpt = engine.appendReceipt({ buildId: `build-${i}`, pass: true });
        receipts.push(rcpt);
      }

      assert.equal(engine.tree.size(), 6);

      for (const rcpt of receipts) {
        const verification = engine.verifyReceipt(rcpt);
        assert.equal(verification.validInclusion, true);
        assert.equal(verification.validConsensus, true);
        assert.equal(verification.verified, true);
      }
    });
  });
});
