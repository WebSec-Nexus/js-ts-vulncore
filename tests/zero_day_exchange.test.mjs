import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ZdxDisclosureStatus,
  ZdxSeverity,
  ShamirThresholdKeyManager,
  ZdxDisclosure,
  ZdxReceipt,
  ZeroDayExchange,
  modInverse,
  ZDX_FIELD_PRIME
} from '../src/zdx/zero_day_exchange.mjs';

test('Quantum-Resilient Decentralized Zero-Day Exchange (ZDX) Suite', async (t) => {
  await t.test('modInverse computes correct modular multiplicative inverse in GF(p)', () => {
    const a = 12345678901234567890n;
    const inv = modInverse(a, ZDX_FIELD_PRIME);
    const prod = (a * inv) % ZDX_FIELD_PRIME;
    assert.equal(prod, 1n);
  });

  await t.test('ShamirThresholdKeyManager splits secret and reconstructs with K of N shares', () => {
    const rawSecret = 'SUPER_SECRET_EXPLOIT_KEY_12345';
    const k = 3;
    const n = 5;

    const shares = ShamirThresholdKeyManager.splitSecret(rawSecret, k, n);
    assert.equal(shares.length, 5);

    // Reconstruct with exact 3 shares (shares 0, 2, 4)
    const subset3 = [shares[0], shares[2], shares[4]];
    const reconstructedBigInt = ShamirThresholdKeyManager.reconstructSecret(subset3);

    // Reconstruct with another 3 shares (shares 1, 2, 3)
    const subset3Alt = [shares[1], shares[2], shares[3]];
    const reconstructedAlt = ShamirThresholdKeyManager.reconstructSecret(subset3Alt);

    assert.equal(reconstructedBigInt, reconstructedAlt);

    // Convert back to string and verify
    let hex = reconstructedBigInt.toString(16);
    if (hex.length % 2 !== 0) hex = '0' + hex;
    const decoded = Buffer.from(hex, 'hex').toString('utf8');
    assert.ok(decoded.includes(rawSecret));
  });

  await t.test('ZdxDisclosure encrypts raw exploit and provides threshold shares', () => {
    const disclosure = new ZdxDisclosure({
      cveId: 'ZERO-DAY-2026-9999',
      affectedPackage: 'fastify',
      affectedVersions: '<= 5.2.0',
      severity: ZdxSeverity.CRITICAL,
      cvssScore: 9.8,
      invariantViolation: '{req.rawUrl.includes("..")} -> {unrestrictedFileRead}',
      rawExploitPayload: 'GET /../../etc/shadow HTTP/1.1',
      remediationInvariantPatch: 'fastify.addHook("onRequest", (req, res, next) => { sanitizePath(req); next(); });',
      thresholdK: 3,
      totalN: 5
    });

    assert.equal(disclosure.status, ZdxDisclosureStatus.PROPOSED);
    assert.ok(disclosure.encryptedExploit.ciphertext);
    assert.ok(disclosure.encryptedExploit.iv);
    assert.ok(disclosure.encryptedExploit.authTag);
    assert.ok(disclosure.quantumProofHash);
    assert.equal(disclosure.shares.length, 5);
  });

  await t.test('ZeroDayExchange processes threshold endorsements, unblinds payload, and disperses patch', () => {
    const exchange = new ZeroDayExchange();

    // Register fleet subscriber nodes
    exchange.subscribeNode('cluster-worker-node-01', 'fastify');
    exchange.subscribeNode('cluster-worker-node-02', 'fastify');
    exchange.subscribeNode('cluster-worker-node-03', 'fastify');

    const disclosure = exchange.submitDisclosure({
      cveId: 'ZERO-DAY-2026-8888',
      affectedPackage: 'fastify',
      invariantViolation: 'Arbitrary Header Injection',
      rawExploitPayload: 'EXPLOIT_HEADER_SMUGGLING_PAYLOAD',
      thresholdK: 3,
      totalN: 5
    });

    // Share 1 submitted: status is THRESHOLD_VERIFYING
    const s1 = exchange.submitThresholdShare(disclosure.id, 'auditor-peer-1', disclosure.shares[0]);
    assert.equal(s1.unblinded, false);
    assert.equal(s1.status, ZdxDisclosureStatus.THRESHOLD_VERIFYING);

    // Share 2 submitted: still verifying
    const s2 = exchange.submitThresholdShare(disclosure.id, 'auditor-peer-2', disclosure.shares[1]);
    assert.equal(s2.unblinded, false);

    // Share 3 submitted: threshold reached -> unblinded!
    const s3 = exchange.submitThresholdShare(disclosure.id, 'auditor-peer-3', disclosure.shares[2]);
    assert.equal(s3.unblinded, true);
    assert.equal(s3.status, ZdxDisclosureStatus.THRESHOLD_UNBLINDED);
    assert.equal(disclosure.decryptedExploitProof, 'EXPLOIT_HEADER_SMUGGLING_PAYLOAD');

    // Disperse patch to fleet nodes
    const receipt = exchange.disperseInvariantPatch(disclosure.id);
    assert.ok(receipt instanceof ZdxReceipt);
    assert.equal(receipt.status, ZdxDisclosureStatus.DISPERSED);
    assert.equal(receipt.dispersedNodes, 3);
    assert.ok(receipt.merkleRoot);

    const verification = receipt.verify();
    assert.equal(verification.valid, true);
  });

  await t.test('ZdxReceipt detects tampering and validates threshold invariants', () => {
    const receipt = new ZdxReceipt({
      disclosureId: 'zdx-tamper-test',
      cveId: 'CVE-2026-1111',
      status: ZdxDisclosureStatus.DISPERSED,
      thresholdK: 3,
      sharesCollected: 3,
      dispersedNodes: 5,
      quantumProofHash: 'qproof'.repeat(8),
      merkleRoot: 'mroot'.repeat(8)
    });

    assert.equal(receipt.verify().valid, true);

    // Corrupt dispersedNodes count
    receipt.dispersedNodes = 99;
    assert.equal(receipt.verify().valid, false);
    assert.ok(receipt.verify().error.includes('mismatch'));
  });
});
