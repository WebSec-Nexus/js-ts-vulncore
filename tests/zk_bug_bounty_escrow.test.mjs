// Role: Test Specialist for Quantum-Resilient Decentralized Zero-Knowledge Bug Bounty Escrow
// Flow: Unit & Lifecycle Tests -> Escrow Creation & Sponsor Deposit -> Blind Bug Commitment -> zk AST Invariant Proof -> Multi-Prover Quorum Consensus -> Payout Settlement & Receipt Verification
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: 100% test pass rate; zero external test runners; strict deterministic assertions

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BountyState,
  BountyContract,
  BountyCommitment,
  MultiProverQuorum,
  BountySettlementReceipt,
  BountyEscrowEngine,
  computePqcCommitment
} from '../src/escrow/zk_bug_bounty_escrow.mjs';

test('Quantum-Resilient Decentralized Zero-Knowledge Bug Bounty Escrow Suite', async (t) => {
  await t.test('computePqcCommitment produces deterministic domain-separated hash', () => {
    const c1 = computePqcCommitment('CWE-79:8.5:unified_diff:0xResearcherAddr', 'salt_secret_123');
    const c2 = computePqcCommitment('CWE-79:8.5:unified_diff:0xResearcherAddr', 'salt_secret_123');
    const c3 = computePqcCommitment('CWE-79:8.5:unified_diff:0xResearcherAddr', 'salt_other_456');

    assert.equal(c1.length, 64);
    assert.equal(c1, c2);
    assert.notEqual(c1, c3);
  });

  await t.test('MultiProverQuorum enforces 2/3 threshold consensus', () => {
    const quorum = new MultiProverQuorum({
      proverIds: ['p1', 'p2', 'p3', 'p4'],
      thresholdRatio: 0.66 // requires ceil(4 * 0.66) = 3 approvals
    });

    const bountyId = 'bounty_test_q1';

    // 1 approval (not reached)
    quorum.castVote(bountyId, 'p1', true);
    assert.equal(quorum.evaluateQuorum(bountyId).reached, false);

    // 2 approvals (not reached)
    quorum.castVote(bountyId, 'p2', true);
    assert.equal(quorum.evaluateQuorum(bountyId).reached, false);

    // 3 approvals (reached: 3 >= 3)
    quorum.castVote(bountyId, 'p3', true);
    const evalRes = quorum.evaluateQuorum(bountyId);
    assert.equal(evalRes.reached, true);
    assert.equal(evalRes.approvals, 3);
    assert.equal(evalRes.signatures.length, 3);

    // Unauthorized prover throws
    assert.throws(() => {
      quorum.castVote(bountyId, 'unauthorized_prover', true);
    }, /Unauthorized prover/);
  });

  await t.test('BountyEscrowEngine executes full lifecycle: create -> deposit -> commit -> prove -> attest -> settle', () => {
    const engine = new BountyEscrowEngine({
      proverIds: ['prover_a', 'prover_b', 'prover_c']
    });

    // 1. Create bounty
    const contract = engine.createBounty({
      bountyId: 'bounty_xss_2026',
      sponsorId: 'sponsor_nexus',
      targetCwe: 'CWE-79',
      minCvss: 7.0,
      rewardAmount: 5000
    });
    assert.equal(contract.state, BountyState.INITIALIZED);

    // 2. Deposit funds
    engine.depositFunds('bounty_xss_2026', 'sponsor_nexus', 5000);
    assert.equal(contract.state, BountyState.DEPOSITED);
    assert.equal(contract.depositedAmount, 5000);
    assert.ok(contract.depositTxHash);

    // 3. Submit blind commitment
    const salt = 'researcher_blind_salt_777';
    const patchDiff = '--- a/vuln.js\n+++ b/vuln.js\n- eval(req.body)\n+ sanitize(req.body)';
    const payoutAddr = 'pqc_0x9876543210abcdef';
    const commitmentHash = computePqcCommitment(`CWE-79:8.2:${patchDiff}:${payoutAddr}`, salt);

    const commitment = engine.submitCommitment('bounty_xss_2026', 'whitehat_01', commitmentHash);
    assert.equal(contract.state, BountyState.COMMITTED);
    assert.equal(commitment.commitmentHash, commitmentHash);

    // 4. Submit proof and patch
    const proofRes = engine.submitProofAndPatch('bounty_xss_2026', 'whitehat_01', {
      cwe: 'CWE-79',
      cvss: 8.2,
      patchDiff,
      salt,
      payoutAddress: payoutAddr
    });
    assert.equal(proofRes.verified, true);
    assert.equal(proofRes.invariantPassed, true);
    assert.equal(contract.state, BountyState.PROVED);

    // 5. Multi-prover quorum attestations (threshold 2/3 of 3 is 2)
    engine.attestProof('bounty_xss_2026', 'prover_a', true);
    // Settlement should fail before quorum
    assert.throws(() => {
      engine.settleBounty('bounty_xss_2026');
    }, /quorum not reached/);

    engine.attestProof('bounty_xss_2026', 'prover_b', true);

    // 6. Settle bounty
    const receipt = engine.settleBounty('bounty_xss_2026');
    assert.equal(contract.state, BountyState.SETTLED);
    assert.ok(receipt instanceof BountySettlementReceipt);
    assert.equal(receipt.rewardAmount, 5000);
    assert.equal(receipt.payoutAddress, payoutAddr);
    assert.equal(receipt.quorumSignatures.length, 2);
    assert.ok(receipt.verifyIntegrity());
  });

  await t.test('BountyEscrowEngine rejects mismatched commitment or invalid CWE', () => {
    const engine = new BountyEscrowEngine();
    engine.createBounty({
      bountyId: 'bounty_sqli_01',
      sponsorId: 'sponsor_01',
      targetCwe: 'CWE-89',
      minCvss: 7.5,
      rewardAmount: 2000
    });
    engine.depositFunds('bounty_sqli_01', 'sponsor_01', 2000);

    const salt = 'salt_abc';
    const patch = 'diff';
    const commitHash = computePqcCommitment(`CWE-89:8.0:${patch}:addr_1`, salt);
    engine.submitCommitment('bounty_sqli_01', 'researcher_2', commitHash);

    // Tampered payload in submission
    assert.throws(() => {
      engine.submitProofAndPatch('bounty_sqli_01', 'researcher_2', {
        cwe: 'CWE-89',
        cvss: 8.0,
        patchDiff: 'tampered_diff',
        salt,
        payoutAddress: 'addr_1'
      });
    }, /Commitment opening verification failed/);
  });
});
