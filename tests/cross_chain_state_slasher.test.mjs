// Role: Decentralized Zero-Knowledge Cross-Chain State Slasher Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SlashingFaultType,
  ValidatorSlashingStatus,
  ValidatorRecord,
  SlashingProofCircuit,
  SecurityInsurancePool,
  CrossChainStateSlasher,
  CrossChainSlashingReceipt
} from '../src/slasher/cross_chain_state_slasher.mjs';

test('Decentralized Cross-Chain State Slasher Suite', async (t) => {
  await t.test('ValidatorRecord initialization and state transitions', () => {
    const val = new ValidatorRecord({
      validatorId: 'node-sec-01',
      publicKey: 'pk-ed25519-abc123',
      stake: 500000,
      chainId: 'nexus-evm-1'
    });

    assert.equal(val.validatorId, 'node-sec-01');
    assert.equal(val.stake, 500000);
    assert.equal(val.status, ValidatorSlashingStatus.ACTIVE);
    assert.equal(val.slashedAt, null);

    assert.throws(() => new ValidatorRecord({}), /requires validatorId and publicKey/);
  });

  await t.test('SlashingProofCircuit generates and verifies valid non-interactive equivocation proofs', () => {
    const proof = SlashingProofCircuit.generateProof({
      validatorId: 'val-99',
      publicKey: 'pk-val-99',
      height: 1050,
      view: 2,
      chainId: 'nexus-rollup-alpha',
      headerA: '0xaaa111bbb222',
      headerB: '0xccc333ddd444',
      signatureA: 'sigA_valid',
      signatureB: 'sigB_valid',
      reporterId: 'whistleblower_agent_42'
    });

    assert.ok(proof.proofDigest);
    assert.ok(proof.challengeScalar);
    assert.ok(proof.reporterCommitment);

    const verified = SlashingProofCircuit.verifyProof(proof);
    assert.ok(verified, 'Valid equivocation proof must verify');

    // Attempting equivocation on identical headers must fail
    assert.throws(() => {
      SlashingProofCircuit.generateProof({
        validatorId: 'val-99',
        publicKey: 'pk-val-99',
        height: 1050,
        view: 2,
        chainId: 'nexus-rollup-alpha',
        headerA: 'identical_header',
        headerB: 'identical_header',
        signatureA: 'sigA',
        signatureB: 'sigB',
        reporterId: 'reporter'
      });
    }, /Equivocation proof requires distinct headers/);

    // Tampering with proof challenge or digest must fail verification
    const tamperedProof = { ...proof, challengeScalar: '12345deadbeef' };
    assert.equal(SlashingProofCircuit.verifyProof(tamperedProof), false);
  });

  await t.test('SecurityInsurancePool deposits, claims, payouts, and solvency invariant', () => {
    const pool = new SecurityInsurancePool({
      poolId: 'POOL-TEST-01',
      initialReserve: 1000000
    });

    assert.equal(pool.currentReserve, 1000000);
    assert.ok(pool.verifySolvencyInvariant());

    // Deposit slashed stake
    pool.depositSlashedFunds(200000, 'slashed-val-01');
    assert.equal(pool.currentReserve, 1200000);
    assert.equal(pool.totalSlashedDeposited, 200000);
    assert.ok(pool.verifySolvencyInvariant());

    // Submit and payout valid exploit coverage claim
    const claim = pool.submitClaim({
      claimId: 'CLAIM-2026-001',
      victimAddress: '0xvictim1234567890',
      requestedAmount: 150000,
      vulnerabilityReference: 'CVE-2026-AST-INJ'
    });
    assert.equal(claim.status, 'PENDING');

    pool.payoutClaim('CLAIM-2026-001');
    assert.equal(claim.status, 'PAID');
    assert.equal(pool.currentReserve, 1050000);
    assert.equal(pool.totalClaimsPaid, 150000);
    assert.ok(pool.verifySolvencyInvariant());

    // Re-paying same claim or exceeding reserve must throw
    assert.throws(() => pool.payoutClaim('CLAIM-2026-001'), /already processed/);
    pool.submitClaim({
      claimId: 'EXCESS-CLAIM',
      victimAddress: '0xuser',
      requestedAmount: 999999999
    });
    assert.throws(() => pool.payoutClaim('EXCESS-CLAIM'), /Insufficient pool reserves/);
  });

  await t.test('CrossChainStateSlasher end-to-end equivocation slashing execution', () => {
    const slasher = new CrossChainStateSlasher({ chainId: 'test-chain-4' });

    slasher.registerValidator({
      validatorId: 'malicious-leader',
      publicKey: 'pk-leader-007',
      stake: 400000
    });

    const result = slasher.executeSlashing({
      faultType: SlashingFaultType.EQUIVOCATION_DOUBLE_SIGN,
      validatorId: 'malicious-leader',
      height: 500,
      view: 1,
      headerA: 'merkle_block_a',
      headerB: 'merkle_block_b',
      signatureA: 'sigA',
      signatureB: 'sigB',
      reporterId: 'bounty_hunter_1'
    });

    assert.equal(result.confiscatedStake, 400000); // 100% slashed
    assert.equal(result.whistleblowerBounty, 60000); // 15% bounty
    assert.equal(result.insuranceDeposit, 340000); // 85% to pool
    assert.equal(result.validator.stake, 0);
    assert.equal(result.validator.status, ValidatorSlashingStatus.SLASHED_EQUIVOCATION);
    assert.ok(result.receipt instanceof CrossChainSlashingReceipt);
    assert.ok(result.receipt.verify());

    // Slashing already slashed validator must throw
    assert.throws(() => {
      slasher.executeSlashing({
        validatorId: 'malicious-leader',
        height: 501,
        view: 1,
        headerA: 'a',
        headerB: 'b',
        signatureA: 'sA',
        signatureB: 'sB'
      });
    }, /cannot be slashed: current status is slashed_equivocation/);
  });

  await t.test('CrossChainSlashingReceipt verification and formatted summary', () => {
    const receipt = new CrossChainSlashingReceipt({
      slasherId: 'SLASHER-UNIT',
      faultType: SlashingFaultType.EQUIVOCATION_DOUBLE_SIGN,
      validatorId: 'val-omega',
      chainId: 'nexus-test',
      height: 777,
      view: 3,
      confiscatedStake: 100000,
      whistleblowerBounty: 15000,
      insuranceDeposit: 85000,
      reporterCommitment: 'commit_hash_123',
      proofDigest: 'proof_hash_456',
      newPoolBalance: 585000
    });

    assert.ok(receipt.verify(), 'Receipt must be cryptographically valid');

    const tampered = new CrossChainSlashingReceipt({
      ...receipt,
      confiscatedStake: 500
    });
    assert.equal(tampered.verify(), false, 'Tampered receipt must be invalid');

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Cross-Chain Slashing & Equivocation Receipt'));
    assert.ok(summary.includes('val-omega'));
    assert.ok(summary.includes('100,000 tokens'));
    assert.ok(summary.includes('VALID'));
  });
});
