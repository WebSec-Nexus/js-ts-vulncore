import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  QuantumOracleConsensusNetwork,
  SecurityAdvisory,
  OracleProverNode,
  AdvisoryConsensusStatus,
  AdvisorySeverity,
  LatticeBlindingTicket,
  OracleConsensusReceipt
} from '../src/oracle/quantum_oracle_consensus.mjs';

describe('Quantum-Resilient Multi-Prover Oracle Consensus Suite', () => {
  it('creates SecurityAdvisory and derives severity from CVSS', () => {
    const adv = new SecurityAdvisory({
      advisoryId: 'CVE-2026-9901',
      packageName: 'express-file-handler',
      vulnerableRange: '< 3.4.0',
      cvssScore: 9.8,
      cweId: 'CWE-22'
    });

    assert.equal(adv.advisoryId, 'CVE-2026-9901');
    assert.equal(adv.severity, AdvisorySeverity.CRITICAL);
    assert.ok(adv.payloadHash.length === 64);
  });

  it('generates LatticeBlindingTicket and validates unblinding factor', () => {
    const ticket = new LatticeBlindingTicket('deadbeef12345678');
    assert.ok(ticket.blindedCommitment.length === 64);
    assert.equal(ticket.verifyUnblind(ticket.blindingFactor), true);
    assert.equal(ticket.verifyUnblind('wrong-factor'), false);
  });

  it('allows OracleProverNode to sign and verify attestations', () => {
    const prover = new OracleProverNode({
      nodeId: 'node-alpha',
      stakeWeight: 500
    });

    const adv = new SecurityAdvisory({
      advisoryId: 'GHSA-abcd-1234',
      packageName: 'fast-json-patch',
      vulnerableRange: '< 2.1.0',
      cvssScore: 7.5
    });

    const ticket = new LatticeBlindingTicket(adv.payloadHash);
    const att = prover.evaluateAndSign(adv, ticket.blindedCommitment);

    assert.equal(att.nodeId, 'node-alpha');
    assert.equal(att.approved, true);
    assert.equal(prover.verifyAttestation(att, adv.payloadHash, ticket.blindedCommitment), true);
  });

  it('reaches Byzantine consensus across multiple prover nodes', () => {
    const network = new QuantumOracleConsensusNetwork({ quorumThreshold: 0.67 });

    const prover1 = new OracleProverNode({ nodeId: 'node-1', stakeWeight: 100 });
    const prover2 = new OracleProverNode({ nodeId: 'node-2', stakeWeight: 100 });
    const prover3 = new OracleProverNode({ nodeId: 'node-3', stakeWeight: 100 });

    network.registerProver(prover1);
    network.registerProver(prover2);
    network.registerProver(prover3);

    assert.equal(network.getTotalActiveStake(), 300);

    const adv = new SecurityAdvisory({
      advisoryId: 'CVE-2026-7788',
      packageName: 'lodash-deep-clone',
      vulnerableRange: '< 4.17.22',
      cvssScore: 8.8
    });

    const blindingSalt = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    network.submitBlindedAdvisory(adv, blindingSalt);

    const attestations = network.gatherProverAttestations(adv.advisoryId);
    assert.equal(attestations.length, 3);

    const receipt = network.finalizeConsensus(adv.advisoryId, blindingSalt);
    assert.ok(receipt instanceof OracleConsensusReceipt);
    assert.equal(receipt.status, AdvisoryConsensusStatus.ATTESTED);
    assert.equal(receipt.approvingStake, 300);
    assert.equal(receipt.quorumPercentage, 1.0);
    assert.equal(receipt.verify(), true);

    const evmCalldata = receipt.exportEvmCalldata();
    assert.ok(evmCalldata.startsWith('0x9a8f23c1'));

    const report = receipt.formatReport();
    assert.ok(report.includes('Quantum-Resilient Oracle Consensus Receipt'));
    assert.ok(report.includes('ATTESTED'));
  });

  it('rejects consensus when unblinding factor is incorrect', () => {
    const network = new QuantumOracleConsensusNetwork();
    const prover = new OracleProverNode({ nodeId: 'node-single', stakeWeight: 100 });
    network.registerProver(prover);

    const adv = new SecurityAdvisory({
      advisoryId: 'CVE-2026-1111',
      packageName: 'test-pkg',
      vulnerableRange: '< 1.0.0',
      cvssScore: 5.0
    });

    network.submitBlindedAdvisory(adv, 'secret-salt-123');
    network.gatherProverAttestations(adv.advisoryId);

    assert.throws(
      () => network.finalizeConsensus(adv.advisoryId, 'invalid-wrong-salt'),
      /Unblinding secret failed commitment verification/
    );
  });

  it('slashes malicious prover and removes from stake weight calculation', () => {
    const network = new QuantumOracleConsensusNetwork();
    const prover = new OracleProverNode({ nodeId: 'byzantine-node', stakeWeight: 200 });
    network.registerProver(prover);

    assert.equal(network.getTotalActiveStake(), 200);
    const slashRes = network.slashProver('byzantine-node', 'Double voting detected');
    assert.equal(slashRes.slashed, true);
    assert.equal(network.getTotalActiveStake(), 0);

    const adv = new SecurityAdvisory({
      advisoryId: 'CVE-2026-2222',
      packageName: 'dummy-pkg',
      vulnerableRange: '< 1.0.0',
      cvssScore: 4.0
    });

    assert.throws(() => prover.evaluateAndSign(adv, 'blinded-hash'), /slashed/);
  });
});
