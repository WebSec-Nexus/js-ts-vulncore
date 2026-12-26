import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DaoVoteMechanism,
  FleetPolicyType,
  DaoProposalStatus,
  DaoMemberNode,
  FleetPolicyProposal,
  QuadraticVotingEngine,
  FleetImmunizationReceipt,
  FleetImmunizationManager
} from '../src/dao/security_dao_immunization.mjs';

test('Security DAO & Fleet Immunization Suite', async (t) => {
  await t.test('DaoMemberNode computes available credits and signs votes', () => {
    const node = new DaoMemberNode({
      address: '0xabc123',
      stakedTokens: 200,
      reputationScore: 90
    });

    assert.equal(node.getAvailableCredits(), 180);
    const signature = node.signMessage('test-payload');
    assert.ok(signature && signature.length === 64);
  });

  await t.test('QuadraticVotingEngine correctly enforces cost formula (Cost = Votes^2)', () => {
    assert.equal(QuadraticVotingEngine.computeCreditCost(1), 1);
    assert.equal(QuadraticVotingEngine.computeCreditCost(5), 25);
    assert.equal(QuadraticVotingEngine.computeCreditCost(10), 100);

    assert.equal(QuadraticVotingEngine.computeMaxVotes(100), 10);
    assert.equal(QuadraticVotingEngine.computeMaxVotes(49), 7);
  });

  await t.test('FleetImmunizationManager reaches quorum and produces verified immunization receipt', () => {
    const fleet = FleetImmunizationManager.createDefaultFleet();
    const proposer = Array.from(fleet.members.values())[0];

    const proposal = fleet.submitProposal({
      title: 'Quarantine Vulnerable Fastify Route Handler',
      proposerAddress: proposer.address,
      policyType: FleetPolicyType.INVARIANT_PATCH_ENFORCEMENT,
      targetPackages: ['fastify-jwt', 'fastify-cors'],
      patchContent: '--- a/route.js\n+++ b/route.js\n@@ -1,2 +1,3 @@\n+sanitize(input);'
    });

    assert.equal(proposal.status, DaoProposalStatus.ACTIVE);

    // Vote 1: Member 1 casts 5 votes YES (Cost = 25 credits)
    const members = Array.from(fleet.members.values());
    fleet.castVote(proposal.proposalId, members[0].address, 'yes', 5);

    // Vote 2: Member 2 casts 4 votes YES (Cost = 16 credits)
    fleet.castVote(proposal.proposalId, members[1].address, 'yes', 4);

    // Vote 3: Member 3 casts 3 votes YES (Cost = 9 credits)
    fleet.castVote(proposal.proposalId, members[2].address, 'yes', 3);

    // Finalize proposal
    const result = fleet.finalizeProposal(proposal.proposalId);
    assert.ok(result instanceof FleetImmunizationReceipt);
    assert.ok(result.verify());
    assert.equal(result.approvingNodeCount, 3);
    assert.equal(proposal.status, DaoProposalStatus.EXECUTED);
    assert.ok(result.rollbackVerificationToken.startsWith('rb-'));
    assert.ok(result.merkleRoot && result.merkleRoot.length === 64);
  });

  await t.test('FleetImmunizationManager slashes malicious proposer on overwhelming rejection', () => {
    const fleet = FleetImmunizationManager.createDefaultFleet();
    const members = Array.from(fleet.members.values());
    const proposer = members[3]; // 100 staked tokens
    const initialStake = proposer.stakedTokens;

    const maliciousProposal = fleet.submitProposal({
      title: 'Disable All Input Validation in CLI Sinks',
      proposerAddress: proposer.address,
      policyType: FleetPolicyType.SINK_EXECUTION_REVOCATION
    });

    // Overwhelming NO votes
    fleet.castVote(maliciousProposal.proposalId, members[0].address, 'no', 8);
    fleet.castVote(maliciousProposal.proposalId, members[1].address, 'no', 6);
    fleet.castVote(maliciousProposal.proposalId, members[2].address, 'no', 5);

    const result = fleet.finalizeProposal(maliciousProposal.proposalId);
    assert.equal(result.executed, false);
    assert.equal(maliciousProposal.status, DaoProposalStatus.SLASHED);
    // Stake should be slashed by 30%
    assert.ok(proposer.stakedTokens < initialStake);
    assert.equal(proposer.stakedTokens, 70);
  });
});
