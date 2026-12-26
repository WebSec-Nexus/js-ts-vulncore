// Role: Unit & Integration Test Suite for Zero-Knowledge Multi-Cloud Federated Governance DAO
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CloudProvider,
  ProposalStatus,
  VoteChoice,
  ProposalType,
  FederatedMember,
  ZkVoteBallot,
  GovernanceProposal,
  GovernanceExecutionReceipt,
  ZkFederatedGovernanceDAO,
  computeSha256
} from '../src/governance/zk_federated_governance.mjs';

test('Zero-Knowledge Multi-Cloud Federated Governance DAO Suite', async (t) => {
  await t.test('Member registration and voting weight aggregation', () => {
    const dao = new ZkFederatedGovernanceDAO({ initializeDefaultMembers: false });
    assert.equal(dao.getTotalActiveWeight(), 0);

    dao.registerMember(new FederatedMember({ memberId: 'm1', votingWeight: 200 }));
    dao.registerMember(new FederatedMember({ memberId: 'm2', votingWeight: 300 }));
    dao.registerMember(new FederatedMember({ memberId: 'm3', votingWeight: 100, active: false }));

    assert.equal(dao.getTotalActiveWeight(), 500);
  });

  await t.test('Proposal creation, ZK nullifier balloting, and supermajority approval execution', () => {
    const dao = new ZkFederatedGovernanceDAO();
    const proposal = new GovernanceProposal({
      proposalId: 'prop-cve-disclosure-2026',
      title: 'Authorize Early Embargo Release for Zero-Day AST Patch',
      type: ProposalType.COORDINATED_DISCLOSURE,
      targetFindingId: 'JS-SEC-003',
      quorumRequirement: 0.5,
      supermajorityRatio: 0.667
    });
    proposal.addAction('EMBARGO_LIFT', { cve: 'CVE-2026-9999', targetFindingId: 'JS-SEC-003' });
    proposal.addAction('IMMUNE_MESH_BROADCAST', { patchSha256: proposal.targetPatchHash });

    dao.createProposal(proposal);

    // Cast votes from AWS, GCP, and Azure members
    const b1 = dao.createBallot('member-aws-01', 'secret-aws-key-01', proposal.proposalId, VoteChoice.YES);
    const b2 = dao.createBallot('member-gcp-01', 'secret-gcp-key-02', proposal.proposalId, VoteChoice.YES);
    const b3 = dao.createBallot('member-azure-01', 'secret-az-key-03', proposal.proposalId, VoteChoice.NO);

    assert.equal(dao.castVote(b1), true);
    assert.equal(dao.castVote(b2), true);
    assert.equal(dao.castVote(b3), true);

    const receipt = dao.tallyAndExecute(proposal.proposalId);
    assert.ok(receipt instanceof GovernanceExecutionReceipt);
    assert.equal(receipt.status, ProposalStatus.EXECUTED);
    assert.equal(receipt.quorumReached, true);
    assert.equal(receipt.approved, true);
    assert.equal(receipt.yesWeight, 650); // AWS(350) + GCP(300)
    assert.equal(receipt.noWeight, 250);  // Azure(250)
    assert.equal(receipt.actionsDispatched.length, 2);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('Prevents double-voting via cryptographic nullifiers', () => {
    const dao = new ZkFederatedGovernanceDAO();
    const proposal = dao.createProposal(
      new GovernanceProposal({
        proposalId: 'prop-double-vote-test',
        title: 'Double Vote Resistance Test'
      })
    );

    const ballot = dao.createBallot('member-aws-01', 'secret-seed-1234', proposal.proposalId, VoteChoice.YES);
    assert.equal(dao.castVote(ballot), true);

    // Attempt to cast the exact same ballot or a ballot with the same nullifier
    assert.throws(() => dao.castVote(ballot), /Double voting detected/);

    const duplicateNullifierBallot = dao.createBallot(
      'member-aws-01',
      'secret-seed-1234',
      proposal.proposalId,
      VoteChoice.NO
    );
    assert.throws(() => dao.castVote(duplicateNullifierBallot), /Double voting detected/);
  });

  await t.test('Rejects proposal when quorum or supermajority threshold is not achieved', () => {
    const dao = new ZkFederatedGovernanceDAO();
    const proposal = dao.createProposal(
      new GovernanceProposal({
        proposalId: 'prop-rejected-test',
        title: 'Strict Supermajority Proposal',
        quorumRequirement: 0.8, // 80% quorum required
        supermajorityRatio: 0.75
      })
    );

    // Only on-prem votes (weight 100 out of 1000 = 10%)
    const b = dao.createBallot('member-onprem-01', 'secret-onprem-key', proposal.proposalId, VoteChoice.YES);
    dao.castVote(b);

    const receipt = dao.tallyAndExecute(proposal.proposalId);
    assert.equal(receipt.status, ProposalStatus.REJECTED);
    assert.equal(receipt.quorumReached, false);
    assert.equal(receipt.approved, false);
    assert.equal(receipt.actionsDispatched.length, 0);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('GovernanceExecutionReceipt detects tampering', () => {
    const dao = new ZkFederatedGovernanceDAO();
    const proposal = dao.createProposal(new GovernanceProposal({ proposalId: 'prop-tamper-receipt', title: 'Tamper Test' }));
    const b = dao.createBallot('member-aws-01', 'sec-key', proposal.proposalId, VoteChoice.YES);
    dao.castVote(b);
    const receipt = dao.tallyAndExecute(proposal.proposalId);

    assert.equal(receipt.verifyIntegrity(), true);

    // Alter field
    receipt.yesWeight = 999999;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
