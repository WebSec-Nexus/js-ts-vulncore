// Role: Milestone 5.1 SDK Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createScanner,
  MicroPatch,
  DiffusionVerificationStatus,
  GovernanceProposal,
  VoteChoice,
  FederatedProposalStatus,
  EncryptedTaintState
} from '../src/index.mjs';

test('JsTsScanner Milestone 5.1 SDK Integration Suite', async (t) => {
  await t.test('Scanner creates diffusion verifier and verifies micro-patch', () => {
    const scanner = createScanner();
    const patch = new MicroPatch({
      patchId: 'sdk-patch-01',
      targetNodeId: 'auth_handler',
      diffSnippet: '- rawToken\n+ sanitize(rawToken)',
      injectionEnergy: 0.3
    });

    const { verifier, receipt } = scanner.verifyMicroPatchDiffusion(patch);
    assert.ok(verifier);
    assert.ok(receipt);
    assert.equal(receipt.status, DiffusionVerificationStatus.VERIFIED_SAFE);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('Scanner manages federated governance proposal and execution', () => {
    const scanner = createScanner();
    const dao = scanner.createGovernanceDAO();
    const proposal = new GovernanceProposal({
      proposalId: 'sdk-gov-cve-01',
      title: 'Authorize Automated Micro-Patch Release',
      quorumRequirement: 0.5,
      supermajorityRatio: 0.6
    });
    dao.createProposal(proposal);

    const b1 = dao.createBallot('member-aws-01', 'key-aws', proposal.proposalId, VoteChoice.YES);
    const b2 = dao.createBallot('member-gcp-01', 'key-gcp', proposal.proposalId, VoteChoice.YES);

    const { receipt } = scanner.proposeAndExecuteGovernance(proposal, [b1, b2], { dao });
    assert.ok(receipt);
    assert.equal(receipt.status, FederatedProposalStatus.EXECUTED);
    assert.equal(receipt.approved, true);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('Scanner evaluates lattice-encrypted AST taint tracking', () => {
    const scanner = createScanner();
    const traceNodes = [
      { id: 'src_node', identifier: 'req.params.user', type: 'MemberExpression', isSource: true },
      { id: 'mid_node', identifier: 'queryStr', type: 'Identifier', isSource: false },
      { id: 'snk_node', identifier: 'db.query', type: 'CallExpression', isSink: true }
    ];
    const traceEdges = [
      { from: 'src_node', to: 'mid_node', weight: 1 },
      { from: 'mid_node', to: 'snk_node', weight: 1 }
    ];

    const { evaluator, receipt } = scanner.evaluateEncryptedAstTaint(traceNodes, traceEdges);
    assert.ok(evaluator);
    assert.ok(receipt);
    assert.equal(receipt.totalNodesEvaluated, 3);
    assert.equal(receipt.totalEdgesEvaluated, 2);
    assert.equal(receipt.taintedSinksDetected, 1);
    assert.equal(receipt.verifyIntegrity(), true);
  });
});
