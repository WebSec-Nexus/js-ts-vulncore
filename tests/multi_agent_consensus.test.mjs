import test from 'node:test';
import assert from 'node:assert/strict';

import {
  AgentRole,
  ProposalType,
  ProposalStatus,
  VoteDecision,
  ConsensusProposal,
  ConsensusVote,
  SwarmAgent,
  SwarmConsensusReceipt,
  MultiAgentSwarmConsensus,
  computeSha256
} from '../src/swarm/multi_agent_consensus.mjs';

test('Cognitive Multi-Agent Swarm Consensus Suite', async (t) => {
  await t.test('ConsensusProposal initializes with deterministic hash', () => {
    const prop = new ConsensusProposal({
      type: ProposalType.DEFENSIVE_MITIGATION,
      title: 'Mitigate Prototype Pollution in Merge Utility',
      proposerId: 'blue-agent-01',
      target: 'src/utils/merge.js',
      vulnerabilityData: { sink: '__proto__', type: 'PROTOTYPE_POLLUTION' }
    });

    assert.equal(prop.type, ProposalType.DEFENSIVE_MITIGATION);
    assert.equal(prop.status, ProposalStatus.DRAFT);
    assert.ok(prop.hash && prop.hash.length === 64);
    assert.equal(prop.hash, prop.computeHash());
  });

  await t.test('ConsensusVote signs and verifies signature accurately', () => {
    const vote = new ConsensusVote({
      proposalId: 'prop-12345',
      voterId: 'auditor-01',
      role: AgentRole.AUDITOR,
      decision: VoteDecision.APPROVE,
      weight: 1.0,
      reason: 'No performance regressions detected.'
    });

    assert.ok(vote.signature);
    assert.equal(vote.verifySignature(), true);

    // Tampering test
    vote.decision = VoteDecision.REJECT;
    assert.equal(vote.verifySignature(), false);
  });

  await t.test('SwarmAgent evaluates proposals according to role-specific heuristics', () => {
    const redAgent = new SwarmAgent({ id: 'red-01', role: AgentRole.RED_TEAM, weight: 1.0 });
    const blueAgent = new SwarmAgent({ id: 'blue-01', role: AgentRole.BLUE_TEAM, weight: 1.0 });
    const auditor = new SwarmAgent({ id: 'aud-01', role: AgentRole.AUDITOR, weight: 1.0 });

    const vulnProposal = new ConsensusProposal({
      title: 'Unsanitized Shell Execution',
      proposerId: 'blue-01',
      vulnerabilityData: { sink: 'child_process.exec', type: 'COMMAND_INJECTION' },
      mitigationPlan: { rules: [], sanitizers: [] } // Empty plan -> should fail Red & Blue checks
    });

    // Red team should reject due to unmitigated command injection
    const redVote = redAgent.evaluateProposal(vulnProposal);
    assert.equal(redVote.decision, VoteDecision.REJECT);
    assert.ok(redVote.counterExample);

    // Blue team should reject because mitigation plan lacks rules/sanitizers
    const blueVote = blueAgent.evaluateProposal(vulnProposal);
    assert.equal(blueVote.decision, VoteDecision.REJECT);

    // Auditor with high overhead should reject
    const audVoteReject = auditor.evaluateProposal(vulnProposal, { estimatedOverheadPercent: 35 });
    assert.equal(audVoteReject.decision, VoteDecision.REJECT);

    // Auditor with compliant context should approve
    const audVoteApprove = auditor.evaluateProposal(vulnProposal, { estimatedOverheadPercent: 5 });
    assert.equal(audVoteApprove.decision, VoteDecision.APPROVE);
  });

  await t.test('MultiAgentSwarmConsensus executes multi-round deliberation and reaches quorum', () => {
    const swarm = MultiAgentSwarmConsensus.createDefaultSwarm();

    const proposal = swarm.submitProposal({
      title: 'Remediate Insecure Deserialization in Config Loader',
      proposerId: 'blue-agent-01',
      target: 'src/config/loader.js',
      vulnerabilityData: { sink: 'yaml.load', type: 'COMMAND_INJECTION' },
      mitigationPlan: {
        rules: [{ id: 'SEC-DESER-01', name: 'SafeYamlParser' }],
        sanitizers: [] // Lacks shell sanitizer, triggers round 1 adaptation
      }
    });

    assert.equal(proposal.status, ProposalStatus.DELIBERATION);

    // Round 1: Red team will reject due to unmitigated command injection, triggering adaptation
    const round1 = swarm.runDeliberationRound(proposal.id);
    assert.equal(round1.round, 2); // Advanced to round 2
    assert.ok(proposal.mitigationPlan.circuitBreaker); // Adapted circuit breaker

    // Round 2: With adapted sanitizers and circuit breaker, all teams approve and quorum is reached
    const round2 = swarm.runDeliberationRound(proposal.id);
    assert.equal(round2.status, ProposalStatus.QUORUM_REACHED);
    assert.ok(round2.receipt instanceof SwarmConsensusReceipt);
    assert.ok(round2.quorumPercent >= 67);

    // Verify receipt
    const verifyResult = round2.receipt.verify();
    assert.equal(verifyResult.valid, true);

    // Dispatch mitigation
    const dispatchResult = swarm.dispatchMitigation(proposal.id);
    assert.equal(dispatchResult.dispatched, true);
    assert.equal(dispatchResult.proposalId, proposal.id);
  });

  await t.test('SwarmConsensusReceipt detects tampering of votes and hashes', () => {
    const receipt = new SwarmConsensusReceipt({
      proposalId: 'prop-tamper-test',
      status: ProposalStatus.QUORUM_REACHED,
      quorumThreshold: 0.67,
      actualQuorum: 0.85,
      totalWeight: 5.0,
      approvedWeight: 4.25,
      rejectedWeight: 0.75,
      abstainWeight: 0,
      rounds: 1,
      votes: [
        new ConsensusVote({
          proposalId: 'prop-tamper-test',
          voterId: 'v1',
          role: AgentRole.BLUE_TEAM,
          decision: VoteDecision.APPROVE,
          weight: 4.25
        })
      ],
      mitigationPlan: { rules: ['RULE-1'] }
    });

    assert.equal(receipt.verify().valid, true);

    // Corrupt the hash
    receipt.consensusHash = 'deadbeef'.repeat(8);
    const tampered = receipt.verify();
    assert.equal(tampered.valid, false);
    assert.ok(tampered.error.includes('mismatch'));
  });
});
