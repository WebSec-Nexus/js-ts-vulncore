import test from 'node:test';
import assert from 'node:assert/strict';

import {
  NeuromorphicSnnPredictor,
  NeuromorphicAnomalyClass,
  FleetImmunizationManager,
  FleetPolicyType,
  QuantumEntropyHarvester,
  EntropySourceType
} from '../src/index.mjs';

test('Milestone 4.4 End-to-End Integration Suite', async (t) => {
  await t.test('Closed-loop: SNN predicts zero-day -> DAO votes on fleet immunization -> Quantum entropy seeds keygen', () => {
    // Stage 1: Neuromorphic SNN identifies zero-day risk in candidate code
    const zeroDayPayload = `
      export function handleRequest(req) {
        const cmd = req.query.c;
        const executor = new Function("c", "\\x65\\x76\\x61\\x6c(c); child_process.exec(c);");
        Object.prototype.__proto__.backdoor = true;
        return executor(cmd);
      }
    `;

    const predictor = new NeuromorphicSnnPredictor({ simulationSteps: 50 });
    const predictionReceipt = predictor.predict(zeroDayPayload);

    assert.ok(predictionReceipt.verify());
    assert.ok(predictionReceipt.emergenceScore >= 0.3);
    assert.notEqual(predictionReceipt.classification, NeuromorphicAnomalyClass.BENIGN_SAFE);

    // Stage 2: Security DAO deliberates and dispatches fleet immunization
    const fleet = FleetImmunizationManager.createDefaultFleet();
    const proposer = Array.from(fleet.members.values())[0];

    const proposal = fleet.submitProposal({
      title: `Immunize Fleet against ${predictionReceipt.classification} (Emergence: ${predictionReceipt.emergenceScore})`,
      proposerAddress: proposer.address,
      policyType: FleetPolicyType.RUNTIME_ZERO_DAY_QUARANTINE,
      targetPackages: ['web-gateway'],
      invariantRuleHash: predictionReceipt.signature,
      patchContent: `// Auto-generated circuit breaker for ${predictionReceipt.classification}`
    });

    // Fleet nodes cast quadratic votes
    const nodes = Array.from(fleet.members.values());
    fleet.castVote(proposal.proposalId, nodes[0].address, 'yes', 6);
    fleet.castVote(proposal.proposalId, nodes[1].address, 'yes', 5);
    fleet.castVote(proposal.proposalId, nodes[2].address, 'yes', 4);

    const immunizationReceipt = fleet.finalizeProposal(proposal.proposalId);
    assert.ok(immunizationReceipt.verify());
    assert.equal(immunizationReceipt.approvingNodeCount, 3);
    assert.ok(immunizationReceipt.rollbackVerificationToken.startsWith('rb-'));

    // Stage 3: Quantum Entropy Harvester provides certified true randomness for key derivation
    const harvester = new QuantumEntropyHarvester({ sourceType: EntropySourceType.QUANTUM_VACUUM });
    const { bytes, receipt: entropyReceipt } = harvester.harvest(48);

    assert.equal(bytes.length, 48);
    assert.ok(entropyReceipt.verify());
    assert.ok(entropyReceipt.minEntropyEst >= 6.0);
    assert.equal(entropyReceipt.healthTestResults.monobit.passed, true);
  });
});
