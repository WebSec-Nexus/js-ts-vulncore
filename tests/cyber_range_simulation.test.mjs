import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  RangeZone,
  RangeNodeType,
  SwarmFaction,
  RangeNode,
  RedSwarmAgent,
  BlueSwarmAgent,
  CyberRangeSimulationReceipt,
  CyberRangeSimulator
} from '../src/range/cyber_range_simulation.mjs';

test('Autonomous Decentralized Security Cyber-Range & Multi-Swarm Simulation Suite', async (t) => {
  await t.test('RangeNode tracks unpatched vulnerabilities and patch applications', () => {
    const node = new RangeNode({
      nodeId: 'test-api-node',
      zone: RangeZone.DMZ,
      nodeType: RangeNodeType.API_GATEWAY,
      vulnerabilities: ['CWE-79', 'CWE-89']
    });

    assert.equal(node.hasUnpatchedVulnerability('CWE-79'), true);
    assert.equal(node.hasUnpatchedVulnerability('CWE-89'), true);
    assert.equal(node.hasUnpatchedVulnerability('CWE-1321'), false);

    // Apply patch to CWE-79
    node.applyPatch('CWE-79', '--- patch diff ---');
    assert.equal(node.hasUnpatchedVulnerability('CWE-79'), false);
    assert.equal(node.hasUnpatchedVulnerability('CWE-89'), true);
  });

  await t.test('RedSwarmAgent attacks target node and logs breach when unpatched', () => {
    const node = new RangeNode({
      nodeId: 'auth-server',
      vulnerabilities: ['CWE-1321']
    });

    const red = new RedSwarmAgent({
      agentId: 'red-alpha',
      targetCwe: 'CWE-1321'
    });

    const attackRes = red.attack(node);
    assert.equal(attackRes.success, true);
    assert.equal(attackRes.targetNodeId, 'auth-server');
    assert.equal(attackRes.vulnId, 'CWE-1321');
    assert.equal(node.breachHistory.length, 1);
  });

  await t.test('BlueSwarmAgent remediates vulnerability and blocks subsequent red attacks', () => {
    const node = new RangeNode({
      nodeId: 'database-service',
      vulnerabilities: ['CWE-89']
    });

    const red = new RedSwarmAgent({ agentId: 'red-beta', targetCwe: 'CWE-89' });
    const blue = new BlueSwarmAgent({ agentId: 'blue-sentinel' });

    // Initial attack succeeds
    const initialAttack = red.attack(node);
    assert.equal(initialAttack.success, true);

    // Blue deploys remediation
    const remRes = blue.remediate(node, 'CWE-89');
    assert.equal(remRes.remediated, true);
    assert.ok(remRes.patchId.startsWith('PATCH-CWE-89-'));

    // Second attack fails because patch is active
    const secondAttack = red.attack(node);
    assert.equal(secondAttack.success, false);
  });

  await t.test('CyberRangeSimulator executes default topology multi-round battle with 100% remediation', () => {
    const simulator = new CyberRangeSimulator();
    simulator.initializeDefaultTopology();

    assert.equal(simulator.nodes.size, 4);
    assert.equal(simulator.redAgents.length, 3);
    assert.equal(simulator.blueAgents.length, 2);

    const receipt = simulator.runSimulation(2);

    assert.ok(receipt.receiptId.startsWith('RANGE-RECEIPT-'));
    assert.equal(receipt.roundsExecuted, 2);
    assert.ok(receipt.totalAttacksAttempted > 0);
    assert.ok(receipt.initialBreachesDetected > 0);
    assert.equal(receipt.finalUnmitigatedBreaches, 0);
    assert.equal(receipt.defenseSuccessRatePercentage, 100.0);
    assert.equal(receipt.systemIntegrityPreserved, true);
    assert.equal(CyberRangeSimulationReceipt.verify(receipt), true);
  });

  await t.test('CyberRangeSimulationReceipt detects tampering of results', () => {
    const receipt = new CyberRangeSimulationReceipt({
      receiptId: 'RANGE-TEST-001',
      roundsExecuted: 1,
      nodeCount: 3,
      redAgentCount: 1,
      blueAgentCount: 1,
      totalAttacksAttempted: 10,
      initialBreachesDetected: 2,
      attacksRemediated: 2,
      finalUnmitigatedBreaches: 0,
      defenseSuccessRatePercentage: 100.0,
      systemIntegrityPreserved: true,
      topologyDigest: '0xabc'
    });

    assert.equal(CyberRangeSimulationReceipt.verify(receipt), true);

    const tampered = { ...receipt, defenseSuccessRatePercentage: 50.0 };
    assert.equal(CyberRangeSimulationReceipt.verify(tampered), false);
  });
});
