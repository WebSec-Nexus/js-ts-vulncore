import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  StdpNeuronType,
  NeuromorphicStdpTaintLearner,
  StdpLearningReceipt
} from '../src/stdp/neuromorphic_stdp_learner.mjs';
import {
  RollupType,
  CrossRollupMessageProof,
  CrossRollupAttestationReceipt,
  CrossRollupStateBridge
} from '../src/rollup/zk_cross_rollup_bridge.mjs';
import {
  RangeZone,
  RangeNodeType,
  CyberRangeSimulationReceipt,
  CyberRangeSimulator
} from '../src/range/cyber_range_simulation.mjs';

test('Milestone 4.8 End-to-End Integration Suite', async (t) => {
  await t.test(
    'Closed-loop: STDP Learner adapts synaptic weights -> ZK Cross-Rollup relays multi-chain proof -> Cyber-Range simulates swarm defense',
    () => {
      // 1. Stage A: Neuromorphic Event-Driven STDP Taint Learner
      const stdpLearner = new NeuromorphicStdpTaintLearner({ aPlus: 0.3, tauPlusMs: 15.0 });
      stdpLearner.connectSynapse('cross_chain_relayer_input', 'sink_rollup_dispatch', 1.0);
      stdpLearner.registerNeuron('sink_rollup_dispatch', StdpNeuronType.SINK);

      stdpLearner.ingestSpikeStream([
        { neuronId: 'cross_chain_relayer_input', neuronType: StdpNeuronType.SOURCE, timestampMs: 10 },
        { neuronId: 'sink_rollup_dispatch', neuronType: StdpNeuronType.SINK, timestampMs: 18 }
      ]);

      const stdpReceipt = stdpLearner.generateReceipt({ sink_rollup_dispatch: 7.0 });
      assert.ok(stdpReceipt.receiptId.startsWith('STDP-RECEIPT-'));
      assert.equal(StdpLearningReceipt.verify(stdpReceipt), true);
      assert.ok(stdpReceipt.sinkAttentionCalibrations[0].calibratedScore > 7.0);

      // 2. Stage B: Heterogeneous Zero-Knowledge Cross-Rollup State Attestation Bridge
      const rollupBridge = new CrossRollupStateBridge({ fraudProofWindowBlocks: 16 });
      rollupBridge.registerRollupState({
        rollupType: RollupType.ARBITRUM_NITRO,
        chainId: 42161,
        blockNumber: 5000,
        stateRoot: '0xarb_nitro_state_5000',
        transactionRoot: '0xarb_nitro_tx_5000'
      });

      const messageProof = new CrossRollupMessageProof({
        messageId: 'MSG-E2E-M48-001',
        sourceRollup: RollupType.ARBITRUM_NITRO,
        targetRollup: RollupType.ZKSYNC_ERA,
        sourceBlockNumber: 5000,
        senderContract: '0xRelayerArb',
        targetContract: '0xRelayerZkSync',
        payload: { event: 'ATTESTATION_RELAY', stdpReceiptId: stdpReceipt.receiptId }
      });

      const rollupReceipt = rollupBridge.relayAttestation(messageProof, {
        currentSourceHeadBlock: 5050
      });

      assert.ok(rollupReceipt.receiptId.startsWith('ROLLUP-ATTEST-'));
      assert.equal(CrossRollupAttestationReceipt.verify(rollupReceipt), true);
      assert.equal(rollupReceipt.validityAttested, true);

      // 3. Stage C: Autonomous Decentralized Security Cyber-Range & Multi-Swarm Simulation
      const simulator = new CyberRangeSimulator();
      simulator.initializeDefaultTopology();

      // Add specialized cross-rollup bridge node
      simulator.addNode({
        nodeId: 'cross-rollup-relay-node-01',
        zone: RangeZone.INTERNAL_SERVICES,
        nodeType: RangeNodeType.API_GATEWAY,
        ipAddress: '10.0.5.1',
        vulnerabilities: ['CWE-1321']
      });

      const rangeReceipt = simulator.runSimulation(3);
      assert.ok(rangeReceipt.receiptId.startsWith('RANGE-RECEIPT-'));
      assert.equal(CyberRangeSimulationReceipt.verify(rangeReceipt), true);
      assert.equal(rangeReceipt.defenseSuccessRatePercentage, 100.0);
      assert.equal(rangeReceipt.systemIntegrityPreserved, true);
      assert.equal(rangeReceipt.finalUnmitigatedBreaches, 0);
    }
  );
});
