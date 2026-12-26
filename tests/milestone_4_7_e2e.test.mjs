import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  TemporalNodeType,
  HyperEdgeRelationType,
  RaceHazardType,
  TemporalHyperGraphEngine,
  TemporalAttentionReceipt
} from '../src/temporal/temporal_hypergraph_taint.mjs';
import {
  EnclavePlatformType,
  EnclaveEvidence,
  MultiCloudRelayReceipt,
  CrossCloudAttestationRelay
} from '../src/relay/multi_cloud_attestation_relay.mjs';
import {
  MeshMicroPatch,
  ImmuneMeshReceipt,
  ImmuneMeshNetwork
} from '../src/mesh/immune_mesh_gossip.mjs';

test('Milestone 4.7 End-to-End Integration Suite', async (t) => {
  await t.test(
    'Closed-loop: Temporal Hypergraph detects async race hazard -> Multi-cloud ZK relay validates enclave scan -> Immune mesh disseminates micro-patch',
    () => {
      // 1. Stage A: Temporal Hyper-Graph Dynamic Taint Attention Network
      const temporalEngine = new TemporalHyperGraphEngine({ dimension: 16, numHeads: 4 });
      temporalEngine.ingestAsyncTrace([
        {
          sourceId: 'auth_middleware_validator',
          sourceName: 'verifySession()',
          sourceType: TemporalNodeType.CALL_SITE,
          targetIds: ['shared_auth_context'],
          targetType: TemporalNodeType.VARIABLE,
          relationType: HyperEdgeRelationType.RACE_WINDOW,
          tainted: true,
          tick: 1,
          weight: 2.0
        },
        {
          sourceId: 'concurrent_unauthenticated_req',
          sourceName: 'req.body.bypass',
          sourceType: TemporalNodeType.ASYNC_MUTATION,
          targetIds: ['shared_auth_context'],
          targetType: TemporalNodeType.VARIABLE,
          relationType: HyperEdgeRelationType.CONCURRENT_MUTATION,
          tainted: true,
          tick: 2,
          weight: 2.2
        },
        {
          sourceId: 'shared_auth_context',
          sourceName: 'shared_auth_context',
          sourceType: TemporalNodeType.VARIABLE,
          targetIds: ['critical_fund_transfer_sink'],
          targetType: TemporalNodeType.STORAGE_IO,
          relationType: HyperEdgeRelationType.READ_AFTER_ASYNC_WRITE,
          tainted: true,
          tick: 5,
          weight: 1.8
        }
      ]);

      const { hazards, receipt: temporalReceipt } = temporalEngine.analyze({ threshold: 0.1 });
      assert.ok(hazards.length > 0);
      assert.ok(temporalReceipt instanceof TemporalAttentionReceipt);
      assert.ok(temporalReceipt.verify());

      const toctouHazard = hazards.find((h) => h.hazardType === RaceHazardType.TOCTOU);
      assert.ok(toctouHazard, 'Should have discovered TOCTOU race hazard');

      // 2. Stage B: Multi-Cloud Confidential Attestation Relay (AWS Nitro -> Azure SGX)
      const relay = new CrossCloudAttestationRelay();
      const nitroMeasurement = 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0';
      const evidence = new EnclaveEvidence({
        platform: EnclavePlatformType.AWS_NITRO,
        measurement: nitroMeasurement,
        userData: temporalReceipt.receiptHash
      });

      const relayReceipt = relay.relayAttestation(
        evidence,
        EnclavePlatformType.AWS_NITRO,
        EnclavePlatformType.AZURE_DCAP_SGX_TDX
      );

      assert.ok(relayReceipt instanceof MultiCloudRelayReceipt);
      assert.ok(relayReceipt.verify());
      assert.equal(relayReceipt.goldenMatched, true);
      assert.ok(relayReceipt.validatorQuorumSize >= 3);

      // 3. Stage C: Decentralized Autonomous Security Immune Mesh & Threat Gossip
      const immuneNetwork = new ImmuneMeshNetwork();
      for (let i = 1; i <= 6; i++) {
        immuneNetwork.addPeer({
          peerId: `enterprise-node-0${i}`,
          clusterName: 'fleet-cluster-prod'
        });
      }
      immuneNetwork.formMeshTopology();

      const microPatch = new MeshMicroPatch({
        patchId: `autopatch-toctou-${temporalReceipt.receiptId}`,
        targetCwe: 'CWE-362',
        patchDiff: '--- a/auth.js\n+++ b/auth.js\n- await verifySession(); writeData();\n+ await mutex.runExclusive(async () => { await verifySession(); writeData(); });',
        verificationReceiptDigest: relayReceipt.receiptHash,
        authorKey: 'root_nexus_security_key'
      });

      const meshReceipt = immuneNetwork.dispersePatchAndAttest(microPatch, 'enterprise-node-01');

      assert.ok(meshReceipt instanceof ImmuneMeshReceipt);
      assert.ok(meshReceipt.verify());
      assert.equal(meshReceipt.totalPeers, 6);
      assert.equal(meshReceipt.immunizedPeers, 6);
      assert.equal(meshReceipt.coveragePercentage, 100.0);

      // Verify cross-cryptographic binding
      assert.equal(microPatch.verificationReceiptDigest, relayReceipt.receiptHash);
      assert.equal(evidence.userData, temporalReceipt.receiptHash);
    }
  );
});
