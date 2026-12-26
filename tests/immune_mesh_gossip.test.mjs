import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  GossipMessageType,
  PeerStatus,
  ThreatSignatureAlert,
  MeshMicroPatch,
  ImmuneMeshReceipt,
  ImmuneMeshPeer,
  ImmuneMeshNetwork
} from '../src/mesh/immune_mesh_gossip.mjs';

test('Decentralized Autonomous Security Immune Mesh & Gossip Protocol Suite', async (t) => {
  await t.test('ThreatSignatureAlert generates and verifies cryptographic signature', () => {
    const alert = new ThreatSignatureAlert({
      alertId: 'alert-xss-001',
      cweId: 'CWE-79',
      severity: 'CRITICAL',
      threatPattern: '<script>.*</script>',
      emitterPeerId: 'peer-alpha-01'
    });

    assert.ok(alert.verify());
    assert.equal(alert.cweId, 'CWE-79');
    assert.equal(alert.severity, 'CRITICAL');

    // Tamper test
    alert.severity = 'LOW';
    assert.equal(alert.verify(), false);
  });

  await t.test('MeshMicroPatch verifies author signature and rejects tampered diff', () => {
    const patch = new MeshMicroPatch({
      patchId: 'patch-cmd-injection-01',
      targetCwe: 'CWE-78',
      patchDiff: '--- a/app.js\n+++ b/app.js\n- exec(userInput)\n+ execFile(cmd, [arg])',
      authorKey: 'root_nexus_security_key'
    });

    assert.ok(patch.verify());
    assert.equal(patch.targetCwe, 'CWE-78');

    // Alter patchDiff
    patch.patchDiff = 'evil code';
    assert.equal(patch.verify(), false);
  });

  await t.test('ImmuneMeshPeer rejects unauthorized or invalid patches', () => {
    const peer = new ImmuneMeshPeer({
      peerId: 'peer-target',
      trustedAuthors: ['root_nexus_security_key']
    });

    const maliciousPatch = new MeshMicroPatch({
      patchId: 'patch-malicious',
      patchDiff: 'console.log("hacked")',
      authorKey: 'untrusted_attacker_key'
    });

    const accepted = peer.receivePatch(maliciousPatch);
    assert.equal(accepted, false);
    assert.equal(peer.appliedPatches.has('patch-malicious'), false);
    assert.ok(peer.reputationScore < 100);
  });

  await t.test('ImmuneMeshNetwork forms topology and achieves 100% epidemic fleet immunization', () => {
    const network = new ImmuneMeshNetwork();

    // Create a 5-node cluster
    const peers = [];
    for (let i = 1; i <= 5; i++) {
      const p = network.addPeer({
        peerId: `cluster-node-0${i}`,
        clusterName: 'prod-mesh'
      });
      peers.push(p);
    }

    network.formMeshTopology();

    const validPatch = new MeshMicroPatch({
      patchId: 'patch-redos-01',
      targetCwe: 'CWE-1333',
      patchDiff: '--- a/regex.js\n+++ b/regex.js\n- const r = /(a+)+$/;\n+ const r = /^a+$/;',
      authorKey: 'root_nexus_security_key'
    });

    const receipt = network.dispersePatchAndAttest(validPatch, 'cluster-node-01');

    assert.ok(receipt instanceof ImmuneMeshReceipt);
    assert.equal(receipt.totalPeers, 5);
    assert.equal(receipt.immunizedPeers, 5);
    assert.equal(receipt.coveragePercentage, 100.0);
    assert.ok(receipt.convergenceRounds >= 1);
    assert.ok(receipt.verify());

    // Verify all nodes have applied the patch locally
    for (const p of peers) {
      assert.ok(p.appliedPatches.has('patch-redos-01'));
    }
  });

  await t.test('ImmuneMeshReceipt detects tampering of fleet metrics', () => {
    const receipt = new ImmuneMeshReceipt({
      patchId: 'patch-test',
      totalPeers: 10,
      immunizedPeers: 10,
      coveragePercentage: 100.0,
      convergenceRounds: 2,
      meshTopologyDigest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    });

    assert.ok(receipt.verify());

    // Tampering test
    receipt.immunizedPeers = 3;
    assert.equal(receipt.verify(), false);
  });
});
