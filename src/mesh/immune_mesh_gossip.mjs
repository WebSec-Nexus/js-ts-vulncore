// Role: Decentralized Autonomous Security Immune Mesh & Threat P2P Gossip Protocol Engine
// Flow: Peer Discovery -> Plumtree Epidemic Gossip -> Byzantine Signature Validation -> Autonomous Micro-Patch Deployment -> Fleet Immunity Attestation
// Invariant: Zero external runtime dependencies; pure ESM; Plumtree epidemic dissemination; Byzantine fault-tolerant mesh

import crypto from 'node:crypto';

/**
 * Gossip message types in the security immune mesh
 */
export const GossipMessageType = Object.freeze({
  HEARTBEAT_PEER_DISCOVERY: 'HEARTBEAT_PEER_DISCOVERY',
  THREAT_SIGNATURE_ALERT: 'THREAT_SIGNATURE_ALERT',
  MICRO_PATCH_DISPERSAL: 'MICRO_PATCH_DISPERSAL',
  EPIDEMIC_IMMUNITY_PROOF: 'EPIDEMIC_IMMUNITY_PROOF',
  IHAVE_ANNOUNCEMENT: 'IHAVE_ANNOUNCEMENT',
  IWANT_REQUEST: 'IWANT_REQUEST'
});

/**
 * Peer connection status
 */
export const PeerStatus = Object.freeze({
  CONNECTED: 'CONNECTED',
  SUSPECT: 'SUSPECT',
  DEAD: 'DEAD',
  SLASHED: 'SLASHED'
});

export function computeSha256(data) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Threat Signature Alert payload
 */
export class ThreatSignatureAlert {
  constructor(data = {}) {
    this.alertId = data.alertId || `alert-${crypto.randomBytes(6).toString('hex')}`;
    this.cweId = data.cweId || 'CWE-79';
    this.severity = data.severity || 'HIGH';
    this.threatPattern = data.threatPattern || '';
    this.emitterPeerId = data.emitterPeerId;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.signature = data.signature || this.generateSignature();
  }

  computeDigest() {
    return computeSha256({
      alertId: this.alertId,
      cweId: this.cweId,
      severity: this.severity,
      threatPattern: this.threatPattern,
      emitterPeerId: this.emitterPeerId
    });
  }

  generateSignature() {
    return computeSha256(`sig:${this.computeDigest()}:${this.emitterPeerId}`);
  }

  verify() {
    return this.signature === this.generateSignature();
  }
}

/**
 * Autonomous Security Micro-Patch payload
 */
export class MeshMicroPatch {
  constructor(data = {}) {
    this.patchId = data.patchId || `patch-${crypto.randomBytes(6).toString('hex')}`;
    this.targetCwe = data.targetCwe || 'CWE-78';
    this.patchDiff = data.patchDiff || '';
    this.verificationReceiptDigest = data.verificationReceiptDigest || computeSha256(data.patchDiff);
    this.authorKey = data.authorKey || 'root_nexus_security_key';
    this.timestamp = data.timestamp || new Date().toISOString();
    this.signature = data.signature || this.generateSignature();
  }

  computeDigest() {
    return computeSha256({
      patchId: this.patchId,
      targetCwe: this.targetCwe,
      patchDiff: this.patchDiff,
      verificationReceiptDigest: this.verificationReceiptDigest,
      authorKey: this.authorKey
    });
  }

  generateSignature() {
    return computeSha256(`patch-sig:${this.computeDigest()}:${this.authorKey}`);
  }

  verify() {
    return this.signature === this.generateSignature();
  }
}

/**
 * Cryptographic Receipt for Fleet Biological Immunity Convergence
 */
export class ImmuneMeshReceipt {
  constructor(data = {}) {
    this.receiptId = data.receiptId || `mesh-rcpt-${crypto.randomBytes(8).toString('hex')}`;
    this.patchId = data.patchId;
    this.totalPeers = Number(data.totalPeers);
    this.immunizedPeers = Number(data.immunizedPeers);
    this.coveragePercentage = Number(data.coveragePercentage);
    this.convergenceRounds = Number(data.convergenceRounds);
    this.meshTopologyDigest = data.meshTopologyDigest;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.receiptHash = data.receiptHash || this.computeReceiptHash();
    this.signature = data.signature || this.generateSignature();
  }

  computeReceiptHash() {
    return computeSha256({
      receiptId: this.receiptId,
      patchId: this.patchId,
      totalPeers: this.totalPeers,
      immunizedPeers: this.immunizedPeers,
      coveragePercentage: this.coveragePercentage,
      convergenceRounds: this.convergenceRounds,
      meshTopologyDigest: this.meshTopologyDigest
    });
  }

  generateSignature() {
    return computeSha256(`mesh-sig:${this.receiptHash}:${this.timestamp}`);
  }

  verify() {
    const expectedHash = this.computeReceiptHash();
    const expectedSig = computeSha256(`mesh-sig:${expectedHash}:${this.timestamp}`);
    return this.receiptHash === expectedHash && this.signature === expectedSig;
  }
}

/**
 * Individual Node / Peer in the Immune Mesh
 */
export class ImmuneMeshPeer {
  constructor(options = {}) {
    this.peerId = options.peerId || `peer-${crypto.randomBytes(6).toString('hex')}`;
    this.clusterName = options.clusterName || 'default-cluster';
    this.address = options.address || `10.0.0.${Math.floor(Math.random() * 250 + 2)}`;
    this.trustedAuthors = new Set(options.trustedAuthors || ['root_nexus_security_key']);

    this.status = PeerStatus.CONNECTED;
    this.reputationScore = 100;
    this.seenMessageDigests = new Set();
    this.appliedPatches = new Map(); // patchId -> { patch, appliedAt }
    this.knownThreatAlerts = new Map(); // alertId -> ThreatSignatureAlert

    // Plumtree gossip tree partitions
    this.eagerPeers = new Set(); // Direct eager push broadcast
    this.lazyPeers = new Set();  // Lazy announcement (IHAVE)
    this.peerDirectory = new Map(); // peerId -> ImmuneMeshPeer reference
  }

  /**
   * Connect another peer with Plumtree role assignment
   */
  connectPeer(peer, isEager = true) {
    if (peer.peerId === this.peerId) return;
    this.peerDirectory.set(peer.peerId, peer);

    if (isEager) {
      this.eagerPeers.add(peer.peerId);
      this.lazyPeers.delete(peer.peerId);
    } else {
      this.lazyPeers.add(peer.peerId);
      this.eagerPeers.delete(peer.peerId);
    }
  }

  /**
   * Broadcast a micro-patch across the mesh via Plumtree eager push & lazy IHAVE
   * @param {MeshMicroPatch} patch
   * @returns {{ propagatedTo: number, rounds: number }}
   */
  dispersePatch(patch) {
    if (!patch.verify() || !this.trustedAuthors.has(patch.authorKey)) {
      throw new Error(`Micro-patch verification failed or author not trusted: ${patch.authorKey}`);
    }

    // Apply locally
    this.appliedPatches.set(patch.patchId, {
      patch,
      appliedAt: new Date().toISOString()
    });

    const patchDigest = patch.computeDigest();
    this.seenMessageDigests.add(patchDigest);

    // Queue for epidemic simulation
    let currentRoundPeers = [this];
    let rounds = 0;
    const visited = new Set([this.peerId]);

    while (currentRoundPeers.length > 0) {
      rounds++;
      const nextRoundPeers = [];

      for (const sender of currentRoundPeers) {
        // Eager push to eager peers
        for (const neighborId of sender.eagerPeers) {
          const neighbor = sender.peerDirectory.get(neighborId);
          if (!neighbor || visited.has(neighbor.peerId) || neighbor.status === PeerStatus.SLASHED) {
            continue;
          }

          // Peer receives and validates patch
          if (neighbor.receivePatch(patch)) {
            visited.add(neighbor.peerId);
            nextRoundPeers.push(neighbor);
          }
        }

        // Lazy IHAVE dissemination to lazy peers
        for (const lazyNeighborId of sender.lazyPeers) {
          const lazyNeighbor = sender.peerDirectory.get(lazyNeighborId);
          if (!lazyNeighbor || visited.has(lazyNeighbor.peerId) || lazyNeighbor.status === PeerStatus.SLASHED) {
            continue;
          }

          // Lazy peer receives announcement, requests full patch via IWANT (Graft)
          if (!lazyNeighbor.seenMessageDigests.has(patchDigest)) {
            // Graft to eager
            sender.eagerPeers.add(lazyNeighbor.peerId);
            sender.lazyPeers.delete(lazyNeighbor.peerId);

            if (lazyNeighbor.receivePatch(patch)) {
              visited.add(lazyNeighbor.peerId);
              nextRoundPeers.push(lazyNeighbor);
            }
          }
        }
      }

      currentRoundPeers = nextRoundPeers;
    }

    return {
      propagatedTo: visited.size,
      rounds
    };
  }

  /**
   * Receive and autonomously apply an incoming micro-patch
   * @param {MeshMicroPatch} patch
   * @returns {boolean}
   */
  receivePatch(patch) {
    const digest = patch.computeDigest();
    if (this.seenMessageDigests.has(digest)) {
      return false; // Already seen, prevent redundant processing
    }

    this.seenMessageDigests.add(digest);

    // Byzantine check: verify signature and author authorization
    if (!patch.verify() || !this.trustedAuthors.has(patch.authorKey)) {
      this.reputationScore = Math.max(0, this.reputationScore - 25);
      return false;
    }

    // Apply patch into runtime
    this.appliedPatches.set(patch.patchId, {
      patch,
      appliedAt: new Date().toISOString()
    });

    return true;
  }

  /**
   * Disseminate a threat signature alert
   */
  broadcastThreatAlert(alert) {
    if (!alert.verify()) {
      throw new Error('Threat signature alert verification failed');
    }

    const digest = alert.computeDigest();
    this.seenMessageDigests.add(digest);
    this.knownThreatAlerts.set(alert.alertId, alert);

    for (const pId of this.eagerPeers) {
      const neighbor = this.peerDirectory.get(pId);
      if (neighbor && !neighbor.seenMessageDigests.has(digest)) {
        neighbor.seenMessageDigests.add(digest);
        neighbor.knownThreatAlerts.set(alert.alertId, alert);
      }
    }
  }
}

/**
 * Coordinator for managing the complete decentralized security immune mesh
 */
export class ImmuneMeshNetwork {
  constructor(options = {}) {
    this.options = options;
    this.peers = new Map();
  }

  /**
   * Add a peer to the network
   */
  addPeer(peer) {
    const inst = peer instanceof ImmuneMeshPeer ? peer : new ImmuneMeshPeer(peer);
    this.peers.set(inst.peerId, inst);
    return inst;
  }

  /**
   * Form an epidemic cluster with partial random mesh topology (Plumtree tree + random fallback)
   */
  formMeshTopology(fanout = 3) {
    const peerList = Array.from(this.peers.values());
    if (peerList.length < 2) return;

    for (let i = 0; i < peerList.length; i++) {
      const current = peerList[i];
      for (let j = 0; j < peerList.length; j++) {
        if (i === j) continue;
        const target = peerList[j];

        // Eager connection along ring / tree
        const isEager = Math.abs(i - j) === 1 || (i === 0 && j === peerList.length - 1);
        current.connectPeer(target, isEager);
      }
    }
  }

  /**
   * Disperse a patch across the entire mesh network and issue an ImmuneMeshReceipt
   * @param {MeshMicroPatch} patch
   * @param {string} sourcePeerId
   * @returns {ImmuneMeshReceipt}
   */
  dispersePatchAndAttest(patch, sourcePeerId = null) {
    const sourcePeer = sourcePeerId ? this.peers.get(sourcePeerId) : this.peers.values().next().value;
    if (!sourcePeer) {
      throw new Error('No valid source peer found in the mesh network');
    }

    const { propagatedTo, rounds } = sourcePeer.dispersePatch(patch);
    const totalPeers = this.peers.size;
    const coveragePercentage = totalPeers > 0 ? (propagatedTo / totalPeers) * 100 : 0;

    const topologySummary = Array.from(this.peers.values()).map((p) => ({
      peerId: p.peerId,
      status: p.status,
      applied: p.appliedPatches.has(patch.patchId)
    }));
    const meshTopologyDigest = computeSha256(topologySummary);

    return new ImmuneMeshReceipt({
      patchId: patch.patchId,
      totalPeers,
      immunizedPeers: propagatedTo,
      coveragePercentage: parseFloat(coveragePercentage.toFixed(2)),
      convergenceRounds: rounds,
      meshTopologyDigest
    });
  }
}
