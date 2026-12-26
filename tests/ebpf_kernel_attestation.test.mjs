// Role: Automated Unit & Integration Tests for eBPF Kernel Threat Attestation Bridge
// Flow: Kernel Event Ingestion -> Anomaly Heuristics -> Merkle Provenance Ledger -> Attestation Receipt Verification
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KernelPlatformType,
  KernelEventCategory,
  KernelThreatSeverity,
  KernelAuditEvent,
  KernelAuditStream,
  ProvenanceLedger,
  KernelAttestationReceipt,
  EbpfKernelAttestationBridge
} from '../src/ebpf_bridge/ebpf_kernel_attestation.mjs';
import { JsTsScanner } from '../src/index.mjs';

test('eBPF & ETW Kernel Threat Attestation Bridge Suite', async (t) => {
  await t.test('KernelAuditEvent: model initialization and deterministic SHA-256 hash', () => {
    const event = new KernelAuditEvent({
      platform: KernelPlatformType.LINUX_EBPF,
      pid: 1234,
      ppid: 1000,
      comm: 'node',
      syscall: 'execve',
      args: ['/bin/ls', '-la'],
      category: KernelEventCategory.PROCESS_EXEC,
      severity: KernelThreatSeverity.INFO
    });

    assert.ok(event.id.startsWith('k-evt-'));
    assert.equal(event.syscall, 'execve');
    assert.equal(event.args.length, 2);

    const hash1 = event.toHash();
    const hash2 = event.toHash();
    assert.equal(hash1, hash2);
    assert.equal(hash1.length, 64);
  });

  await t.test('KernelAuditStream: ring buffer FIFO eviction and query filtering', () => {
    const stream = new KernelAuditStream({ maxEvents: 5 });

    for (let i = 0; i < 10; i++) {
      stream.ingest({
        syscall: `sys_test_${i}`,
        category: i % 2 === 0 ? KernelEventCategory.FILE_ACCESS : KernelEventCategory.NETWORK_EGRESS,
        severity: KernelThreatSeverity.LOW
      });
    }

    assert.equal(stream.events.length, 5);
    // Oldest 0..4 should have been evicted
    assert.ok(stream.events.some((e) => e.syscall === 'sys_test_9'));
    assert.ok(!stream.events.some((e) => e.syscall === 'sys_test_0'));

    const fileEvents = stream.query({ category: KernelEventCategory.FILE_ACCESS });
    assert.ok(fileEvents.every((e) => e.category === KernelEventCategory.FILE_ACCESS));
  });

  await t.test('Anomaly Heuristics: suspicious shell spawn and sensitive file access detection', () => {
    const stream = new KernelAuditStream();

    const shellEvt = stream.ingest({
      syscall: 'execve',
      args: ['/bin/sh', '-c', 'cat /etc/passwd'],
      category: KernelEventCategory.PROCESS_EXEC
    });
    assert.equal(shellEvt.severity, KernelThreatSeverity.HIGH);
    assert.ok(shellEvt.details.includes('Suspicious shell execution'));

    const fileEvt = stream.ingest({
      syscall: 'openat',
      args: ['/etc/shadow'],
      category: KernelEventCategory.FILE_ACCESS
    });
    assert.equal(fileEvt.severity, KernelThreatSeverity.CRITICAL);
    assert.ok(fileEvt.details.includes('Unauthorized sensitive file access'));
  });

  await t.test('ProvenanceLedger: Merkle root calculation and chain integrity validation', () => {
    const ledger = new ProvenanceLedger();
    assert.equal(ledger.blocks.length, 1); // Genesis block
    assert.equal(ledger.verifyIntegrity(), true);

    const event1 = new KernelAuditEvent({ syscall: 'execve', args: ['node'] });
    const event2 = new KernelAuditEvent({ syscall: 'openat', args: ['config.json'] });
    const finding1 = { id: 'F01', ruleId: 'JS-SEC-003', file: 'app.js', line: 42 };

    const block1 = ledger.appendBlock([event1, event2], [finding1]);
    assert.equal(ledger.blocks.length, 2);
    assert.equal(block1.index, 1);
    assert.equal(block1.previousHash, ledger.blocks[0].blockHash);
    assert.equal(ledger.verifyIntegrity(), true);

    // Tamper test
    ledger.blocks[1].previousHash = 'bad_hash'.padEnd(64, '0');
    assert.equal(ledger.verifyIntegrity(), false);
  });

  await t.test('KernelAttestationReceipt: signature verification and tamper detection', () => {
    const receipt = new KernelAttestationReceipt({
      platform: KernelPlatformType.LINUX_EBPF,
      ledgerRootHash: 'abc'.padEnd(64, '0'),
      totalEventsCount: 15,
      correlatedFindingsCount: 2,
      verifiedViolationsCount: 1
    });

    assert.ok(receipt.receiptId.startsWith('k-rcpt-'));
    assert.equal(receipt.verify(), true);

    // Tamper with event count
    receipt.totalEventsCount = 999;
    assert.equal(receipt.verify(), false);
  });

  await t.test('EbpfKernelAttestationBridge: correlation and block sealing', () => {
    const bridge = new EbpfKernelAttestationBridge();

    bridge.recordEvent({
      syscall: 'execve',
      args: ['/bin/sh', '-c', 'id'],
      category: KernelEventCategory.PROCESS_EXEC,
      severity: KernelThreatSeverity.HIGH
    });

    bridge.recordEvent({
      syscall: 'openat',
      args: ['safe_file.txt'],
      category: KernelEventCategory.FILE_ACCESS,
      severity: KernelThreatSeverity.INFO
    });

    const mockFindings = [
      { id: 'finding_01', ruleId: 'JS-SEC-003', file: 'server.js', line: 15 },
      { id: 'finding_02', ruleId: 'JS-SEC-002', file: 'ui.js', line: 50 }
    ];

    const correlation = bridge.correlateFindings(mockFindings);
    assert.equal(correlation.correlated.length, 1);
    assert.equal(correlation.correlated[0].finding.ruleId, 'JS-SEC-003');
    assert.equal(correlation.unmatchedFindings.length, 1);

    const receipt = bridge.sealAttestation(mockFindings);
    assert.equal(receipt.totalEventsCount, 2);
    assert.equal(receipt.correlatedFindingsCount, 1);
    assert.equal(receipt.verify(), true);
  });

  await t.test('JsTsScanner integration: recordKernelAuditEvent & sealKernelAttestation', () => {
    const scanner = new JsTsScanner();
    const event = scanner.recordKernelAuditEvent({
      syscall: 'connect',
      args: ['127.0.0.1:8080'],
      category: KernelEventCategory.NETWORK_EGRESS
    });

    assert.ok(event.id);
    const receipt = scanner.sealKernelAttestation();
    assert.ok(receipt.receiptId);
    assert.equal(receipt.verify(), true);
  });
});
