// Role: JsTsScanner M5.5 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createScanner,
  AstNodeType,
  SlashingFaultType
} from '../src/index.mjs';

test('JsTsScanner M5.5 Integration Suite', async (t) => {
  const scanner = createScanner();

  await t.test('minimizeExploitPath creates QuantumAnnealer and extracts exploit trajectory', () => {
    const astTrace = {
      nodes: [
        { id: 'src_input', type: AstNodeType.SOURCE, baseTaint: 1.0 },
        { id: 'intermediate_fn', type: AstNodeType.PROPAGATION },
        { id: 'exec_sink', type: AstNodeType.SINK }
      ],
      edges: [
        { from: 'src_input', to: 'intermediate_fn', weight: 1.0, transferRate: 0.95 },
        { from: 'intermediate_fn', to: 'exec_sink', weight: 1.0, transferRate: 0.95 }
      ]
    };

    const res = scanner.minimizeExploitPath(astTrace, {
      trotterSlices: 8,
      steps: 80,
      seed: 42
    });

    assert.ok(res.receipt);
    assert.ok(res.receipt.verify());
    assert.ok(res.isExploitable);
    assert.deepEqual(res.exploitPath, ['src_input', 'intermediate_fn', 'exec_sink']);
  });

  await t.test('executeStateSlashing slashes offending validator and records insurance deposit', () => {
    const slasher = scanner.createStateSlasher();
    slasher.registerValidator({
      validatorId: 'val-test-m55',
      publicKey: 'pk-test-m55',
      stake: 300000
    });

    const res = scanner.executeStateSlashing({
      faultType: SlashingFaultType.EQUIVOCATION_DOUBLE_SIGN,
      validatorId: 'val-test-m55',
      height: 900,
      view: 2,
      headerA: '0xheaderA',
      headerB: '0xheaderB',
      signatureA: 'sigA',
      signatureB: 'sigB',
      reporterId: 'reporter-01'
    }, { slasher });

    assert.equal(res.confiscatedStake, 300000);
    assert.equal(res.whistleblowerBounty, 45000);
    assert.equal(res.insuranceDeposit, 255000);
    assert.ok(res.receipt.verify());
  });

  await t.test('analyzeReservoirStream ingests events and produces transient receipt', () => {
    const events = [
      { astDepth: 3, tokenRate: 40, taintDelta: 0.1 },
      { astDepth: 5, tokenRate: 60, taintDelta: 0.2 },
      { astDepth: 25, tokenRate: 500, taintDelta: 0.95, isSink: true }
    ];

    const res = scanner.analyzeReservoirStream(events, {
      reservoirSize: 32
    });

    assert.ok(res.receipt);
    assert.ok(res.receipt.verify());
    assert.ok(res.scores.length === 3);
  });
});
