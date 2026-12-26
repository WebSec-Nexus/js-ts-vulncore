// Role: Integration Tests for Milestone 4.1 Subsystems & JsTsScanner Prototypes
// Flow: Test JsTsScanner.prototype methods -> Test CLI Subcommands -> Verify End-to-End Interoperability
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import {
  JsTsScanner,
  createScanner,
  StateMachineModel,
  HoareVerificationStatus,
  ChainEnvelopeType
} from '../src/index.mjs';

const cliPath = path.resolve('bin/cli.mjs');

test('Milestone 4.1 Integration & Prototype APIs Suite', async (t) => {
  const scanner = createScanner();

  await t.test('JsTsScanner.prototype.verifyStateMachine', () => {
    const code = `
      let state = 'IDLE';
      function step() {
        if (state === 'IDLE') {
          state = 'PROCESSING';
        } else if (state === 'PROCESSING') {
          state = 'COMPLETED';
        }
      }
    `;
    const receipt = scanner.verifyStateMachine(code);
    assert.ok(receipt);
    assert.ok(receipt.receiptHash);
    assert.ok(receipt.verifyIntegrity());
  });

  await t.test('JsTsScanner.prototype.proveStarkTrace & verifyStarkProof', () => {
    const trace = [
      { step: 0, pc: 1, nodeHash: 100, taint: 0 },
      { step: 1, pc: 2, nodeHash: 200, taint: 0 }
    ];
    const proofReceipt = scanner.proveStarkTrace(trace);
    assert.ok(proofReceipt);
    assert.equal(proofReceipt.boundaryValid, true);

    const isValid = scanner.verifyStarkProof(proofReceipt);
    assert.equal(isValid, true);
  });

  await t.test('JsTsScanner.prototype.signAttestationFrost & verifyAttestationFrost', () => {
    const msg = 'ATTESTATION_PAYLOAD_INTEGRATION_TEST';
    const sigReceipt = scanner.signAttestationFrost(msg, {
      threshold: 3,
      totalCount: 5,
      envelopeType: ChainEnvelopeType.SOLANA_INSTRUCTION
    });
    assert.ok(sigReceipt);
    assert.equal(sigReceipt.verified, true);

    const isValid = scanner.verifyAttestationFrost(sigReceipt);
    assert.equal(isValid, true);
  });

  await t.test('CLI subcommand execution: hoare-verify, stark-prove/verify, frost-sign/verify', () => {
    const tmpDir = path.resolve('temp_test_m41');
    if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true });

    const smFile = path.join(tmpDir, 'test_sm.js');
    fs.writeFileSync(
      smFile,
      `
      let state = 'INIT';
      switch (state) {
        case 'INIT':
          state = 'ACTIVE';
          break;
        case 'ACTIVE':
          state = 'DONE';
          break;
      }
    `,
      'utf8'
    );

    // 1. hoare-verify
    const resHoare = spawnSync('node', [cliPath, 'hoare-verify', smFile, '--format=json'], { encoding: 'utf8' });
    assert.equal(resHoare.status, 0);
    const parsedHoare = JSON.parse(resHoare.stdout);
    assert.equal(parsedHoare.status, 'VERIFIED');

    // 2. stark-prove & stark-verify
    const traceFile = path.join(tmpDir, 'trace.json');
    fs.writeFileSync(
      traceFile,
      JSON.stringify([
        { step: 0, pc: 1, nodeHash: 111, taint: 0 },
        { step: 1, pc: 2, nodeHash: 222, taint: 0 }
      ]),
      'utf8'
    );
    const starkOutFile = path.join(tmpDir, 'stark_receipt.json');
    const resStarkProve = spawnSync(
      'node',
      [cliPath, 'stark-prove', traceFile, '--format=json', `--output=${starkOutFile}`],
      { encoding: 'utf8' }
    );
    assert.equal(resStarkProve.status, 0);

    const resStarkVerify = spawnSync('node', [cliPath, 'stark-verify', starkOutFile], { encoding: 'utf8' });
    assert.equal(resStarkVerify.status, 0);
    assert.ok(resStarkVerify.stdout.includes('100% VERIFIED'));

    // 3. frost-sign & frost-verify
    const frostOutFile = path.join(tmpDir, 'frost_receipt.json');
    const resFrostSign = spawnSync(
      'node',
      [cliPath, 'frost-sign', 'TEST_CLI_MESSAGE', '--format=json', `--output=${frostOutFile}`],
      { encoding: 'utf8' }
    );
    assert.equal(resFrostSign.status, 0);

    const resFrostVerify = spawnSync('node', [cliPath, 'frost-verify', frostOutFile], { encoding: 'utf8' });
    assert.equal(resFrostVerify.status, 0);
    assert.ok(resFrostVerify.stdout.includes('100% VERIFIED'));

    // Cleanup
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });
});
