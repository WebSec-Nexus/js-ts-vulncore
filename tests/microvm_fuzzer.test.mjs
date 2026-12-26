// Role: Test Suite for Micro-VM Isolated Dynamic Fuzzing Daemon
import { describe, it } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import {
  MicroVmSandbox,
  MicroVmFuzzingDaemon,
  FuzzPayloadMutator,
  FuzzStatus,
  JsTsScanner
} from '../src/index.mjs';

describe('Micro-VM Isolated Dynamic Fuzzing Daemon Suite', () => {
  it('MicroVmSandbox: executes code in strict isolate context without host primitives', () => {
    const sandbox = new MicroVmSandbox({ timeoutMs: 500 });

    const safeRun = sandbox.execute(`
      const a = 10;
      const b = 20;
      a + b;
    `);
    assert.strictEqual(safeRun.success, true);
    assert.strictEqual(safeRun.result, 30);
    assert.strictEqual(safeRun.timedOut, false);

    // Host primitives (process, require, Buffer) must be undefined
    const checkGlobals = sandbox.execute(`
      ({
        hasProcess: typeof process !== 'undefined',
        hasRequire: typeof require !== 'undefined'
      })
    `);
    assert.strictEqual(checkGlobals.result.hasProcess, false);
    assert.strictEqual(checkGlobals.result.hasRequire, false);
  });

  it('MicroVmSandbox: enforces strict execution timeout on infinite loops', () => {
    const sandbox = new MicroVmSandbox({ timeoutMs: 30 });
    const hangRun = sandbox.execute(`
      while (true) {}
    `);
    assert.strictEqual(hangRun.success, false);
    assert.strictEqual(hangRun.timedOut, true);
  });

  it('FuzzPayloadMutator: produces targeted mutation vectors per category', () => {
    const protoVectors = FuzzPayloadMutator.generatePayloads('PROTOTYPE_POLLUTION');
    assert.strictEqual(protoVectors.length >= 3, true);

    const cmdVectors = FuzzPayloadMutator.generatePayloads('COMMAND_INJECTION');
    assert.strictEqual(cmdVectors.some(v => v.includes('VULNCORE_PWNED')), true);

    const redosVectors = FuzzPayloadMutator.generatePayloads('REDOS');
    assert.strictEqual(redosVectors.length >= 2, true);
  });

  it('MicroVmFuzzingDaemon: confirms prototype pollution vulnerability on vulnerable function', () => {
    const daemon = new MicroVmFuzzingDaemon({ timeoutMs: 500 });

    // Insecure merge function vulnerable to prototype pollution
    const vulnerableMerge = `
      function(input) {
        function merge(target, src) {
          for (const key of Object.keys(src)) {
            if (typeof src[key] === 'object' && src[key] !== null) {
              if (!target[key]) target[key] = {};
              merge(target[key], src[key]);
            } else {
              target[key] = src[key];
            }
          }
          return target;
        }
        return merge({}, input);
      }
    `;

    const receipt = daemon.fuzzTarget(vulnerableMerge, 'PROTOTYPE_POLLUTION');
    assert.strictEqual(typeof receipt.receiptId, 'string');
    assert.strictEqual(receipt.receiptId.startsWith('FUZZ-RECEIPT-'), true);
    assert.strictEqual(receipt.status, FuzzStatus.CONFIRMED_VULNERABLE);
    assert.strictEqual(receipt.iterations >= 1, true);
    assert.strictEqual(typeof receipt.sha256Signature, 'string');
    assert.strictEqual(receipt.sha256Signature.length, 64);
  });

  it('MicroVmFuzzingDaemon: marks safe function as RESILIENT', () => {
    const daemon = new MicroVmFuzzingDaemon({ timeoutMs: 500 });

    // Safe merge function with prototype key check
    const safeMerge = `
      function(input) {
        const target = {};
        for (const k in input) {
          if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
          target[k] = input[k];
        }
        return target;
      }
    `;

    const receipt = daemon.fuzzTarget(safeMerge, 'PROTOTYPE_POLLUTION');
    assert.strictEqual(receipt.status, FuzzStatus.RESILIENT);
    assert.strictEqual(receipt.triggerPayload, null);
  });

  it('MicroVmFuzzingDaemon: detects ReDoS exponential backtracking as RESOURCE_EXHAUSTION', () => {
    const daemon = new MicroVmFuzzingDaemon({ timeoutMs: 30 });

    // Exponential regex backtracking
    const redosFn = `
      function(str) {
        const regex = /^(a+)+$/;
        return regex.test(str);
      }
    `;

    const receipt = daemon.fuzzTarget(redosFn, 'REDOS', {
      payloads: ['a'.repeat(30) + '!']
    });

    assert.strictEqual(receipt.status, FuzzStatus.RESOURCE_EXHAUSTION);
  });

  it('integrates with JsTsScanner.prototype.runFuzzCampaign', () => {
    const scanner = new JsTsScanner();
    const findings = [
      { ruleId: 'JS-SEC-001', name: 'Prototype Pollution', line: 1 }
    ];
    const sourceCode = `Object.assign({}, req.body);`;

    const campaign = scanner.runFuzzCampaign(findings, sourceCode);
    assert.strictEqual(campaign.totalCampaigns, 1);
    assert.strictEqual(Array.isArray(campaign.receipts), true);
    assert.strictEqual(campaign.receipts.length, 1);
  });
});
