import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BytecodeTargetType,
  IrOpcode,
  IrInstruction,
  BasicBlock,
  ControlFlowGraph,
  TypeReconstructor,
  DecompilerEquivalenceReceipt,
  PolyglotDecompiler
} from '../src/decompiler/polyglot_decompiler.mjs';

test('Autonomous Polyglot Bytecode Decompiler Suite', async (t) => {
  await t.test('ControlFlowGraph manages blocks, edges, and loop cycle detection', () => {
    const cfg = new ControlFlowGraph();
    const entry = cfg.getOrCreateBlock('entry');
    const loopHeader = cfg.getOrCreateBlock('loop_header');
    const loopBody = cfg.getOrCreateBlock('loop_body');
    const exit = cfg.getOrCreateBlock('exit');

    cfg.addEdge('entry', 'loop_header');
    cfg.addEdge('loop_header', 'loop_body');
    cfg.addEdge('loop_body', 'loop_header'); // Back edge
    cfg.addEdge('loop_header', 'exit');

    assert.equal(cfg.blocks.size, 4);
    assert.ok(entry.successors.has('loop_header'));
    assert.ok(loopHeader.predecessors.has('loop_body'));

    const loops = cfg.detectLoops();
    assert.ok(loops.length >= 1);
    assert.equal(loops[0].header, 'loop_header');
    assert.equal(loops[0].backEdgeFrom, 'loop_body');
  });

  await t.test('TypeReconstructor infers primitive types and generates TypeScript interface', () => {
    const reconstructor = new TypeReconstructor();
    const cfg = new ControlFlowGraph();
    const entry = cfg.getOrCreateBlock('entry');

    entry.addInstruction(new IrInstruction({ op: IrOpcode.CONST, dest: 'counter', operands: [42] }));
    entry.addInstruction(new IrInstruction({ op: IrOpcode.CONST, dest: 'apiKey', operands: ['sk_secret_123'] }));
    entry.addInstruction(new IrInstruction({ op: IrOpcode.ALLOC_OBJ, dest: 'userData' }));
    entry.addInstruction(new IrInstruction({ op: IrOpcode.SET_PROP, dest: 'userData', operands: ['userData', 'id', 'counter'] }));
    entry.addInstruction(new IrInstruction({ op: IrOpcode.SET_PROP, dest: 'userData', operands: ['userData', 'token', 'apiKey'] }));

    const typeMap = reconstructor.reconstructTypes(cfg);

    assert.equal(typeMap.get('counter').type, 'number');
    assert.equal(typeMap.get('apiKey').type, 'string');
    assert.equal(typeMap.get('userData').type, 'interface');
    assert.equal(typeMap.get('userData').properties.id, 'number');
    assert.equal(typeMap.get('userData').properties.token, 'string');

    const declarations = reconstructor.generateTypeScriptDeclarations(typeMap);
    assert.ok(declarations.includes('export interface IUserData {'));
    assert.ok(declarations.includes('id: number;'));
    assert.ok(declarations.includes('token: string;'));
  });

  await t.test('PolyglotDecompiler decompiles WebAssembly binary bytecode', () => {
    const decompiler = new PolyglotDecompiler();

    // Fabricate valid Wasm header (\0asm 0x01) followed by:
    // i32.const 10 (0x41 0x0a)
    // i32.const 20 (0x41 0x14)
    // i32.add (0x6a)
    // return (0x0f)
    const wasmBytes = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x41, 0x0a,
      0x41, 0x14,
      0x6a,
      0x0f
    ]);

    const result = decompiler.decompile(wasmBytes, { targetType: BytecodeTargetType.WASM_BINARY });

    assert.ok(result.code.includes('executeDecompiledFunction'));
    assert.ok(result.receipt instanceof DecompilerEquivalenceReceipt);
    assert.equal(result.receipt.targetType, BytecodeTargetType.WASM_BINARY);
    assert.equal(result.receipt.status, 'VERIFIED');
    assert.equal(result.receipt.verify().valid, true);
  });

  await t.test('PolyglotDecompiler decompiles JS VM bytecode array', () => {
    const decompiler = new PolyglotDecompiler();

    const jsBytecode = [
      { op: 'CONST', args: [100] },
      { op: 'STORE', args: ['maxRetries'] },
      { op: 'CONST', args: ['https://api.internal/v1'] },
      { op: 'STORE', args: ['endpoint'] },
      { op: 'LOAD', args: ['endpoint'] },
      { op: 'CALL', args: ['fetch', 1] },
      { op: 'RETURN' }
    ];

    const result = decompiler.decompile(jsBytecode, { targetType: BytecodeTargetType.JS_BYTECODE_VM });

    assert.ok(result.code.includes('fetch'));
    assert.ok(result.receipt.verify().valid, true);
    assert.ok(result.cfg.blocks.size >= 1);
  });

  await t.test('PolyglotDecompiler decompiles Edge Isolate Worker bundles with KV bindings', () => {
    const decompiler = new PolyglotDecompiler();

    const edgeScript = `
      export default {
        async fetch(request, env) {
          const cached = await env.AUTH_KV.get('session_key');
          return new Response(cached || 'ok');
        }
      };
    `;

    const result = decompiler.decompile(edgeScript, { targetType: BytecodeTargetType.EDGE_ISOLATE_WORKER });

    assert.ok(result.code.includes('AUTH_KV') || result.code.includes('workerEnv'));
    assert.equal(result.receipt.status, 'VERIFIED');
    assert.equal(result.receipt.verify().valid, true);
  });

  await t.test('DecompilerEquivalenceReceipt detects tampering and validates integrity', () => {
    const receipt = new DecompilerEquivalenceReceipt({
      targetType: BytecodeTargetType.WASM_BINARY,
      inputHash: 'abcd'.repeat(16),
      instructionCount: 12,
      blockCount: 3,
      typeConfidenceScore: 0.95,
      liftedAstHash: '1234'.repeat(16),
      generatedCode: 'export function run() {}',
      status: 'VERIFIED'
    });

    assert.equal(receipt.verify().valid, true);

    // Tamper with instruction count
    receipt.instructionCount = 999;
    assert.equal(receipt.verify().valid, false);
    assert.ok(receipt.verify().error.includes('mismatch'));
  });
});
