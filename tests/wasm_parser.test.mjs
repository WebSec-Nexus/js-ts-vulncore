// Role: Unit and Integration Test Suite for WebAssembly / Rust Pratt Parser Hybrid Mode (M2.1-B)
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  isWasmSupported,
  loadWasmModule,
  WasmPrattParser,
  HybridAstParser
} from '../src/core/wasm_parser_loader.mjs';
import { JsTsLexer, TokenType } from '../src/core/js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from '../src/core/js_ts_ast_parser.mjs';
import { JsTsScanner } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WASM_PATH = path.resolve(__dirname, '../src/wasm/pratt_parser.wasm');

describe('M2.1-B: WebAssembly Pratt Parser Loader & Memory Management', () => {
  it('detects WebAssembly runtime support and binary file existence', () => {
    assert.strictEqual(isWasmSupported(), true, 'Expected WebAssembly to be supported');
    assert.strictEqual(isWasmSupported(WASM_PATH), true, 'Expected default wasm file to exist');
    assert.strictEqual(isWasmSupported('non_existent.wasm'), false, 'Expected non-existent path to return false');
  });

  it('loads WebAssembly module and verifies version 0x0201', () => {
    const instance = loadWasmModule();
    assert.ok(instance, 'Failed to instantiate Wasm module');
    assert.strictEqual(typeof instance.exports.wasm_version, 'function');
    assert.strictEqual(typeof instance.exports.alloc, 'function');
    assert.strictEqual(typeof instance.exports.dealloc, 'function');
    assert.strictEqual(typeof instance.exports.fast_scan_tokens, 'function');
    assert.strictEqual(typeof instance.exports.match_brackets, 'function');
    assert.ok(instance.exports.memory, 'Expected memory export');

    const version = instance.exports.wasm_version();
    assert.strictEqual(version, 0x0201, 'Expected Wasm version 0x0201 (v2.1)');
  });

  it('allocates and deallocates linear memory through WasmPrattParser', () => {
    const parser = new WasmPrattParser();
    assert.strictEqual(parser.wasmVersion(), 0x0201);

    const size = 1024;
    const ptr = parser.alloc(size);
    assert.ok(ptr > 0, 'Allocated pointer should be non-zero');

    // Write test bytes into memory
    const memView = new Uint8Array(parser.memory.buffer, ptr, size);
    memView.fill(0xaa);
    assert.strictEqual(memView[0], 0xaa);
    assert.strictEqual(memView[size - 1], 0xaa);

    // Deallocate
    parser.dealloc(ptr, size);
  });

  it('matches bracket pairs and calculates nesting depth', () => {
    const parser = new WasmPrattParser();
    const code = 'function calculate() { const matrix = [[1, 2], [3, 4]]; return (matrix[0][0] + 1); }';
    const pairs = parser.matchBrackets(code);

    assert.ok(Array.isArray(pairs));
    assert.ok(pairs.length >= 7, `Expected at least 7 bracket pairs, got ${pairs.length}`);

    // Verify all pairs have open, close, kind, depth
    for (const pair of pairs) {
      assert.strictEqual(typeof pair.open, 'number');
      assert.strictEqual(typeof pair.close, 'number');
      assert.ok(pair.close > pair.open, 'Close position must be after open position');
      assert.ok(['()', '[]', '{}'].includes(pair.kind), `Invalid bracket kind: ${pair.kind}`);
      assert.ok(pair.depth >= 1, `Depth should be >= 1, got ${pair.depth}`);
    }
  });
});

describe('M2.1-B: Wasm and Native JsTsLexer 100% Tokenization Parity', () => {
  const parser = new WasmPrattParser();

  function assertTokensMatch(source, label) {
    const nativeLexer = new JsTsLexer(source, 'test.js');
    const nativeTokens = nativeLexer.tokenize();

    const wasmTokens = parser.tokenize(source, 'test.js');

    assert.strictEqual(
      wasmTokens.length,
      nativeTokens.length,
      `[${label}] Token count mismatch: native=${nativeTokens.length}, wasm=${wasmTokens.length}`
    );

    for (let i = 0; i < nativeTokens.length; i++) {
      const n = nativeTokens[i];
      const w = wasmTokens[i];

      assert.strictEqual(w.type, n.type, `[${label} token #${i}] type mismatch: expected ${n.type}, got ${w.type}`);
      assert.strictEqual(w.value, n.value, `[${label} token #${i}] value mismatch: expected ${JSON.stringify(n.value)}, got ${JSON.stringify(w.value)}`);
      assert.strictEqual(w.line, n.line, `[${label} token #${i}] line mismatch: expected ${n.line}, got ${w.line}`);
      assert.strictEqual(w.column, n.column, `[${label} token #${i}] column mismatch: expected ${n.column}, got ${w.column}`);
      assert.strictEqual(w.start, n.start, `[${label} token #${i}] start mismatch: expected ${n.start}, got ${w.start}`);
      assert.strictEqual(w.end, n.end, `[${label} token #${i}] end mismatch: expected ${n.end}, got ${w.end}`);
    }
  }

  it('matches native tokens on standard JS declarations and literals', () => {
    assertTokensMatch('const count = 42; let message = "hello world";', 'JS Basics');
    assertTokensMatch('let x = true; const y = false; const z = null;', 'Booleans & Null');
    assertTokensMatch('const hex = 0x1a2b; const bin = 0b1010; const big = 9007199254740991n;', 'Number formats');
  });

  it('matches native tokens on template literals with nested expressions', () => {
    assertTokensMatch('`Simple template literal without subs`', 'Simple template');
    assertTokensMatch('`User ${user.id} logged in with ${role.name} status`', 'Interpolated template');
    assertTokensMatch('`Escaped \\`backtick\\` and \\$dollar`', 'Escaped template');
  });

  it('matches native tokens on modern ECMAScript operators', () => {
    assertTokensMatch('const val = obj?.prop ?? "default";', 'Optional Chaining & Nullish Coalescing');
    assertTokensMatch('a ??= 10; b &&= true; c ||= "fallback";', 'Logical Assignments');
    assertTokensMatch('const copy = { ...obj }; const [a, ...rest] = arr;', 'Spread & Rest');
  });

  it('matches native tokens on private fields and unicode escapes', () => {
    assertTokensMatch('class SecHandler { #privateKey = "\\u0041\\u{1F600}"; }', 'Private field & Unicode');
  });

  it('matches native tokens on regex literals vs division operators', () => {
    assertTokensMatch('const r = /([a-z]+)+/g; const d = 10 / 2;', 'Regex vs Division');
    assertTokensMatch('return /test/i;', 'Regex after return');
    assertTokensMatch('( /a/ + /b/ );', 'Regex after delimiters');
  });

  it('matches native tokens on TypeScript type annotations and keywords', () => {
    assertTokensMatch(
      'const count: number = 10; function greet(name: string): string { return "Hi " + name; }',
      'TypeScript Annotations'
    );
    assertTokensMatch(
      'interface User { id: number; name: string; } type ID = string | number;',
      'TS Interface & Type'
    );
  });

  it('matches native tokens on JSX elements and nested tags', () => {
    assertTokensMatch(
      '<UserBadge username={user.name} active={true} />',
      'JSX Self-Closing'
    );
    assertTokensMatch(
      '<Component prop={(x, { y = 1 }) => <Sub { ...x } />} />',
      'Complex JSX with Arrow Function'
    );
  });
});

describe('M2.1-B: HybridAstParser AST Parity & Feature Flags', () => {
  const hybridWasm = new HybridAstParser({ useWasm: true });
  const hybridNative = new HybridAstParser({ useWasm: false });

  function parseWithNative(code) {
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens);
    return parser.parse();
  }

  it('ensures activeMode reflects configuration', () => {
    assert.strictEqual(hybridWasm.activeMode, 'wasm');
    assert.strictEqual(hybridNative.activeMode, 'native');
  });

  it('produces 100% identical AST for destructuring and member expressions', () => {
    const code = 'const { user, query: { id } } = req.body;';
    const wasmAst = hybridWasm.parse(code);
    const nativeAst = parseWithNative(code);

    assert.deepStrictEqual(wasmAst, nativeAst);
  });

  it('produces 100% identical AST for functions and arrow expressions', () => {
    const code = 'function add(a, b) { return a + b; } const mul = (x, y) => x * y;';
    const wasmAst = hybridWasm.parse(code);
    const nativeAst = parseWithNative(code);

    assert.deepStrictEqual(wasmAst, nativeAst);
  });

  it('produces 100% identical AST for class declarations and methods', () => {
    const code = `
      class SecurityController extends BaseController {
        static handle(req) {
          return req.body;
        }
      }
    `;
    const wasmAst = hybridWasm.parse(code);
    const nativeAst = parseWithNative(code);

    assert.deepStrictEqual(wasmAst, nativeAst);
  });

  it('produces 100% identical AST for ternary conditional expressions with right-associativity', () => {
    const code = 'const res = isValid ? accept() : fallback ? tryAgain() : reject();';
    const wasmAst = hybridWasm.parse(code);
    const nativeAst = parseWithNative(code);

    assert.deepStrictEqual(wasmAst, nativeAst);
  });

  it('produces 100% identical AST for complex JSX expressions', () => {
    const code = '<Component prop={(x, { y = 1 }) => <Sub { ...x } />} />';
    const wasmAst = hybridWasm.parse(code);
    const nativeAst = parseWithNative(code);

    assert.deepStrictEqual(wasmAst, nativeAst);
  });
});

describe('M2.1-B: Graceful Fallback on Disabled or Invalid Wasm', () => {
  it('gracefully falls back to native when useWasm is explicitly false', () => {
    const hybrid = new HybridAstParser({ useWasm: false });
    assert.strictEqual(hybrid.activeMode, 'native');

    const code = 'const a = 1 + 2;';
    const ast = hybrid.parse(code);
    assert.strictEqual(ast.type, NodeTypes.PROGRAM);
    assert.strictEqual(ast.body[0].type, NodeTypes.VARIABLE_DECLARATION);
  });

  it('gracefully falls back to native when provided with an invalid wasm buffer', () => {
    const corruptBuffer = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0xff, 0xff, 0xff, 0xff]);
    const hybrid = new HybridAstParser({ wasmBuffer: corruptBuffer });

    // Should not crash and should fall back to native mode
    assert.strictEqual(hybrid.activeMode, 'native');

    const code = 'function fallbackCheck() { return "recovered"; }';
    const tokens = hybrid.tokenize(code);
    assert.ok(tokens.length > 0);

    const ast = hybrid.parse(code);
    assert.strictEqual(ast.type, NodeTypes.PROGRAM);
    assert.strictEqual(ast.body[0].type, NodeTypes.FUNCTION_DECLARATION);
    assert.strictEqual(ast.body[0].id.name, 'fallbackCheck');
  });

  it('scans code seamlessly through JsTsScanner with useWasm: true', () => {
    const scanner = new JsTsScanner();
    const vulnCode = `
      const express = require('express');
      const app = express();
      app.get('/search', (req, res) => {
        const query = req.query.q;
        eval("search(" + query + ")");
      });
    `;

    const findingsWasm = scanner.scanCode(vulnCode, 'eval_test.js', { useWasm: true });
    const findingsNative = scanner.scanCode(vulnCode, 'eval_test.js', { useWasm: false });

    assert.ok(findingsWasm.length > 0, 'Expected findings in Wasm mode');
    assert.strictEqual(findingsWasm.length, findingsNative.length, 'Findings count should match');
    assert.strictEqual(findingsWasm[0].ruleId, findingsNative[0].ruleId);
  });
});
