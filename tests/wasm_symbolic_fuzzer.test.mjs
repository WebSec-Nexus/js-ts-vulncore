// Role: Unit & Integration Tests for WebAssembly Symbolic Fuzzing Subsystem
// Flow: Test LEB128 Encoding/Decoding -> Test Wasm Parser -> Test Symbolic VM Memory Bounds -> Test Fuzzing Engine & Receipt

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeVarUint,
  decodeVarInt,
  encodeVarUint,
  encodeVarInt,
  WasmOpcode,
  WasmViolationType,
  WasmBinaryParser,
  WasmSymbolicVm,
  WasmSymbolicFuzzer,
  SymbolicWasmValue
} from '../src/wasm_fuzz/wasm_symbolic_fuzzer.mjs';

describe('WebAssembly Dynamic Symbolic Fuzzing Suite', () => {
  describe('LEB128 Integer Encoders & Decoders', () => {
    test('encodes and decodes unsigned LEB128 values', () => {
      const testValues = [0, 1, 127, 128, 255, 624485, 16384, 0x7fffffff];
      for (const val of testValues) {
        const encoded = encodeVarUint(val);
        const decoded = decodeVarUint(encoded, 0);
        assert.equal(decoded.value, val);
        assert.equal(decoded.length, encoded.length);
      }
    });

    test('encodes and decodes signed LEB128 values', () => {
      const testValues = [0, 1, -1, 63, -64, 127, -128, -624485, 123456];
      for (const val of testValues) {
        const encoded = encodeVarInt(val);
        const decoded = decodeVarInt(encoded, 0);
        assert.equal(decoded.value, val);
        assert.equal(decoded.length, encoded.length);
      }
    });
  });

  describe('WasmBinaryParser', () => {
    test('rejects truncated or invalid magic binaries', () => {
      assert.throws(() => new WasmBinaryParser(Buffer.from([0x00, 0x01])).parse(), /file too small/);
      assert.throws(() => new WasmBinaryParser(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])).parse(), /magic header/);
    });

    test('parses synthetic WebAssembly binary correctly', () => {
      // i32.const 42, local.set 0
      const synthetic = WasmSymbolicFuzzer.createSyntheticModule([
        WasmOpcode.I32_CONST, 0x2a,
        WasmOpcode.LOCAL_SET, 0x00
      ]);

      const parser = new WasmBinaryParser(synthetic).parse();
      assert.equal(parser.memories.length, 1);
      assert.equal(parser.memories[0].initial, 1);
      assert.equal(parser.codes.length, 1);
      assert.ok(parser.codes[0].instructions.length >= 2);
    });
  });

  describe('WasmSymbolicVm Memory Bounds Auditing', () => {
    test('permits in-bounds concrete linear memory writes and loads', () => {
      const vm = new WasmSymbolicVm({ memoryPages: 1 }); // 65,536 bytes
      const instructions = [
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 1024 } }, // base address
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 1234 } }, // value
        { opcode: WasmOpcode.I32_STORE, immediates: { align: 2, offset: 0 } },
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 1024 } },
        { opcode: WasmOpcode.I32_LOAD, immediates: { align: 2, offset: 0 } }
      ];

      vm.execute(instructions);
      assert.equal(vm.violations.length, 0);
      assert.equal(vm.memoryAccesses.length, 2);
    });

    test('detects out-of-bounds concrete linear memory writes beyond page limit', () => {
      const vm = new WasmSymbolicVm({ memoryPages: 1 }); // 64 KiB
      const instructions = [
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 70000 } }, // base address > 65536
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 999 } },
        { opcode: WasmOpcode.I32_STORE, immediates: { align: 2, offset: 0 } }
      ];

      vm.execute(instructions);
      assert.equal(vm.violations.length, 1);
      assert.equal(vm.violations[0].type, WasmViolationType.OUT_OF_BOUNDS_WRITE);
      assert.equal(vm.violations[0].severity, 'CRITICAL');
      assert.equal(vm.violations[0].effectiveAddress, 70000);
    });

    test('detects 4-byte write boundary overflow near 65,536 border', () => {
      const vm = new WasmSymbolicVm({ memoryPages: 1 }); // 65,536 bytes
      // 65534 + 4 bytes write = 65538 > 65536 (OOB!)
      const instructions = [
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 65534 } },
        { opcode: WasmOpcode.I32_CONST, immediates: { value: 1 } },
        { opcode: WasmOpcode.I32_STORE, immediates: { align: 2, offset: 0 } }
      ];

      vm.execute(instructions);
      assert.equal(vm.violations.length, 1);
      assert.equal(vm.violations[0].type, WasmViolationType.OUT_OF_BOUNDS_WRITE);
    });

    test('flags unconstrained symbolic pointer dereferences', () => {
      const vm = new WasmSymbolicVm({ memoryPages: 1 });
      const symPointer = new SymbolicWasmValue('user_input_ptr');
      const instructions = [
        { opcode: WasmOpcode.LOCAL_GET, immediates: { index: 0 } },
        { opcode: WasmOpcode.I32_LOAD, immediates: { align: 2, offset: 16 } }
      ];

      vm.execute(instructions, [symPointer]);
      assert.equal(vm.violations.length, 1);
      assert.equal(vm.violations[0].type, WasmViolationType.OUT_OF_BOUNDS_READ);
      assert.equal(vm.violations[0].severity, 'HIGH');
    });
  });

  describe('WasmSymbolicFuzzer Automated Dynamic Fuzzing', () => {
    test('confirms memory safety for well-bounded Wasm function', () => {
      // Safe function: writes to fixed offset 128
      const safeModule = WasmSymbolicFuzzer.createSyntheticModule([
        WasmOpcode.I32_CONST, 0x80, 0x01, // 128
        WasmOpcode.I32_CONST, 0x07, // value 7
        WasmOpcode.I32_STORE, 0x02, 0x00 // store
      ]);

      const fuzzer = new WasmSymbolicFuzzer();
      const receipt = fuzzer.fuzz(safeModule);

      assert.equal(receipt.memorySafe, true);
      assert.ok(receipt.receiptHash);
      assert.equal(receipt.receiptHash.length, 64);
      assert.ok(receipt.totalIterations > 0);
    });

    test('fuzzes and identifies linear memory violations in vulnerable Wasm function', () => {
      // Vulnerable function: takes param 0 as pointer and writes to it directly without bounds check
      const vulnModule = WasmSymbolicFuzzer.createSyntheticModule([
        WasmOpcode.LOCAL_GET, 0x00, // input pointer
        WasmOpcode.I32_CONST, 0x55, // value
        WasmOpcode.I32_STORE, 0x02, 0x00 // store
      ]);

      const fuzzer = new WasmSymbolicFuzzer();
      const receipt = fuzzer.fuzz(vulnModule);

      // Should identify critical OOB write violations when mutated pointer >= 65534
      assert.equal(receipt.memorySafe, false);
      const oobWrites = receipt.violations.filter((v) => v.type === WasmViolationType.OUT_OF_BOUNDS_WRITE);
      assert.ok(oobWrites.length > 0);
    });
  });
});
