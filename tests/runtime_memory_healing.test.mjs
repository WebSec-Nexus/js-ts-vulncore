// Role: Test Specialist for Autonomous Kernel Runtime Memory Healing & Live Stack Relocation
// Flow: Unit & Integrity Tests -> Stack Frame & Shadow Stack -> Heap Slab Allocation & Overflow Detection -> Live Stack Relocation -> Heap Compaction & Migration -> Receipt Verification
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: 100% test pass rate; zero process termination; strict deterministic assertions

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  MemoryCorruptionType,
  HealingAction,
  SlabState,
  VirtualStackFrame,
  ShadowStackTracker,
  HeapSlabManager,
  LiveStackRelocator,
  MemoryHealingReceipt,
  RuntimeMemoryHealingEngine
} from '../src/healing/runtime_memory_healing.mjs';

test('Autonomous Kernel Runtime Memory Healing Suite', async (t) => {
  await t.test('VirtualStackFrame verifies canary word and computes integrity checksum', () => {
    const frame = new VirtualStackFrame({
      frameId: 'frame_test_01',
      functionName: 'native_ffi_parse',
      locals: { arg0: 42, bufPtr: '0x1000' }
    });

    const origCanary = frame.canary;
    assert.equal(frame.verifyCanary(origCanary), true);
    assert.equal(frame.isCorrupted, false);

    // Tampered canary
    assert.equal(frame.verifyCanary('corrupted_canary_value'), false);
    assert.equal(frame.isCorrupted, true);

    const checksum = frame.computeChecksum();
    assert.equal(typeof checksum, 'string');
    assert.equal(checksum.length, 64);
  });

  await t.test('ShadowStackTracker pushes, peeks, verifies and pops frame records', () => {
    const tracker = new ShadowStackTracker();
    const frame1 = new VirtualStackFrame({ frameId: 'f1', functionName: 'func1' });
    const frame2 = new VirtualStackFrame({ frameId: 'f2', functionName: 'func2' });

    tracker.pushFrame(frame1);
    assert.equal(tracker.depth, 1);
    assert.equal(tracker.verifyTop(frame1), true);

    tracker.pushFrame(frame2);
    assert.equal(tracker.depth, 2);
    assert.equal(tracker.peek().frameId, 'f2');

    const popped = tracker.popFrame();
    assert.equal(popped.frameId, 'f2');
    assert.equal(tracker.depth, 1);

    const shadowRecord = tracker.getShadowRecord('f1');
    assert.ok(shadowRecord);
    assert.equal(shadowRecord.functionName, 'func1');
  });

  await t.test('HeapSlabManager handles allocation, detected buffer overflow and double free', () => {
    const heap = new HeapSlabManager({ slabSize: 4096, redZoneSize: 8 });
    const { ptr, size, slabId } = heap.allocateChunk('slab_01', 32, 'packet_buffer');

    assert.ok(ptr > 0);
    assert.equal(size, 32);

    // Valid write within bounds
    const writeRes = heap.writeChunk(ptr, 0, Buffer.from('Safe memory payload'));
    assert.equal(writeRes.success, true);
    assert.equal(writeRes.overflow, false);

    // Buffer overflow write past bounds
    const overflowData = Buffer.alloc(40); // 40 > 32
    const overflowRes = heap.writeChunk(ptr, 0, overflowData);
    assert.equal(overflowRes.success, false);
    assert.equal(overflowRes.overflow, true);
    assert.ok(overflowRes.overflowBytes > 0);

    // Free chunk and detect double-free
    heap.freeChunk(ptr);
    assert.throws(() => {
      heap.freeChunk(ptr);
    }, /Double-free violation/);

    // Detect use-after-free
    assert.throws(() => {
      heap.writeChunk(ptr, 0, 'data after free');
    }, /Use-after-free violation/);
  });

  await t.test('HeapSlabManager compactAndMigrate isolates corrupted slab and migrates uncorrupted chunks', () => {
    const heap = new HeapSlabManager({ slabSize: 4096 });
    const chunk1 = heap.allocateChunk('slab_tainted', 32, 'active_session');
    const chunk2 = heap.allocateChunk('slab_tainted', 64, 'config_cache');
    const chunk3 = heap.allocateChunk('slab_tainted', 16, 'ephemeral_token');

    // Free chunk 3
    heap.freeChunk(chunk3.ptr);

    // Compact and migrate uncorrupted chunks
    const migration = heap.compactAndMigrate('slab_tainted');
    assert.ok(migration.newSlabId.includes('slab_tainted_healed'));
    assert.equal(migration.migratedChunks, 2);
    assert.ok(migration.migratedPointers.has(chunk1.ptr));
    assert.ok(migration.migratedPointers.has(chunk2.ptr));

    // Old slab is quarantined
    const oldSlab = heap.slabs.get('slab_tainted');
    assert.equal(oldSlab.state, SlabState.QUARANTINED);
  });

  await t.test('LiveStackRelocator safely relocates frame to isolated memory segment', () => {
    const tracker = new ShadowStackTracker();
    const frame = new VirtualStackFrame({
      frameId: 'frame_eval',
      functionName: 'evalExpression',
      rbp: 0x7ffe1000,
      rsp: 0x7ffe0e00,
      returnAddress: 0x00405020,
      locals: { expr: '1 + 2', depth: 2 }
    });

    tracker.pushFrame(frame);

    // Simulate stack corruption (canary smashed)
    frame.canary = 'deadbeef_corrupted';
    frame.isCorrupted = true;

    const relocator = new LiveStackRelocator({ quarantineStackBase: 0x80000000 });
    const result = relocator.relocateFrame(frame, tracker);

    assert.ok(result.relocatedFrame);
    assert.equal(result.relocatedFrame.functionName, 'evalExpression');
    assert.equal(result.relocatedFrame.returnAddress, 0x00405020);
    assert.deepEqual(result.relocatedFrame.locals, { expr: '1 + 2', depth: 2 });
    assert.ok(result.newRbp >= 0x80000000);
    assert.equal(frame.relocatedTo, result.relocatedFrame.frameId);
  });

  await t.test('RuntimeMemoryHealingEngine performs end-to-end zero-crash healing with signed receipts', () => {
    const engine = new RuntimeMemoryHealingEngine();

    // Clean execution flow
    const frameClean = engine.enterFunction('cleanFunction', { a: 10 });
    const cleanResult = engine.exitFunction(frameClean);
    assert.equal(cleanResult.status, 'CLEAN');

    // Execution with stack smashing corruption
    const frameSmash = engine.enterFunction('vulnerableFFI', { buffer: 'taint' });
    // Simulate memory smash
    frameSmash.canary = 'smashed_canary';

    const healResult = engine.exitFunction(frameSmash);
    assert.equal(healResult.status, 'HEALED');
    assert.ok(healResult.receipt instanceof MemoryHealingReceipt);
    assert.equal(healResult.receipt.corruptionType, MemoryCorruptionType.STACK_CANARY_CORRUPTED);
    assert.equal(healResult.receipt.actionTaken, HealingAction.RELOCATE_STACK);
    assert.equal(healResult.receipt.processTerminated, false);
    assert.ok(healResult.receipt.verifyIntegrity());

    // Heap corruption healing
    const heapReceipt = engine.healHeapCorruption('slab_01', MemoryCorruptionType.BUFFER_OVERFLOW, 0x10000050);
    assert.ok(heapReceipt instanceof MemoryHealingReceipt);
    assert.equal(heapReceipt.actionTaken, HealingAction.QUARANTINE_SLAB);
    assert.equal(heapReceipt.processTerminated, false);
    assert.ok(heapReceipt.verifyIntegrity());
  });
});
