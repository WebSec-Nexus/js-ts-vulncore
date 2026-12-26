// Role: Automated Unit & Integration Tests for Hoare Logic & Invariant Synthesizer
// Flow: Test StateMachineModel -> Weakest Precondition -> Invariant Synthesis -> Verification -> AST Extraction
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  StateMachineModel,
  WeakestPreconditionEvaluator,
  InvariantSynthesizer,
  HoareLogicVerifier,
  HoareVerificationStatus,
  InvariantCategory,
  extractStateMachine,
  HoareProofReceipt
} from '../src/formal/hoare_state_verifier.mjs';

test('Hoare Logic & Invariant Synthesizer Suite', async (t) => {
  await t.test('StateMachineModel construction and JSON serialization', () => {
    const sm = new StateMachineModel({ id: 'sm-auth', name: 'AuthenticationController' });
    sm.addState('INIT')
      .addState('AUTHENTICATING')
      .addState('AUTHENTICATED')
      .addState('LOCKED')
      .addVariable('attempts', 'integer', { min: 0, max: 3 })
      .setInitialState('INIT', [{ variable: 'attempts', op: 'eq', value: 0 }])
      .addTransition({
        id: 't1',
        from: 'INIT',
        to: 'AUTHENTICATING',
        event: 'SUBMIT_CREDENTIALS',
        actions: [{ target: 'attempts', expr: 'attempts + 1' }]
      })
      .addTransition({
        id: 't2',
        from: 'AUTHENTICATING',
        to: 'AUTHENTICATED',
        event: 'SUCCESS',
        guard: 'attempts <= 3'
      })
      .addTransition({
        id: 't3',
        from: 'AUTHENTICATING',
        to: 'LOCKED',
        event: 'FAIL_MAX',
        guard: 'attempts >= 3'
      })
      .addSafetyProperty({
        id: 'safe-no-unauth-admin',
        formula: "state !== 'UNAUTHORIZED_ADMIN'",
        category: InvariantCategory.SAFETY
      });

    assert.equal(sm.states.size, 4);
    assert.equal(sm.transitions.length, 3);
    assert.equal(sm.initialState, 'INIT');

    const json = sm.toJSON();
    assert.equal(json.id, 'sm-auth');
    assert.equal(json.name, 'AuthenticationController');
    assert.ok(Array.isArray(json.states));
    assert.equal(json.states.length, 4);
  });

  await t.test('WeakestPreconditionEvaluator: syntactic substitution and action sequencing', () => {
    const sub = WeakestPreconditionEvaluator.substitute('balance >= 0', 'balance', 'balance - amount');
    assert.equal(sub, '(balance - amount) >= 0');

    const actions = [
      { target: 'attempts', expr: 'attempts + 1' },
      { target: 'token', expr: '12345' }
    ];
    const wp = WeakestPreconditionEvaluator.computeWpActions(actions, 'attempts <= 3 && token > 0');
    assert.ok(wp.includes('attempts + 1'));
    assert.ok(wp.includes('12345'));

    const vc = WeakestPreconditionEvaluator.computeTransitionVc(
      "state === 'INIT'",
      'attempts < 3',
      [{ target: 'attempts', expr: 'attempts + 1' }],
      'attempts <= 3'
    );
    assert.ok(vc.includes('attempts < 3'));
    assert.ok(vc.includes('(attempts + 1) <= 3'));
  });

  await t.test('InvariantSynthesizer: discovers enum domain and bounds invariants', () => {
    const sm = new StateMachineModel({ id: 'sm-counter' });
    sm.addState('ZERO')
      .addState('ONE')
      .addVariable('count', 'integer', { min: 0, max: 10 })
      .setInitialState('ZERO', [{ variable: 'count', op: 'eq', value: 0 }])
      .addTransition({
        from: 'ZERO',
        to: 'ONE',
        guard: 'count < 10',
        actions: [{ target: 'count', expr: 'count + 1' }]
      });

    const synthesizer = new InvariantSynthesizer(sm);
    const invariants = synthesizer.synthesize();
    assert.ok(invariants.length >= 2);

    const enumInv = invariants.find((i) => i.category === InvariantCategory.MUTUAL_EXCLUSION);
    assert.ok(enumInv);
    assert.ok(enumInv.formula.includes('ZERO'));
    assert.ok(enumInv.formula.includes('ONE'));
    assert.equal(enumInv.inductive, true);

    const lowerBound = invariants.find((i) => i.formula === 'count >= 0');
    assert.ok(lowerBound);
    assert.equal(lowerBound.inductive, true);
  });

  await t.test('HoareLogicVerifier: verifies fully compliant state machine', () => {
    const sm = new StateMachineModel({ id: 'sm-compliant' });
    sm.addState('IDLE')
      .addState('PROCESSING')
      .addState('COMPLETED')
      .setInitialState('IDLE')
      .addTransition({ from: 'IDLE', to: 'PROCESSING' })
      .addTransition({ from: 'PROCESSING', to: 'COMPLETED' })
      .addTransition({ from: 'COMPLETED', to: 'IDLE' })
      .addSafetyProperty({
        id: 'safety-rule',
        formula: "state !== 'FORBIDDEN'"
      });

    const verifier = new HoareLogicVerifier();
    const receipt = verifier.verify(sm);

    assert.equal(receipt.status, HoareVerificationStatus.VERIFIED);
    assert.equal(receipt.counterexamples.length, 0);
    assert.equal(receipt.deadlocks.length, 0);
    assert.equal(receipt.unreachableStates.length, 0);
    assert.ok(receipt.verifyIntegrity());
  });

  await t.test('HoareLogicVerifier: detects transition into bad state and deadlocks', () => {
    const sm = new StateMachineModel({ id: 'sm-flawed' });
    sm.addState('ACTIVE')
      .addState('STUCK')
      .addState('DANGEROUS_STATE')
      .setInitialState('ACTIVE')
      .addBadState('DANGEROUS_STATE')
      .addTransition({ from: 'ACTIVE', to: 'DANGEROUS_STATE' })
      .addTransition({ from: 'ACTIVE', to: 'STUCK' })
      .addSafetyProperty({
        id: 'no-danger',
        formula: "state !== 'DANGEROUS_STATE'"
      });

    const verifier = new HoareLogicVerifier();
    const receipt = verifier.verify(sm);

    assert.equal(receipt.status, HoareVerificationStatus.VIOLATED);
    assert.ok(receipt.counterexamples.length > 0);
    assert.equal(receipt.counterexamples[0].to, 'DANGEROUS_STATE');
    // STUCK has no outgoing transitions
    assert.ok(receipt.deadlocks.some((d) => d.state === 'STUCK'));
    assert.ok(receipt.verifyIntegrity());
  });

  await t.test('extractStateMachine: extracts model from JS code switch and XState styles', () => {
    const code = `
      const AppStates = {
        INIT: 'INIT',
        AUTHENTICATED: 'AUTHENTICATED',
        ADMIN: 'ADMIN'
      };

      let state = 'INIT';
      let retryCount = 0;

      function handleEvent(event) {
        switch (state) {
          case 'INIT':
            if (retryCount < 3) {
              retryCount++;
              state = 'AUTHENTICATED';
            }
            break;
          case 'AUTHENTICATED':
            state = 'ADMIN';
            break;
        }
      }
    `;

    const model = extractStateMachine(code);
    assert.ok(model.states.has('INIT'));
    assert.ok(model.states.has('AUTHENTICATED'));
    assert.ok(model.states.has('ADMIN'));
    assert.equal(model.initialState, 'INIT');
    assert.ok(model.transitions.length >= 2);

    const verifier = new HoareLogicVerifier();
    const receipt = verifier.verify(model);
    assert.ok(receipt.statesCount >= 3);
  });

  await t.test('HoareProofReceipt: verifies cryptographic tamper resistance', () => {
    const receipt = new HoareProofReceipt({
      stateMachineId: 'sm-test-hash',
      status: HoareVerificationStatus.VERIFIED,
      statesCount: 3,
      transitionsCount: 2
    });

    assert.equal(receipt.verifyIntegrity(), true);

    // Tamper with receipt status
    receipt.status = HoareVerificationStatus.VIOLATED;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
