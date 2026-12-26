// Role: Unit Test Suite for FIRST CVSS v3.1 Math Formula
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { CvssCalculator } from '../src/cve/cvss_calculator.mjs';

describe('CvssCalculator FIRST.org Formula Validation', () => {
  it('calculates score 9.8 for CRITICAL vector (Network, Low AC, None PR/UI, High Impact)', () => {
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const score = CvssCalculator.calculateScore(vector);
    assert.strictEqual(score, 9.8);
    assert.strictEqual(CvssCalculator.getSeverityRating(score), 'CRITICAL');
  });

  it('calculates score for Scope Changed vectors', () => {
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';
    const score = CvssCalculator.calculateScore(vector);
    assert.strictEqual(score, 6.1);
    assert.strictEqual(CvssCalculator.getSeverityRating(score), 'MEDIUM');
  });

  it('calculates score for HIGH severity SSRF vector', () => {
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N';
    const score = CvssCalculator.calculateScore(vector);
    assert.strictEqual(score, 8.6);
    assert.strictEqual(CvssCalculator.getSeverityRating(score), 'HIGH');
  });

  it('returns 0.0 for zero impact vector', () => {
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N';
    const score = CvssCalculator.calculateScore(vector);
    assert.strictEqual(score, 0.0);
    assert.strictEqual(CvssCalculator.getSeverityRating(score), 'NONE');
  });
});
