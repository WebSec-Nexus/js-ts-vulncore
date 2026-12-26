// Role: FIRST.org CVSS v3.1 Specification Mathematical Calculation Engine
// Flow: CVSS Vector String -> Metric Extraction -> Base Score Equation -> Severity Classification
// Invariant: 100% compliant with FIRST CVSS v3.1 specification; zero external dependencies

export const CVSS_METRICS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR_U: { N: 0.85, L: 0.62, H: 0.27 }, // Scope Unchanged
  PR_C: { N: 0.85, L: 0.68, H: 0.50 }, // Scope Changed
  UI: { N: 0.85, R: 0.62 },
  C: { N: 0.0, L: 0.22, H: 0.56 },
  I: { N: 0.0, L: 0.22, H: 0.56 },
  A: { N: 0.0, L: 0.22, H: 0.56 }
};

export class CvssCalculator {
  static roundUp(input) {
    const intInput = Math.round(input * 100000);
    if (intInput % 10000 === 0) {
      return intInput / 100000;
    }
    return (Math.floor(intInput / 10000) + 1) / 10;
  }

  static calculateScore(vectorStr) {
    const metrics = this.parseVector(vectorStr);
    const scopeChanged = metrics.S === 'C';

    const av = CVSS_METRICS.AV[metrics.AV] ?? 0.85;
    const ac = CVSS_METRICS.AC[metrics.AC] ?? 0.77;
    const prTable = scopeChanged ? CVSS_METRICS.PR_C : CVSS_METRICS.PR_U;
    const pr = prTable[metrics.PR] ?? 0.85;
    const ui = CVSS_METRICS.UI[metrics.UI] ?? 0.85;

    const c = CVSS_METRICS.C[metrics.C] ?? 0.0;
    const i = CVSS_METRICS.I[metrics.I] ?? 0.0;
    const a = CVSS_METRICS.A[metrics.A] ?? 0.0;

    const iss = 1 - (1 - c) * (1 - i) * (1 - a);

    let impact;
    if (scopeChanged) {
      impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss * 0.9731 - 0.02, 13);
    } else {
      impact = 6.42 * iss;
    }

    const exploitability = 8.22 * av * ac * pr * ui;

    if (impact <= 0) {
      return 0.0;
    }

    let score;
    if (scopeChanged) {
      score = this.roundUp(Math.min(1.08 * (impact + exploitability), 10));
    } else {
      score = this.roundUp(Math.min(impact + exploitability, 10));
    }

    return Number(score.toFixed(1));
  }

  static parseVector(vectorStr) {
    const metrics = {
      AV: 'N',
      AC: 'L',
      PR: 'N',
      UI: 'N',
      S: 'U',
      C: 'N',
      I: 'N',
      A: 'N'
    };

    const parts = (vectorStr || '').split('/');
    for (const part of parts) {
      const [key, val] = part.split(':');
      if (key && val && metrics[key.toUpperCase()] !== undefined) {
        metrics[key.toUpperCase()] = val.toUpperCase();
      }
    }

    return metrics;
  }

  static getSeverityRating(score) {
    if (score === 0.0) return 'NONE';
    if (score >= 0.1 && score <= 3.9) return 'LOW';
    if (score >= 4.0 && score <= 6.9) return 'MEDIUM';
    if (score >= 7.0 && score <= 8.9) return 'HIGH';
    if (score >= 9.0 && score <= 10.0) return 'CRITICAL';
    return 'UNKNOWN';
  }
}
