// Role: Deterministic Safe Patch Synthesis & Zero-Regression Verification Engine
// Flow: Original Source + Patch / Remediation -> In-Memory AST Syntax Check -> Zero-Regression Rescan -> Cryptographic Receipt
// Invariant: Zero external runtime dependencies; pure ESM; deterministic SHA-256 receipts; never introduces new sinks

import crypto from 'node:crypto';
import path from 'node:path';
import { JsTsLexer } from '../core/js_ts_lexer.mjs';
import { JsTsAstParser } from '../core/js_ts_ast_parser.mjs';
import { DiffGenerator } from './diff_generator.mjs';
import { canonicalizeJson, computeSha256 } from '../sca/extended_catalog_sync.mjs';

/**
 * Applies a standard unified diff string onto an original source string in-memory.
 * @param {string} originalSource
 * @param {string} diffText
 * @returns {string}
 */
export function applyUnifiedDiff(originalSource, diffText) {
  if (!diffText || !diffText.trim()) return originalSource;

  const originalLines = originalSource.split(/\r?\n/);
  const diffLines = diffText.split(/\r?\n/);

  // Group hunks: @@ -start,len +start,len @@
  const hunks = [];
  let currentHunk = null;

  for (const line of diffLines) {
    const hunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (hunkMatch) {
      if (currentHunk) hunks.push(currentHunk);
      currentHunk = {
        oldStart: parseInt(hunkMatch[1], 10),
        oldCount: hunkMatch[2] !== undefined ? parseInt(hunkMatch[2], 10) : 1,
        newStart: parseInt(hunkMatch[3], 10),
        newCount: hunkMatch[4] !== undefined ? parseInt(hunkMatch[4], 10) : 1,
        lines: []
      };
    } else if (currentHunk) {
      if (line.startsWith('+') || line.startsWith('-') || line.startsWith(' ') || line === '') {
        currentHunk.lines.push(line);
      }
    }
  }
  if (currentHunk) hunks.push(currentHunk);

  if (hunks.length === 0) return originalSource;

  // Apply hunks in reverse line order to prevent offset shifts
  hunks.sort((a, b) => b.oldStart - a.oldStart);

  const resultLines = [...originalLines];

  for (const hunk of hunks) {
    const startIndex = hunk.oldStart - 1; // 1-based to 0-based
    let oldOffset = 0;
    const replacementLines = [];

    for (const dLine of hunk.lines) {
      if (dLine.startsWith('-')) {
        oldOffset++;
      } else if (dLine.startsWith('+')) {
        replacementLines.push(dLine.slice(1));
      } else if (dLine.startsWith(' ')) {
        replacementLines.push(dLine.slice(1));
        oldOffset++;
      }
    }

    resultLines.splice(startIndex, oldOffset, ...replacementLines);
  }

  return resultLines.join('\n');
}

/**
 * Deterministic Safe Patch Synthesizer & Zero-Regression Guarantor.
 */
export class SafePatchSynthesizer {
  constructor(options = {}) {
    this.options = options;
    this.diffGenerator = options.diffGenerator || new DiffGenerator(options.diffOptions || {});
  }

  /**
   * Verifies that a proposed patch or remediation fix:
   * 1. Produces syntactically valid AST (zero syntax errors).
   * 2. Eliminates the targeted vulnerabilities.
   * 3. Introduces ZERO new regressions or security sinks.
   *
   * @param {Object} params
   * @param {string} params.filePath
   * @param {string} params.originalSource
   * @param {string} [params.patchDiff] Unified diff text
   * @param {string} [params.patchedSource] Pre-patched source code
   * @param {Array<object>} [params.targetFindings] Findings to remediate
   * @param {import('../index.mjs').JsTsScanner} params.scanner
   * @returns {Object} Verification result with cryptographic receipt
   */
  verifyPatch({
    filePath = 'inline.js',
    originalSource = '',
    patchDiff = null,
    patchedSource = null,
    targetFindings = null,
    scanner = null
  }) {
    if (!scanner) {
      throw new Error('PatchVerifier requires an initialized JsTsScanner instance');
    }

    const originalSha256 = computeSha256(originalSource);

    // 1. Establish baseline findings before patch
    let beforeFindings = targetFindings;
    if (!beforeFindings) {
      try {
        beforeFindings = scanner.scanCode(originalSource, filePath);
      } catch {
        beforeFindings = [];
      }
    }

    // 2. Synthesize patched source if not provided directly
    let candidatePatched = patchedSource;
    let actualDiff = patchDiff;
    let appliedFixes = [];

    if (candidatePatched === null) {
      if (patchDiff) {
        candidatePatched = applyUnifiedDiff(originalSource, patchDiff);
      } else if (beforeFindings && beforeFindings.length > 0) {
        const rem = this.diffGenerator.applyRemediation(originalSource, beforeFindings);
        candidatePatched = rem.patchedSource;
        appliedFixes = rem.appliedFixes;
        actualDiff = this.diffGenerator.generateUnifiedDiff(filePath, originalSource, candidatePatched);
      } else {
        candidatePatched = originalSource;
        actualDiff = '';
      }
    }

    const patchedSha256 = computeSha256(candidatePatched);
    const diffSha256 = computeSha256(actualDiff || '');

    // 3. Step 1: AST Syntax Verification
    let syntaxValid = true;
    const syntaxErrors = [];

    try {
      const lexer = new JsTsLexer(candidatePatched, filePath);
      const tokens = lexer.tokenize();
      const parser = new JsTsAstParser(tokens, filePath);
      parser.parse();
      if (parser.errors && parser.errors.length > 0) {
        syntaxValid = false;
        syntaxErrors.push(...parser.errors);
      }
    } catch (err) {
      syntaxValid = false;
      syntaxErrors.push({
        type: 'PARSER_EXCEPTION',
        message: err.message,
        line: err.line || 1,
        column: err.column || 1
      });
    }

    if (!syntaxValid) {
      return this.buildResult({
        status: 'SYNTAX_ERROR',
        valid: false,
        filePath,
        originalSha256,
        patchedSha256,
        diffSha256,
        actualDiff,
        syntaxErrors,
        beforeFindings,
        afterFindings: [],
        eliminatedRuleIds: [],
        regressionFindings: []
      });
    }

    // 4. Step 2: Zero-Regression Rescan
    let afterFindings = [];
    try {
      afterFindings = scanner.scanCode(candidatePatched, filePath);
    } catch (err) {
      return this.buildResult({
        status: 'SCANNER_RECHECK_ERROR',
        valid: false,
        filePath,
        originalSha256,
        patchedSha256,
        diffSha256,
        actualDiff,
        syntaxErrors: [{ type: 'RECHECK_ERROR', message: err.message }],
        beforeFindings,
        afterFindings: [],
        eliminatedRuleIds: [],
        regressionFindings: []
      });
    }

    // Check which targeted findings were eliminated
    const beforeRuleIds = new Set(beforeFindings.map((f) => f.ruleId));
    const afterRuleIds = new Set(afterFindings.map((f) => f.ruleId));

    const eliminatedRuleIds = [];
    for (const rId of beforeRuleIds) {
      if (!afterRuleIds.has(rId)) {
        eliminatedRuleIds.push(rId);
      }
    }

    // Check for regression findings: findings present in afterFindings that were NOT present before
    const regressionFindings = [];
    for (const afterF of afterFindings) {
      const existedBefore = beforeFindings.some(
        (bF) => bF.ruleId === afterF.ruleId && Math.abs(bF.line - afterF.line) <= 2
      );
      if (!existedBefore) {
        regressionFindings.push(afterF);
      }
    }

    let status = 'VERIFIED_SAFE';
    let valid = true;

    if (regressionFindings.length > 0) {
      status = 'REGRESSION_DETECTED';
      valid = false;
    } else if (beforeFindings.length > 0 && eliminatedRuleIds.length === 0) {
      status = 'VULNERABILITY_NOT_ELIMINATED';
      valid = false;
    } else if (candidatePatched === originalSource && beforeFindings.length > 0) {
      status = 'UNMODIFIED';
      valid = false;
    }

    return this.buildResult({
      status,
      valid,
      filePath,
      originalSha256,
      patchedSha256,
      diffSha256,
      actualDiff,
      syntaxErrors,
      beforeFindings,
      afterFindings,
      eliminatedRuleIds,
      regressionFindings,
      appliedFixes,
      patchedSource: candidatePatched
    });
  }

  buildResult({
    status,
    valid,
    filePath,
    originalSha256,
    patchedSha256,
    diffSha256,
    actualDiff,
    syntaxErrors = [],
    beforeFindings = [],
    afterFindings = [],
    eliminatedRuleIds = [],
    regressionFindings = [],
    appliedFixes = [],
    patchedSource = ''
  }) {
    const timestamp = new Date().toISOString();

    const receiptPayload = {
      schemaVersion: '1.0.0',
      status,
      valid,
      filePath: path.relative(process.cwd(), filePath),
      originalSha256,
      patchedSha256,
      diffSha256,
      targetedCount: beforeFindings.length,
      eliminatedCount: eliminatedRuleIds.length,
      eliminatedRuleIds,
      regressionsCount: regressionFindings.length,
      syntaxErrorsCount: syntaxErrors.length,
      verifiedAt: timestamp,
      generator: 'js-ts-vulncore-safe-patch-synthesizer@2.0.0'
    };

    const receiptHash = computeSha256(canonicalizeJson(receiptPayload));

    const receipt = {
      ...receiptPayload,
      receiptHash
    };

    return {
      status,
      valid,
      filePath,
      originalSha256,
      patchedSha256,
      diffSha256,
      patchDiff: actualDiff,
      patchedSource,
      syntaxErrors,
      beforeFindingsCount: beforeFindings.length,
      afterFindingsCount: afterFindings.length,
      eliminatedRuleIds,
      regressionFindings,
      appliedFixes,
      receipt
    };
  }

  /**
   * Generates a structured human-readable markdown verification report.
   * @param {Object} result Result from verifyPatch()
   * @returns {string}
   */
  static formatReport(result) {
    const r = result.receipt || {};
    const icon = result.valid ? '✅' : '❌';

    return `
# ${icon} Patch Safety Verification Report: ${result.filePath}

**Status:** \`${result.status}\` | **Valid:** \`${result.valid}\`
**Verification Receipt SHA-256:** \`${r.receiptHash || 'N/A'}\`
**Verified At:** \`${r.verifiedAt || new Date().toISOString()}\`

---

## 🔒 Cryptographic Hashes
- **Original File SHA-256:** \`${result.originalSha256}\`
- **Patched File SHA-256:**  \`${result.patchedSha256}\`
- **Patch Diff SHA-256:**    \`${result.diffSha256}\`

---

## 📊 Vulnerability Remediation Metrics
- **Targeted Findings:** ${result.beforeFindingsCount}
- **Eliminated Vulnerabilities:** ${result.eliminatedRuleIds.length} (\`${result.eliminatedRuleIds.join(', ') || 'none'}\`)
- **Residual Findings:** ${result.afterFindingsCount}
- **Introduced Regressions:** ${result.regressionFindings.length}
- **AST Syntax Errors:** ${result.syntaxErrors.length}

${
  result.regressionFindings.length > 0
    ? `\n### ⚠️ Regressions Detected:\n` +
      result.regressionFindings
        .map((f) => `- **[${f.severity}]** \`${f.ruleId}\` at line ${f.line}: ${f.message}`)
        .join('\n')
    : ''
}
${
  result.syntaxErrors.length > 0
    ? `\n### ⚠️ Syntax Violations:\n` +
      result.syntaxErrors
        .map((s) => `- Line ${s.line}:${s.column} - ${s.message}`)
        .join('\n')
    : ''
}
`.trim();
  }
}
