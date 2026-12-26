// Role: Automated CI/CD SARIF Differential Pull Request Commenter & Security Gate
// Flow: Baseline vs Head SARIF/Scan Compare -> Resilient Fingerprinting -> Safe Patch Synthesis -> Markdown PR Formatting -> GitHub REST API Post
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; IPv4-first GitHub API requests

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import https from 'node:https';
import dns from 'node:dns';
import { DiffGenerator } from '../remediation/diff_generator.mjs';
import { SafePatchSynthesizer } from '../remediation/patch_verifier.mjs';
import { JsTsScanner } from '../index.mjs';

// Force IPv4-first to avoid Node.js Windows Happy Eyeballs socket timeout
try {
  dns.setDefaultResultOrder('ipv4first');
} catch {}

const SEVERITY_LEVELS = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

export class SarifDifferentialCommenter {
  constructor(options = {}) {
    this.options = options;
    this.rootDir = options.rootDir ? path.resolve(options.rootDir) : process.cwd();
    this.scanner = options.scanner || new JsTsScanner(options);
    this.diffGenerator = new DiffGenerator();
    this.patchSynthesizer = new SafePatchSynthesizer({ scanner: this.scanner });
    this.failOnSeverity = (options.failOnSeverity || 'HIGH').toUpperCase();
  }

  /**
   * Generates a resilient fingerprint for a finding independent of small line shifts.
   * @param {object} finding
   * @returns {string}
   */
  computeFingerprint(finding) {
    const ruleId = finding.ruleId || 'UNKNOWN_RULE';
    const relFile = path
      .relative(this.rootDir, path.resolve(this.rootDir, finding.filename || 'unknown.js'))
      .replace(/\\/g, '/');

    // Extract normalized core of sink snippet (removing line numbers, spaces)
    const rawSnippet = finding.snippet || finding.sinkSnippet || '';
    const normalizedSnippet = rawSnippet
      .replace(/^\s*\d+\s*\|\s*/gm, '') // Remove line number prefixes like "  3 | "
      .replace(/\s+/g, ' ')
      .trim();

    const hash = crypto
      .createHash('sha256')
      .update(`${ruleId}:${relFile}:${normalizedSnippet}`)
      .digest('hex')
      .slice(0, 16);

    return `${ruleId}:${relFile}:${hash}`;
  }

  /**
   * Parses findings from a file path, SARIF object, or scan directory.
   * @param {string|object|Array} input
   * @returns {Array}
   */
  loadFindings(input) {
    if (!input) return [];

    if (Array.isArray(input)) {
      return input;
    }

    if (typeof input === 'object') {
      // Could be SARIF JSON or scanner result
      if (input.runs && Array.isArray(input.runs)) {
        return this._extractSarifResults(input);
      }
      if (Array.isArray(input.sastFindings)) {
        return input.sastFindings;
      }
      return [];
    }

    if (typeof input === 'string') {
      const resolved = path.resolve(this.rootDir, input);
      if (!fs.existsSync(resolved)) {
        return [];
      }

      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        try {
          const raw = fs.readFileSync(resolved, 'utf8');
          const parsed = JSON.parse(raw);
          if (parsed.runs && Array.isArray(parsed.runs)) {
            return this._extractSarifResults(parsed);
          }
          if (Array.isArray(parsed)) return parsed;
          if (Array.isArray(parsed.sastFindings)) return parsed.sastFindings;
        } catch {}
      } else if (stat.isDirectory()) {
        const scanRes = this.scanner.scanDirectory(resolved);
        return scanRes.sastFindings || [];
      }
    }

    return [];
  }

  _extractSarifResults(sarif) {
    const findings = [];
    for (const run of sarif.runs || []) {
      for (const res of run.results || []) {
        const loc = res.locations?.[0]?.physicalLocation || {};
        const uri = loc.artifactLocation?.uri || 'unknown.js';
        const line = loc.region?.startLine || 1;
        const col = loc.region?.startColumn || 1;

        findings.push({
          ruleId: res.ruleId,
          severity: this._mapSarifLevelToSeverity(res.level),
          message: res.message?.text || '',
          filename: uri,
          line,
          column: col,
          snippet: res.message?.text || ''
        });
      }
    }
    return findings;
  }

  _mapSarifLevelToSeverity(level) {
    const l = String(level || '').toLowerCase();
    if (l === 'error') return 'HIGH';
    if (l === 'warning') return 'MEDIUM';
    if (l === 'note') return 'LOW';
    return 'LOW';
  }

  /**
   * Compares baseline findings against head findings to identify new, fixed, and existing issues.
   * @param {string|object|Array} baselineInput
   * @param {string|object|Array} headInput
   * @returns {object} DifferentialAnalysisResult
   */
  compare(baselineInput, headInput) {
    const baselineFindings = this.loadFindings(baselineInput);
    const headFindings = this.loadFindings(headInput);

    const baselineMap = new Map();
    for (const f of baselineFindings) {
      const fp = this.computeFingerprint(f);
      baselineMap.set(fp, f);
    }

    const newFindings = [];
    const existingFindings = [];
    const headFingerprints = new Set();

    for (const f of headFindings) {
      const fp = this.computeFingerprint(f);
      headFingerprints.add(fp);

      if (baselineMap.has(fp)) {
        existingFindings.push(f);
      } else {
        newFindings.push(f);
      }
    }

    const fixedFindings = [];
    for (const [fp, f] of baselineMap.entries()) {
      if (!headFingerprints.has(fp)) {
        fixedFindings.push(f);
      }
    }

    // Attach synthesized patches for new findings
    const newFindingsWithPatches = newFindings.map((f) => {
      const patch = this._synthesizePatchForFinding(f);
      return {
        ...f,
        patch
      };
    });

    const thresholdVal = SEVERITY_LEVELS[this.failOnSeverity] ?? SEVERITY_LEVELS.HIGH;
    const blockingFindings = newFindingsWithPatches.filter((f) => {
      const sevVal = SEVERITY_LEVELS[(f.severity || 'LOW').toUpperCase()] ?? 1;
      return sevVal >= thresholdVal;
    });

    const shouldBlock = blockingFindings.length > 0;

    return {
      baselineCount: baselineFindings.length,
      headCount: headFindings.length,
      newFindings: newFindingsWithPatches,
      fixedFindings,
      existingFindings,
      blockingFindings,
      shouldBlock,
      exitCode: shouldBlock ? 1 : 0,
      failOnSeverity: this.failOnSeverity
    };
  }

  _synthesizePatchForFinding(finding) {
    if (!finding.filename) return null;
    const resolved = path.resolve(this.rootDir, finding.filename);
    if (!fs.existsSync(resolved)) return null;

    try {
      const source = fs.readFileSync(resolved, 'utf8');
      const diffStr = this.diffGenerator.generateUnifiedDiff(resolved, source, [finding]);
      if (!diffStr) return null;

      const receipt = this.patchSynthesizer.verifyPatch({
        filePath: resolved,
        originalSource: source,
        patchDiff: diffStr,
        scanner: this.scanner
      });

      return {
        diff: diffStr,
        receipt,
        verified: receipt.status === 'VERIFIED_SAFE'
      };
    } catch {
      return null;
    }
  }

  /**
   * Generates a GitHub Pull Request markdown comment from differential results.
   * @param {object} diffResult
   * @returns {string}
   */
  generateMarkdownComment(diffResult) {
    const {
      newFindings,
      fixedFindings,
      existingFindings,
      blockingFindings,
      shouldBlock,
      failOnSeverity
    } = diffResult;

    const countBySeverity = (arr) => {
      const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      for (const item of arr) {
        const s = (item.severity || 'LOW').toUpperCase();
        if (counts[s] !== undefined) counts[s]++;
      }
      return counts;
    };

    const newCounts = countBySeverity(newFindings);
    const fixedCounts = countBySeverity(fixedFindings);
    const existingCounts = countBySeverity(existingFindings);

    let md = `<!-- js-ts-vulncore-pr-comment -->\n`;
    md += `## 🛡️ js-ts-vulncore Security Gate Report\n\n`;

    if (shouldBlock) {
      md += `> 🚨 **SECURITY GATE FAILED: PULL REQUEST BLOCKED**\n`;
      md += `> Found **${blockingFindings.length}** newly introduced finding(s) meeting or exceeding the \`${failOnSeverity}\` severity policy threshold. Remediation is required before merging.\n\n`;
    } else if (newFindings.length > 0) {
      md += `> ⚠️ **SECURITY GATE PASSED (With Warnings)**\n`;
      md += `> Found **${newFindings.length}** newly introduced low/medium finding(s), but none violate the blocking threshold (\`${failOnSeverity}\`).\n\n`;
    } else {
      md += `> ✅ **SECURITY GATE PASSED**\n`;
      md += `> Zero newly introduced security vulnerabilities detected in this pull request.\n\n`;
    }

    // Metrics Table
    md += `### 📊 Differential Findings Summary\n\n`;
    md += `| Category | Critical | High | Medium | Low | Total |\n`;
    md += `| :--- | :---: | :---: | :---: | :---: | :---: |\n`;
    md += `| 🔴 **Newly Introduced** | ${newCounts.CRITICAL} | ${newCounts.HIGH} | ${newCounts.MEDIUM} | ${newCounts.LOW} | **${newFindings.length}** |\n`;
    md += `| 🟢 **Remediated in PR** | ${fixedCounts.CRITICAL} | ${fixedCounts.HIGH} | ${fixedCounts.MEDIUM} | ${fixedCounts.LOW} | **${fixedFindings.length}** |\n`;
    md += `| ⚪ **Pre-existing (Tracked)** | ${existingCounts.CRITICAL} | ${existingCounts.HIGH} | ${existingCounts.MEDIUM} | ${existingCounts.LOW} | **${existingFindings.length}** |\n\n`;

    // Newly Introduced Details
    if (newFindings.length > 0) {
      md += `### 🔴 Newly Introduced Vulnerabilities (${newFindings.length})\n\n`;

      for (const f of newFindings) {
        const fileRel = path
          .relative(this.rootDir, path.resolve(this.rootDir, f.filename))
          .replace(/\\/g, '/');
        const line = f.line || f.lineNumber || 1;
        const sev = (f.severity || 'LOW').toUpperCase();
        const ruleName = f.ruleName || f.name || f.ruleId;

        md += `<details open>\n`;
        md += `<summary><strong>[${sev}] ${f.ruleId}: ${ruleName}</strong> in <code>${fileRel}:${line}</code></summary>\n\n`;

        if (f.cweId || f.owasp2026 || f.cvssScore) {
          md += `- **CWE**: ${f.cweId || 'CWE-Unknown'} | **OWASP 2026**: ${f.owasp2026 || 'A00'} | **CVSS**: \`${f.cvssScore || 'N/A'}\`\n`;
        }
        if (f.message) {
          md += `- **Impact**: ${f.message}\n`;
        }

        if (f.snippet) {
          md += `\n\`\`\`javascript\n${f.snippet}\n\`\`\`\n`;
        }

        if (f.patch && f.patch.diff) {
          md += `\n#### 🛠️ Recommended Safe Remediation Diff\n`;
          md += `\`\`\`diff\n${f.patch.diff}\`\`\`\n`;
          if (f.patch.receipt) {
            md += `*Cryptographic Receipt: \`${f.patch.receipt.patchHash}\` • Status: **${f.patch.receipt.status}***\n`;
          }
        }

        md += `\n</details>\n\n`;
      }
    }

    // Remediated findings section
    if (fixedFindings.length > 0) {
      md += `### 🟢 Remediated in This Pull Request (${fixedFindings.length})\n\n`;
      for (const f of fixedFindings) {
        const fileRel = path
          .relative(this.rootDir, path.resolve(this.rootDir, f.filename))
          .replace(/\\/g, '/');
        md += `- 🎉 **${f.ruleId}** in <code>${fileRel}</code> has been successfully resolved.\n`;
      }
      md += `\n`;
    }

    md += `---\n*Generated autonomously by [js-ts-vulncore](https://github.com/WebSec-Nexus/js-ts-vulncore) CI Gate*`;
    return md;
  }

  /**
   * Posts or updates the security review comment on a GitHub pull request.
   * @param {object} options
   * @returns {Promise<{ success: boolean, commentId?: number, action: string }>}
   */
  async postToGitHub({ repo, prNumber, token, commentBody, updateExisting = true }) {
    if (!token) {
      throw new Error('GitHub API token is required to post PR comment');
    }
    if (!repo || !prNumber) {
      throw new Error('Repository (owner/repo) and PR number are required');
    }

    const [owner, repoName] = repo.split('/');
    if (!owner || !repoName) {
      throw new Error(`Invalid repository format: ${repo}. Expected owner/repo.`);
    }

    const headers = {
      'User-Agent': 'js-ts-vulncore-ci',
      'Authorization': `Bearer ${token}`,
      'Accept': 'application/vnd.github.v3+json',
      'Content-Type': 'application/json'
    };

    // 1. Search for existing bot comment if updateExisting is enabled
    let existingCommentId = null;
    if (updateExisting) {
      try {
        const listPath = `/repos/${owner}/${repoName}/issues/${prNumber}/comments`;
        const comments = await this._githubRequest('GET', listPath, headers);
        if (Array.isArray(comments)) {
          const match = comments.find((c) =>
            typeof c.body === 'string' && c.body.includes('<!-- js-ts-vulncore-pr-comment -->')
          );
          if (match) existingCommentId = match.id;
        }
      } catch (err) {
        console.warn(`[PR Commenter] Failed to list existing PR comments: ${err.message}`);
      }
    }

    // 2. Patch existing or create new
    if (existingCommentId) {
      const updatePath = `/repos/${owner}/${repoName}/issues/comments/${existingCommentId}`;
      await this._githubRequest('PATCH', updatePath, headers, { body: commentBody });
      return { success: true, commentId: existingCommentId, action: 'updated' };
    } else {
      const createPath = `/repos/${owner}/${repoName}/issues/${prNumber}/comments`;
      const created = await this._githubRequest('POST', createPath, headers, { body: commentBody });
      return { success: true, commentId: created?.id, action: 'created' };
    }
  }

  _githubRequest(method, reqPath, headers, bodyData = null) {
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: 'api.github.com',
          port: 443,
          path: reqPath,
          method,
          headers,
          family: 4 // IPv4 only
        },
        (res) => {
          let data = '';
          res.on('data', (c) => (data += c));
          res.on('end', () => {
            if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
              try {
                resolve(data ? JSON.parse(data) : {});
              } catch {
                resolve(data);
              }
            } else {
              reject(
                new Error(
                  `GitHub API error ${res.statusCode} ${res.statusMessage}: ${data || '<empty>'}`
                )
              );
            }
          });
        }
      );

      req.on('error', reject);
      if (bodyData) {
        req.write(JSON.stringify(bodyData));
      }
      req.end();
    });
  }
}
