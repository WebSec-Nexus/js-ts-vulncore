// Role: Enterprise OPA / Rego-Compatible Security Policy Enforcement Engine
// Flow: Load Rego / declarative policies -> evaluate SAST & SCA scan results -> emit compliance verdict with structured violations
// Boundary: Pure ESM zero-dependency implementation; evaluates CVSS thresholds, license compliance, finding counts & package freshness
// Invariant: Deterministic boolean decision (allow: true/false), immutable inputs, zero external daemon requirements

import fs from 'node:fs';
import path from 'node:path';

/**
 * Default Enterprise Security Policy Template
 */
export const DEFAULT_ENTERPRISE_POLICY = {
  package: 'security.compliance',
  rules: {
    maxCvssScore: 8.0,
    maxCriticalFindings: 0,
    maxHighFindings: 0,
    deniedLicenses: ['GPL-2.0', 'GPL-3.0', 'AGPL-1.0', 'AGPL-3.0', 'SSPL-1.0'],
    allowedLicenses: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'Unlicense'],
    disallowedCwes: ['CWE-78', 'CWE-1321', 'CWE-502'],
    maxDependencyAgeDays: 730
  }
};

/**
 * Enterprise Security Policy Enforcement Engine (OPA/Rego compatible)
 */
export class RegoPolicyEngine {
  /**
   * @param {object} [options]
   * @param {object} [options.policy] - Declarative policy definition
   * @param {string} [options.policyFile] - Path to .rego or JSON/YAML policy file
   */
  constructor(options = {}) {
    this.policy = options.policy ? { ...DEFAULT_ENTERPRISE_POLICY.rules, ...options.policy } : { ...DEFAULT_ENTERPRISE_POLICY.rules };

    if (options.policyFile) {
      this.loadPolicyFile(options.policyFile);
    }
  }

  /**
   * Loads and parses a policy file (.rego or .json)
   * @param {string} filePath
   */
  loadPolicyFile(filePath) {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Policy file not found: ${resolved}`);
    }

    const content = fs.readFileSync(resolved, 'utf8');
    if (resolved.endsWith('.json')) {
      const parsed = JSON.parse(content);
      Object.assign(this.policy, parsed.rules || parsed);
    } else if (resolved.endsWith('.rego')) {
      this.parseRegoSource(content);
    } else {
      // Try JSON first, then simple key-value Rego
      try {
        const parsed = JSON.parse(content);
        Object.assign(this.policy, parsed.rules || parsed);
      } catch {
        this.parseRegoSource(content);
      }
    }
  }

  /**
   * Lightweight Rego syntax parser extracting policy limits
   * @param {string} regoSource
   */
  parseRegoSource(regoSource) {
    const lines = regoSource.split('\n');

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;

      // max_cvss_score := 7.5 or max_cvss := 8.0
      let m = line.match(/(?:max_cvss_score|max_cvss)\s*:=\s*([0-9.]+)/i);
      if (m) this.policy.maxCvssScore = parseFloat(m[1]);

      // max_critical := 0
      m = line.match(/(?:max_critical_findings|max_critical)\s*:=\s*([0-9]+)/i);
      if (m) this.policy.maxCriticalFindings = parseInt(m[1], 10);

      // max_high := 2
      m = line.match(/(?:max_high_findings|max_high)\s*:=\s*([0-9]+)/i);
      if (m) this.policy.maxHighFindings = parseInt(m[1], 10);

      // max_dependency_age_days := 365
      m = line.match(/(?:max_dependency_age_days|max_age_days)\s*:=\s*([0-9]+)/i);
      if (m) this.policy.maxDependencyAgeDays = parseInt(m[1], 10);

      // denied_licenses := ["GPL-3.0", "AGPL-3.0"]
      m = line.match(/denied_licenses\s*:=\s*\[(.*?)\]/i);
      if (m) {
        const items = m[1].split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
        this.policy.deniedLicenses = items;
      }

      // allowed_licenses := ["MIT", "Apache-2.0"]
      m = line.match(/allowed_licenses\s*:=\s*\[(.*?)\]/i);
      if (m) {
        const items = m[1].split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
        this.policy.allowedLicenses = items;
      }

      // disallowed_cwes := ["CWE-78", "CWE-1321"]
      m = line.match(/disallowed_cwes\s*:=\s*\[(.*?)\]/i);
      if (m) {
        const items = m[1].split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
        this.policy.disallowedCwes = items;
      }
    }
  }

  /**
   * Evaluates scan findings and dependency lists against the policy rules.
   * @param {object} input
   * @param {Array<object>} [input.findings=[]] - SAST findings
   * @param {Array<object>} [input.dependencies=[]] - SCA dependencies with license/version
   * @returns {object} { allow: boolean, violations: Array<object>, summary: object }
   */
  evaluate(input = {}) {
    const findings = input.findings || input.sastFindings || [];
    const dependencies = input.dependencies || input.scaDependencies || [];
    const violations = [];

    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let maxObservedCvss = 0;

    // 1. Evaluate Findings against CVSS thresholds & Critical/High limits
    for (const f of findings) {
      const score = typeof f.cvssScore === 'number' ? f.cvssScore : parseFloat(f.cvssScore || 0);
      if (score > maxObservedCvss) maxObservedCvss = score;

      const severity = String(f.severity || '').toUpperCase();
      if (severity === 'CRITICAL') criticalCount++;
      if (severity === 'HIGH') highCount++;
      if (severity === 'MEDIUM') mediumCount++;

      // Check max CVSS threshold
      if (this.policy.maxCvssScore !== undefined && score > this.policy.maxCvssScore) {
        violations.push({
          rule: 'max_cvss_score_exceeded',
          severity: 'HIGH',
          message: `Finding ${f.ruleId || 'N/A'} in ${f.filePath || 'code'}:${f.line || 1} has CVSS score ${score}, exceeding maximum allowed threshold ${this.policy.maxCvssScore}`,
          details: { findingId: f.ruleId, score, limit: this.policy.maxCvssScore }
        });
      }

      // Check disallowed CWEs
      if (Array.isArray(this.policy.disallowedCwes) && f.cwe) {
        const cweMatches = this.policy.disallowedCwes.some((c) => String(f.cwe).includes(c));
        if (cweMatches) {
          violations.push({
            rule: 'disallowed_cwe_detected',
            severity: 'CRITICAL',
            message: `Prohibited CWE vulnerability ${f.cwe} detected in ${f.filePath || 'code'}:${f.line || 1} (${f.ruleId || ''})`,
            details: { cwe: f.cwe, ruleId: f.ruleId }
          });
        }
      }
    }

    // 2. Check maximum finding counts
    if (this.policy.maxCriticalFindings !== undefined && criticalCount > this.policy.maxCriticalFindings) {
      violations.push({
        rule: 'critical_findings_limit_exceeded',
        severity: 'CRITICAL',
        message: `Total CRITICAL findings (${criticalCount}) exceeds policy ceiling of ${this.policy.maxCriticalFindings}`,
        details: { count: criticalCount, limit: this.policy.maxCriticalFindings }
      });
    }

    if (this.policy.maxHighFindings !== undefined && highCount > this.policy.maxHighFindings) {
      violations.push({
        rule: 'high_findings_limit_exceeded',
        severity: 'HIGH',
        message: `Total HIGH findings (${highCount}) exceeds policy ceiling of ${this.policy.maxHighFindings}`,
        details: { count: highCount, limit: this.policy.maxHighFindings }
      });
    }

    // 3. Evaluate SCA Dependencies (License compatibility & age)
    for (const dep of dependencies) {
      const license = dep.license || 'UNKNOWN';

      // Check denied licenses
      if (Array.isArray(this.policy.deniedLicenses)) {
        const isDenied = this.policy.deniedLicenses.some(
          (d) => license.toUpperCase() === d.toUpperCase() || license.toUpperCase().includes(d.toUpperCase())
        );
        if (isDenied) {
          violations.push({
            rule: 'prohibited_license_detected',
            severity: 'HIGH',
            message: `Dependency ${dep.name}@${dep.version} uses prohibited license "${license}"`,
            details: { package: dep.name, version: dep.version, license }
          });
        }
      }

      // Check allowed licenses whitelist (if configured)
      if (Array.isArray(this.policy.allowedLicenses) && this.policy.allowedLicenses.length > 0) {
        const isAllowed = this.policy.allowedLicenses.some(
          (a) => license.toUpperCase() === a.toUpperCase() || license.toUpperCase().includes(a.toUpperCase())
        );
        if (!isAllowed && license !== 'UNKNOWN') {
          violations.push({
            rule: 'unapproved_license_detected',
            severity: 'MEDIUM',
            message: `Dependency ${dep.name}@${dep.version} uses license "${license}" which is not in the approved license list`,
            details: { package: dep.name, version: dep.version, license }
          });
        }
      }

      // Check dependency age in days
      if (this.policy.maxDependencyAgeDays && dep.publishedAt) {
        const pubDate = new Date(dep.publishedAt);
        const ageDays = (Date.now() - pubDate.getTime()) / (1000 * 60 * 60 * 24);
        if (ageDays > this.policy.maxDependencyAgeDays) {
          violations.push({
            rule: 'dependency_age_limit_exceeded',
            severity: 'LOW',
            message: `Dependency ${dep.name}@${dep.version} is ${Math.floor(ageDays)} days old, exceeding freshness limit of ${this.policy.maxDependencyAgeDays} days`,
            details: { package: dep.name, version: dep.version, ageDays: Math.floor(ageDays) }
          });
        }
      }
    }

    const allow = violations.length === 0;

    return {
      allow,
      violations,
      summary: {
        totalViolations: violations.length,
        criticalViolations: violations.filter((v) => v.severity === 'CRITICAL').length,
        highViolations: violations.filter((v) => v.severity === 'HIGH').length,
        mediumViolations: violations.filter((v) => v.severity === 'MEDIUM').length,
        lowViolations: violations.filter((v) => v.severity === 'LOW').length,
        maxObservedCvss,
        criticalCount,
        highCount,
        mediumCount,
        evaluatedDependencies: dependencies.length
      }
    };
  }
}
