// Role: Unified Software Composition Analysis (SCA) Orchestrator
// Flow: Project Directory -> Lockfile Detection -> Parser -> Advisory Matching -> SCA Findings
// Invariant: Zero external calls; pure ESM; reports full supply chain vulnerability findings

import fs from 'node:fs';
import path from 'node:path';
import { SemVer } from './semver.mjs';
import { MultiLockfileParser } from './npm_auditor.mjs';
import { NpmAdvisoryKb } from './npm_advisory_kb.mjs';
import { ExtendedCatalogSync } from './extended_catalog_sync.mjs';

export class ScaFinding {
  constructor({
    package: pkgName,
    installedVersion,
    cve,
    title,
    severity,
    cvssScore,
    cvssVector,
    cweId,
    owasp2026 = 'A03:2026',
    recommendation,
    lockfilePath
  }) {
    this.ruleId = 'JS-SCA-001';
    this.ruleName = 'Vulnerable Dependency Supply Chain Failure';
    this.package = pkgName;
    this.installedVersion = installedVersion;
    this.cveId = cve;
    this.title = title;
    this.severity = severity;
    this.cvssScore = cvssScore;
    this.cvssVector = cvssVector;
    this.cweId = cweId;
    this.owasp2026 = owasp2026;
    this.message = `[${cve}] ${title} in ${pkgName}@${installedVersion}. ${recommendation}`;
    this.recommendation = recommendation;
    this.filename = lockfilePath;
    this.line = 1;
    this.column = 1;
    this.snippet = `Dependency: "${pkgName}": "${installedVersion}"`;
    this.taintTrace = [`${pkgName}@${installedVersion} -> ${cve}`];
  }
}

export class ScaEngine {
  constructor(options = {}) {
    this.options = options;
    this.kb = options.kb || new NpmAdvisoryKb();
    if (options.extendedCatalog instanceof ExtendedCatalogSync) {
      this.extendedCatalog = options.extendedCatalog;
    } else if (options.enableExtendedCatalog !== false) {
      this.extendedCatalog = new ExtendedCatalogSync(options.extendedCatalogOptions || {});
    } else {
      this.extendedCatalog = null;
    }
  }

  scanDirectory(projectDir) {
    const lockfiles = [
      { name: 'package-lock.json', type: 'npm' },
      { name: 'pnpm-lock.yaml', type: 'pnpm' },
      { name: 'yarn.lock', type: 'yarn' }
    ];

    let packages = [];
    let detectedLockfile = null;

    for (const lf of lockfiles) {
      const fullPath = path.join(projectDir, lf.name);
      if (fs.existsSync(fullPath)) {
        detectedLockfile = fullPath;
        const content = fs.readFileSync(fullPath, 'utf8');
        if (lf.type === 'npm') {
          packages = MultiLockfileParser.parsePackageLock(content);
        } else if (lf.type === 'pnpm') {
          packages = MultiLockfileParser.parsePnpmLock(content);
        } else if (lf.type === 'yarn') {
          packages = MultiLockfileParser.parseYarnLock(content);
        }
        break; // Priority: package-lock.json > pnpm-lock.yaml > yarn.lock
      }
    }

    if (!detectedLockfile || packages.length === 0) {
      // Fallback: check package.json dependencies
      const pkgJsonPath = path.join(projectDir, 'package.json');
      if (fs.existsSync(pkgJsonPath)) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
          const deps = { ...(pkgJson.dependencies || {}), ...(pkgJson.devDependencies || {}) };
          for (const [name, verSpec] of Object.entries(deps)) {
            const cleanVer = String(verSpec).replace(/^[~^>=<\s]+/, '');
            packages.push({ name, version: cleanVer });
          }
          detectedLockfile = pkgJsonPath;
        } catch {}
      }
    }

    return this.auditPackages(packages, detectedLockfile || 'package.json');
  }

  auditPackages(packages, lockfilePath) {
    const findings = [];
    const seen = new Set();

    for (const pkg of packages) {
      const semver = new SemVer(pkg.version);
      if (!semver.valid) continue;

      // 1. Check primary NpmAdvisoryKb
      const advisories = this.kb.getAdvisoriesForPackage(pkg.name);
      for (const adv of advisories) {
        if (semver.satisfies(adv.vulnerableVersions)) {
          const cveKey = adv.cve || adv.cveId || adv.id;
          const key = `${pkg.name}:${pkg.version}:${cveKey}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(new ScaFinding({
              package: pkg.name,
              installedVersion: pkg.version,
              cve: cveKey,
              title: adv.title,
              severity: adv.severity,
              cvssScore: adv.cvssScore,
              cvssVector: adv.cvssVector,
              cweId: adv.cweId,
              owasp2026: adv.owasp2026,
              recommendation: adv.recommendation,
              lockfilePath
            }));
          }
        }
      }

      // 2. Check ExtendedCatalogSync (OSV / GHSA / Curated offline catalog)
      if (this.extendedCatalog) {
        const extendedMatches = this.extendedCatalog.queryPackage(pkg.name, pkg.version, 'npm');
        for (const ext of extendedMatches) {
          const cveKey = ext.cve || ext.cveId || ext.id;
          const key = `${pkg.name}:${pkg.version}:${cveKey}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(new ScaFinding({
              package: pkg.name,
              installedVersion: pkg.version,
              cve: cveKey,
              title: ext.title,
              severity: ext.severity,
              cvssScore: ext.cvssScore,
              cvssVector: ext.cvssVector,
              cweId: ext.cweId,
              owasp2026: ext.owasp2026,
              recommendation: ext.recommendation,
              lockfilePath
            }));
          }
        }
      }
    }

    // Sort descending by CVSS score
    findings.sort((a, b) => b.cvssScore - a.cvssScore);
    return findings;
  }
}
