// Role: Continuous Dynamic Codebase Drift Watcher & Differential SBOM (CycloneDX 1.5 / SPDX 2.3) Engine
// Flow: Project Manifests & Lockfiles -> Component Graph Extraction -> SBOM Synthesis (CycloneDX/SPDX) -> Differential Comparison -> Cryptographic Drift Signing -> Drift Receipt
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; deterministic supply-chain drift tracking

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { NPM_ADVISORIES } from '../sca/npm_advisory_kb.mjs';
import { SemVerEvaluator } from '../sca/semver.mjs';
import { MultiLockfileParser } from '../sca/npm_auditor.mjs';

/**
 * Standard SBOM Specification Formats.
 */
export const SbomStandard = {
  CYCLONEDX_1_5: 'CYCLONEDX_1_5',
  SPDX_2_3: 'SPDX_2_3'
};

/**
 * Helper to compute SHA-256 hash formatted as hex string.
 * @param {string|Buffer} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Helper to parse integrity strings (e.g. "sha512-..." or "sha256-...") into hex.
 * @param {string} integrity
 * @returns {{ algorithm: string, hex: string } | null}
 */
export function parseIntegrity(integrity) {
  if (!integrity || typeof integrity !== 'string') return null;
  const match = integrity.match(/^(sha512|sha256|sha384|sha1)-([A-Za-z0-9+/=]+)$/);
  if (!match) return null;
  const algorithm = match[1];
  const b64 = match[2];
  const hex = Buffer.from(b64, 'base64').toString('hex');
  return { algorithm, hex };
}

/**
 * Represents a single software component in the SBOM.
 */
export class SbomComponent {
  /**
   * @param {object} props
   */
  constructor(props = {}) {
    this.name = props.name || '';
    this.version = props.version || '0.0.0';
    this.type = props.type || 'library'; // library | application | framework | file
    this.purl = props.purl || `pkg:npm/${props.name}@${props.version}`;
    this.licenses = Array.isArray(props.licenses) ? props.licenses : (props.license ? [props.license] : ['MIT']);
    this.hashes = props.hashes || {};
    this.description = props.description || '';
    this.supplier = props.supplier || 'npm';
    this.dependencies = Array.isArray(props.dependencies) ? props.dependencies : [];
    this.scope = props.scope || 'required'; // required | optional | dev
  }

  /**
   * Generates a stable component identifier.
   * @returns {string}
   */
  getId() {
    return `${this.name}@${this.version}`;
  }
}

/**
 * Differential Drift Analysis Report between two SBOM snapshots.
 */
export class DifferentialSbomReport {
  /**
   * @param {object} data
   */
  constructor(data = {}) {
    this.reportId = data.reportId || `DRIFT-${crypto.randomBytes(8).toString('hex')}`;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.standard = data.standard || SbomStandard.CYCLONEDX_1_5;
    this.baselineVersion = data.baselineVersion || 'unknown';
    this.currentVersion = data.currentVersion || 'unknown';
    this.addedComponents = data.addedComponents || [];
    this.removedComponents = data.removedComponents || [];
    this.versionDeltas = data.versionDeltas || [];
    this.hashMismatches = data.hashMismatches || [];
    this.licenseChanges = data.licenseChanges || [];
    this.vulnerabilityDeltas = data.vulnerabilityDeltas || [];
    this.riskScoreDelta = data.riskScoreDelta ?? 0;
    this.summary = data.summary || {
      baselineTotal: 0,
      currentTotal: 0,
      netChange: 0,
      driftSeverity: 'LOW'
    };
  }

  /**
   * Returns true if any drift (additions, removals, version or security changes) occurred.
   * @returns {boolean}
   */
  hasDrift() {
    return (
      this.addedComponents.length > 0 ||
      this.removedComponents.length > 0 ||
      this.versionDeltas.length > 0 ||
      this.hashMismatches.length > 0 ||
      this.licenseChanges.length > 0 ||
      this.vulnerabilityDeltas.length > 0
    );
  }
}

/**
 * Cryptographic Receipt for Differential SBOM Drift Manifest.
 */
export class DriftReceipt {
  /**
   * @param {object} data
   */
  constructor(data = {}) {
    this.receiptId = data.receiptId || `REC-DRIFT-${crypto.randomBytes(8).toString('hex')}`;
    this.manifestHash = data.manifestHash || '';
    this.signature = data.signature || '';
    this.signer = data.signer || 'js-ts-vulncore-authority';
    this.timestamp = data.timestamp || new Date().toISOString();
    this.verified = Boolean(data.verified);
    this.driftSummary = data.driftSummary || {};
  }
}

/**
 * Continuous Dynamic Codebase Drift Watcher & Differential SBOM Generator.
 */
export class DifferentialSbomGenerator {
  /**
   * @param {object} [options]
   * @param {string} [options.projectRoot]
   * @param {string} [options.standard] CycloneDX 1.5 or SPDX 2.3
   */
  constructor(options = {}) {
    this.projectRoot = options.projectRoot || process.cwd();
    this.standard = options.standard || SbomStandard.CYCLONEDX_1_5;
  }

  /**
   * Scans a target directory or uses lockfiles to generate a structured SBOM.
   * @param {string} [targetDir]
   * @param {object} [options]
   * @param {string} [options.standard] SbomStandard
   * @param {boolean} [options.includeFiles] Whether to catalog internal source files
   * @returns {object} JSON structured CycloneDX or SPDX SBOM
   */
  generateSbom(targetDir = this.projectRoot, options = {}) {
    const standard = options.standard || this.standard;
    const includeFiles = options.includeFiles !== false;
    const resolvedDir = path.resolve(targetDir);

    const packageJsonPath = path.join(resolvedDir, 'package.json');
    let pkg = { name: path.basename(resolvedDir), version: '1.0.0', dependencies: {}, devDependencies: {} };
    if (fs.existsSync(packageJsonPath)) {
      try {
        pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
      } catch {}
    }

    // Parse dependencies from lockfile if available
    const components = [];
    const compMap = new Map();

    const lockParser = new MultiLockfileParser();
    let lockData = null;
    try {
      lockData = lockParser.parse(resolvedDir);
    } catch {}

    if (lockData && lockData.packages) {
      for (const [depName, depInfo] of Object.entries(lockData.packages)) {
        if (!depName) continue;
        const comp = new SbomComponent({
          name: depName,
          version: depInfo.version || '0.0.0',
          type: 'library',
          purl: `pkg:npm/${depName}@${depInfo.version || '0.0.0'}`,
          licenses: depInfo.license ? [depInfo.license] : ['MIT'],
          supplier: 'npm',
          dependencies: depInfo.dependencies ? Object.keys(depInfo.dependencies) : [],
          scope: depInfo.dev ? 'dev' : 'required'
        });

        if (depInfo.integrity) {
          const parsed = parseIntegrity(depInfo.integrity);
          if (parsed) {
            comp.hashes[parsed.algorithm] = parsed.hex;
          }
        }
        compMap.set(comp.getId(), comp);
        components.push(comp);
      }
    } else {
      // Fallback: parse direct package.json dependencies
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      for (const [name, verRange] of Object.entries(allDeps)) {
        const cleanVer = String(verRange).replace(/^[~^>=< ]+/, '');
        const comp = new SbomComponent({
          name,
          version: cleanVer,
          type: 'library',
          purl: `pkg:npm/${name}@${cleanVer}`,
          licenses: ['MIT'],
          supplier: 'npm',
          scope: pkg.devDependencies && pkg.devDependencies[name] ? 'dev' : 'required'
        });
        compMap.set(comp.getId(), comp);
        components.push(comp);
      }
    }

    // Catalog internal source modules if requested
    if (includeFiles) {
      const srcDir = path.join(resolvedDir, 'src');
      if (fs.existsSync(srcDir)) {
        const sourceFiles = this._collectFiles(srcDir);
        for (const file of sourceFiles) {
          const rel = path.relative(resolvedDir, file).replace(/\\/g, '/');
          let fileHash = '';
          try {
            fileHash = sha256Hex(fs.readFileSync(file));
          } catch {}
          const fileComp = new SbomComponent({
            name: rel,
            version: pkg.version || '1.0.0',
            type: 'file',
            purl: `pkg:generic/${pkg.name || 'app'}/${rel}@${pkg.version || '1.0.0'}`,
            licenses: [pkg.license || 'MIT'],
            supplier: pkg.author || 'internal',
            hashes: { sha256: fileHash }
          });
          components.push(fileComp);
        }
      }
    }

    if (standard === SbomStandard.SPDX_2_3) {
      return this._formatSpdx23(pkg, components, resolvedDir);
    }
    return this._formatCycloneDx15(pkg, components);
  }

  _collectFiles(dir) {
    const results = [];
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          results.push(...this._collectFiles(full));
        } else if (/\.(mjs|js|ts|jsx|tsx|json)$/i.test(entry.name)) {
          results.push(full);
        }
      }
    } catch {}
    return results;
  }

  _formatCycloneDx15(pkg, components) {
    const serialUuid = crypto.randomUUID();
    return {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${serialUuid}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [
          {
            vendor: 'WebSec-Nexus',
            name: 'js-ts-vulncore',
            version: '3.3.0'
          }
        ],
        component: {
          type: 'application',
          name: pkg.name || 'unnamed-app',
          version: pkg.version || '1.0.0',
          licenses: [{ license: { id: pkg.license || 'MIT' } }]
        }
      },
      components: components.map((c) => ({
        type: c.type,
        name: c.name,
        version: c.version,
        purl: c.purl,
        scope: c.scope,
        licenses: c.licenses.map((lic) => ({ license: { id: lic } })),
        hashes: Object.entries(c.hashes).map(([alg, content]) => ({
          alg: alg.toUpperCase(),
          content
        }))
      })),
      dependencies: components
        .filter((c) => c.dependencies.length > 0)
        .map((c) => ({
          ref: c.purl,
          dependsOn: c.dependencies.map((d) => `pkg:npm/${d}`)
        }))
    };
  }

  _formatSpdx23(pkg, components, rootDir) {
    const docId = `SPDXRef-DOCUMENT-${crypto.randomBytes(4).toString('hex')}`;
    return {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: docId,
      name: `${pkg.name || 'project'}-SBOM`,
      documentNamespace: `https://websec-nexus.io/spdx/${pkg.name || 'app'}/${pkg.version || '1.0.0'}/${crypto.randomUUID()}`,
      creationInfo: {
        created: new Date().toISOString(),
        creators: ['Tool: js-ts-vulncore-3.3.0', 'Organization: WebSec-Nexus']
      },
      packages: [
        {
          SPDXID: 'SPDXRef-RootPackage',
          name: pkg.name || 'root-application',
          versionInfo: pkg.version || '1.0.0',
          downloadLocation: 'NOASSERTION',
          filesAnalyzed: false,
          licenseConcluded: pkg.license || 'MIT',
          licenseDeclared: pkg.license || 'MIT'
        },
        ...components.map((c, i) => ({
          SPDXID: `SPDXRef-Package-${i + 1}-${c.name.replace(/[^A-Za-z0-9.-]/g, '-')}`,
          name: c.name,
          versionInfo: c.version,
          downloadLocation: 'NOASSERTION',
          filesAnalyzed: c.type === 'file',
          licenseConcluded: c.licenses[0] || 'NOASSERTION',
          licenseDeclared: c.licenses[0] || 'NOASSERTION',
          checksums: Object.entries(c.hashes).map(([alg, sum]) => ({
            algorithm: alg.toUpperCase(),
            checksumValue: sum
          })),
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: c.purl
            }
          ]
        }))
      ],
      relationships: components.map((c, i) => ({
        spdxElementId: 'SPDXRef-RootPackage',
        relationshipType: 'DEPENDS_ON',
        relatedSpdxElement: `SPDXRef-Package-${i + 1}-${c.name.replace(/[^A-Za-z0-9.-]/g, '-')}`
      }))
    };
  }

  /**
   * Compares a baseline SBOM and current SBOM to compute differential drift.
   * @param {object} baselineSbom CycloneDX or SPDX object
   * @param {object} currentSbom CycloneDX or SPDX object
   * @param {object} [options]
   * @returns {DifferentialSbomReport}
   */
  computeDrift(baselineSbom, currentSbom, options = {}) {
    const baseComponents = this._extractComponentMap(baselineSbom);
    const currComponents = this._extractComponentMap(currentSbom);

    const added = [];
    const removed = [];
    const versionDeltas = [];
    const hashMismatches = [];
    const licenseChanges = [];
    const vulnerabilityDeltas = [];

    // 1. Detect Added Components & Vulnerabilities
    for (const [name, currComp] of currComponents.entries()) {
      if (!baseComponents.has(name)) {
        added.push(currComp);
        const vulns = this._checkAdvisories(currComp.name, currComp.version);
        if (vulns.length > 0) {
          vulnerabilityDeltas.push({
            type: 'INTRODUCED',
            component: currComp.name,
            version: currComp.version,
            vulnerabilities: vulns
          });
        }
      } else {
        const baseComp = baseComponents.get(name);
        // Version delta
        if (baseComp.version !== currComp.version) {
          versionDeltas.push({
            name,
            baselineVersion: baseComp.version,
            currentVersion: currComp.version,
            isUpgrade: SemVerEvaluator.compare(currComp.version, baseComp.version) > 0
          });

          // Check if new version introduced or fixed vulnerabilities
          const newVulns = this._checkAdvisories(currComp.name, currComp.version);
          const oldVulns = this._checkAdvisories(baseComp.name, baseComp.version);
          if (newVulns.length > oldVulns.length) {
            vulnerabilityDeltas.push({
              type: 'UPGRADE_INTRODUCED',
              component: currComp.name,
              fromVersion: baseComp.version,
              toVersion: currComp.version,
              vulnerabilities: newVulns
            });
          }
        }

        // Hash mismatch on same version (potential tampering!)
        const baseHash = baseComp.hashes?.sha256 || baseComp.hashes?.sha512;
        const currHash = currComp.hashes?.sha256 || currComp.hashes?.sha512;
        if (baseComp.version === currComp.version && baseHash && currHash && baseHash !== currHash) {
          hashMismatches.push({
            name,
            version: currComp.version,
            baselineHash: baseHash,
            currentHash: currHash
          });
        }

        // License modifications
        const baseLic = baseComp.licenses?.join(', ') || '';
        const currLic = currComp.licenses?.join(', ') || '';
        if (baseLic && currLic && baseLic !== currLic) {
          licenseChanges.push({
            name,
            baselineLicense: baseLic,
            currentLicense: currLic
          });
        }
      }
    }

    // 2. Detect Removed Components
    for (const [name, baseComp] of baseComponents.entries()) {
      if (!currComponents.has(name)) {
        removed.push(baseComp);
      }
    }

    // Compute numerical risk score delta
    let riskScoreDelta = 0;
    for (const v of vulnerabilityDeltas) {
      for (const vuln of v.vulnerabilities || []) {
        const score = vuln.cvssScore || (vuln.severity === 'CRITICAL' ? 9.8 : (vuln.severity === 'HIGH' ? 7.5 : 5.0));
        riskScoreDelta += score;
      }
    }
    if (hashMismatches.length > 0) {
      riskScoreDelta += hashMismatches.length * 10.0; // High supply-chain alert
    }

    const driftSeverity = riskScoreDelta >= 15 ? 'CRITICAL'
      : riskScoreDelta >= 8 ? 'HIGH'
      : (added.length > 5 || versionDeltas.length > 5 ? 'MEDIUM' : 'LOW');

    return new DifferentialSbomReport({
      standard: this.standard,
      baselineVersion: baselineSbom?.metadata?.component?.version || 'baseline',
      currentVersion: currentSbom?.metadata?.component?.version || 'current',
      addedComponents: added,
      removedComponents: removed,
      versionDeltas,
      hashMismatches,
      licenseChanges,
      vulnerabilityDeltas,
      riskScoreDelta: Math.round(riskScoreDelta * 10) / 10,
      summary: {
        baselineTotal: baseComponents.size,
        currentTotal: currComponents.size,
        netChange: currComponents.size - baseComponents.size,
        driftSeverity
      }
    });
  }

  _extractComponentMap(sbom) {
    const map = new Map();
    if (!sbom) return map;

    // CycloneDX format
    if (sbom.bomFormat === 'CycloneDX' && Array.isArray(sbom.components)) {
      for (const c of sbom.components) {
        const hashes = {};
        if (Array.isArray(c.hashes)) {
          for (const h of c.hashes) {
            if (h.alg && h.content) hashes[h.alg.toLowerCase()] = h.content;
          }
        }
        const licenses = Array.isArray(c.licenses)
          ? c.licenses.map((l) => l.license?.id || l.license?.name).filter(Boolean)
          : [];
        map.set(c.name, {
          name: c.name,
          version: c.version || '0.0.0',
          type: c.type || 'library',
          licenses,
          hashes
        });
      }
      return map;
    }

    // SPDX 2.3 format
    if (sbom.spdxVersion && Array.isArray(sbom.packages)) {
      for (const p of sbom.packages) {
        if (p.SPDXID === 'SPDXRef-RootPackage') continue;
        const hashes = {};
        if (Array.isArray(p.checksums)) {
          for (const cs of p.checksums) {
            hashes[cs.algorithm.toLowerCase()] = cs.checksumValue;
          }
        }
        map.set(p.name, {
          name: p.name,
          version: p.versionInfo || '0.0.0',
          type: p.filesAnalyzed ? 'file' : 'library',
          licenses: p.licenseConcluded ? [p.licenseConcluded] : [],
          hashes
        });
      }
      return map;
    }

    return map;
  }

  _checkAdvisories(packageName, version) {
    const list = Array.isArray(NPM_ADVISORIES)
      ? NPM_ADVISORIES.filter((a) => a.package === packageName)
      : (NPM_ADVISORIES[packageName] || []);
    const matched = [];
    for (const adv of list) {
      if (SemVerEvaluator.satisfies(version, adv.vulnerableVersions)) {
        matched.push(adv);
      }
    }
    return matched;
  }

  /**
   * Cryptographically signs the differential SBOM manifest using HMAC-SHA256.
   * @param {DifferentialSbomReport} report
   * @param {string} secretKey
   * @returns {DriftReceipt}
   */
  signDriftManifest(report, secretKey = 'js-ts-vulncore-differential-sbom-secret') {
    const payload = JSON.stringify({
      reportId: report.reportId,
      timestamp: report.timestamp,
      added: report.addedComponents.length,
      removed: report.removedComponents.length,
      versions: report.versionDeltas.length,
      hashes: report.hashMismatches.length,
      licenses: report.licenseChanges.length,
      vulnerabilities: report.vulnerabilityDeltas.length,
      riskScoreDelta: report.riskScoreDelta
    });

    const manifestHash = sha256Hex(payload);
    const signature = crypto.createHmac('sha256', secretKey).update(payload).digest('hex');

    return new DriftReceipt({
      manifestHash,
      signature,
      signer: 'WebSec-Nexus/js-ts-vulncore',
      timestamp: new Date().toISOString(),
      verified: true,
      driftSummary: report.summary
    });
  }

  /**
   * Verifies the cryptographic integrity of a signed drift receipt.
   * @param {DifferentialSbomReport} report
   * @param {DriftReceipt} receipt
   * @param {string} secretKey
   * @returns {boolean}
   */
  verifyDriftManifest(report, receipt, secretKey = 'js-ts-vulncore-differential-sbom-secret') {
    if (!receipt || !receipt.signature) return false;
    const payload = JSON.stringify({
      reportId: report.reportId,
      timestamp: report.timestamp,
      added: report.addedComponents.length,
      removed: report.removedComponents.length,
      versions: report.versionDeltas.length,
      hashes: report.hashMismatches.length,
      licenses: report.licenseChanges.length,
      vulnerabilities: report.vulnerabilityDeltas.length,
      riskScoreDelta: report.riskScoreDelta
    });
    const expectedSig = crypto.createHmac('sha256', secretKey).update(payload).digest('hex');
    return crypto.timingSafeEqual(Buffer.from(receipt.signature, 'hex'), Buffer.from(expectedSig, 'hex'));
  }

  /**
   * Formats a human-readable summary of the differential drift report.
   * @param {DifferentialSbomReport} report
   * @returns {string}
   */
  formatDriftSummary(report) {
    const icon = !report.hasDrift() ? '✅ NO DRIFT'
      : report.summary.driftSeverity === 'CRITICAL' ? '🚨 CRITICAL DRIFT'
      : report.summary.driftSeverity === 'HIGH' ? '⚠️ HIGH DRIFT'
      : 'ℹ️ MODERATE DRIFT';

    let out = `
🛡️  js-ts-vulncore Differential SBOM & Codebase Drift Report
==========================================================
Report ID       : ${report.reportId}
Standard        : ${report.standard}
Status          : ${icon}
Risk Delta      : +${report.riskScoreDelta}
Total Components: ${report.summary.baselineTotal} ➔ ${report.summary.currentTotal} (Net: ${report.summary.netChange >= 0 ? '+' : ''}${report.summary.netChange})
Added Packages  : ${report.addedComponents.length}
Removed Packages: ${report.removedComponents.length}
Version Deltas  : ${report.versionDeltas.length}
Hash Mismatches : ${report.hashMismatches.length}
License Changes : ${report.licenseChanges.length}
New Vulns (CVE) : ${report.vulnerabilityDeltas.length}
==========================================================
`.trim();

    if (report.vulnerabilityDeltas.length > 0) {
      out += '\n\n🚨 [Newly Introduced Vulnerabilities]:';
      for (const vd of report.vulnerabilityDeltas) {
        for (const v of vd.vulnerabilities || []) {
          out += `\n• ${vd.component}@${vd.version || vd.toVersion} -> [${v.cveId || v.id}] ${v.title} (${v.severity || 'HIGH'})`;
        }
      }
    }

    if (report.hashMismatches.length > 0) {
      out += '\n\n⚠️ [Integrity Hash Mismatches (Tampering Risk)]:\n';
      for (const hm of report.hashMismatches) {
        out += `• ${hm.name}@${hm.version}: baseline=${hm.baselineHash.slice(0, 12)}... current=${hm.currentHash.slice(0, 12)}...\n`;
      }
    }

    if (report.versionDeltas.length > 0) {
      out += '\n\n📦 [Component Version Changes]:\n';
      for (const vd of report.versionDeltas) {
        const arrow = vd.isUpgrade ? '⬆️' : '⬇️';
        out += `• ${vd.name}: ${vd.baselineVersion} ➔ ${vd.currentVersion} ${arrow}\n`;
      }
    }

    return out;
  }
}

/**
 * Real-time Git Tree & Filesystem Codebase Drift Watcher.
 */
export class CodebaseDriftWatcher {
  /**
   * @param {string} targetDir
   * @param {object} [options]
   * @param {number} [options.debounceMs] Debounce delay in ms (default: 300)
   * @param {function} [options.onDrift] Callback when drift is detected
   */
  constructor(targetDir, options = {}) {
    this.targetDir = path.resolve(targetDir);
    this.debounceMs = options.debounceMs || 300;
    this.onDrift = options.onDrift || null;
    this.generator = new DifferentialSbomGenerator({ projectRoot: this.targetDir });
    this.baselineSbom = this.generator.generateSbom(this.targetDir);
    this.watcher = null;
    this._timer = null;
    this.closed = false;
  }

  /**
   * Starts monitoring the target directory for codebase drift.
   */
  start() {
    if (this.watcher || this.closed) return;
    try {
      this.watcher = fs.watch(this.targetDir, { recursive: true }, (eventType, filename) => {
        if (!filename || this.closed) return;
        const lower = filename.toLowerCase();
        // Ignore git internals, logs, node_modules build artifacts
        if (lower.includes('.git') || lower.includes('node_modules') || lower.endsWith('.log')) {
          return;
        }

        if (this._timer) clearTimeout(this._timer);
        this._timer = setTimeout(() => {
          this._handleDriftTrigger(filename);
        }, this.debounceMs);
      });
    } catch (err) {
      // Graceful fallback if recursive watch fails
    }
  }

  _handleDriftTrigger(changedFile) {
    if (this.closed) return;
    const currentSbom = this.generator.generateSbom(this.targetDir);
    const report = this.generator.computeDrift(this.baselineSbom, currentSbom);
    if (report.hasDrift() && typeof this.onDrift === 'function') {
      this.onDrift(report, changedFile);
      // Update baseline after firing
      this.baselineSbom = currentSbom;
    }
  }

  /**
   * Stops the watcher and cleans up timers (Zero-Zombie).
   */
  close() {
    this.closed = true;
    if (this._timer) {
      clearTimeout(this._timer);
      this._timer = null;
    }
    if (this.watcher) {
      try {
        this.watcher.close();
      } catch {}
      this.watcher = null;
    }
  }
}
