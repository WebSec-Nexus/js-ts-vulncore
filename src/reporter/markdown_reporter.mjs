// Role: Executive Markdown Security Audit Report Generator
// Flow: Combined SAST & SCA Findings -> Severity Matrices & Taint Traces -> SECURITY_AUDIT_REPORT.md
// Invariant: Zero external runtime dependencies; clean GitHub-flavored markdown

export class MarkdownReporter {
  static generate({ sastFindings = [], scaFindings = [], targetPath = '', durationMs = 0 }) {
    const allFindings = [...sastFindings, ...scaFindings];
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

    for (const f of allFindings) {
      const sev = (f.severity || 'INFO').toUpperCase();
      if (counts[sev] !== undefined) counts[sev]++;
    }

    const total = allFindings.length;
    const now = new Date().toISOString();

    let md = `# 🛡️ Executive Security Audit Report: js-ts-vulncore\n\n`;
    md += `> **Generated**: \`${now}\` | **Target**: \`${targetPath}\` | **Duration**: \`${durationMs}ms\`\n`;
    md += `> **Standard**: **OWASP Top 10 (2026 Compliant)** | **Engine**: \`js-ts-vulncore v1.0.0\`\n\n`;

    md += `## 1. Executive Summary & Severity Matrix\n\n`;
    md += `| Severity | Finding Count | Status |\n`;
    md += `| :--- | :---: | :---: |\n`;
    md += `| 🔴 **CRITICAL** | **${counts.CRITICAL}** | ${counts.CRITICAL > 0 ? '❌ Action Required' : '✅ Clear'} |\n`;
    md += `| 🟠 **HIGH**     | **${counts.HIGH}**     | ${counts.HIGH > 0 ? '⚠️ High Risk' : '✅ Clear'} |\n`;
    md += `| 🟡 **MEDIUM**   | **${counts.MEDIUM}**   | ${counts.MEDIUM > 0 ? 'ℹ️ Review Recommended' : '✅ Clear'} |\n`;
    md += `| 🔵 **LOW**      | **${counts.LOW}**      | ${counts.LOW > 0 ? 'ℹ️ Low Risk' : '✅ Clear'} |\n`;
    md += `| **TOTAL**       | **${total}**           | ${counts.CRITICAL + counts.HIGH > 0 ? '❌ Failed Security Gate' : '✅ Passed Security Gate'} |\n\n`;

    if (sastFindings.length > 0) {
      md += `## 2. Static Application Security Testing (SAST) Code Findings\n\n`;
      md += `Found **${sastFindings.length}** code-level vulnerabilities in source files.\n\n`;

      for (let i = 0; i < sastFindings.length; i++) {
        const f = sastFindings[i];
        md += `### ${i + 1}. [${f.severity}] ${f.ruleId}: ${f.ruleName}\n\n`;
        md += `- **Location**: \`${f.filename}:${f.line}:${f.column}\`\n`;
        md += `- **CVSS v3.1**: \`${f.cvssScore}\` (\`${f.cvssVector || 'N/A'}\`)\n`;
        md += `- **Classification**: \`${f.cweId}\` | \`${f.owasp2026}\`\n`;
        md += `- **Description**: ${f.message}\n\n`;

        if (f.taintTrace && f.taintTrace.length > 0) {
          md += `**Taint Propagation Trace**:\n\`\`\`text\n${f.taintTrace.join(' ➔ ')}\n\`\`\`\n\n`;
        }

        if (f.snippet) {
          md += `**Vulnerable Code Snippet**:\n\`\`\`javascript\n${f.snippet}\n\`\`\`\n\n`;
        }
        md += `---\n\n`;
      }
    } else {
      md += `## 2. Static Application Security Testing (SAST)\n\n✅ **Zero code-level vulnerabilities detected.**\n\n`;
    }

    if (scaFindings.length > 0) {
      md += `## 3. Software Composition Analysis (SCA) Supply Chain Findings\n\n`;
      md += `Found **${scaFindings.length}** vulnerable third-party npm package(s).\n\n`;
      md += `| Package | Installed | Vulnerability | Severity | CVSS | Remediation |\n`;
      md += `| :--- | :---: | :--- | :---: | :---: | :--- |\n`;

      for (const f of scaFindings) {
        md += `| \`${f.package}\` | \`${f.installedVersion}\` | **${f.cveId}**: ${f.title} | **${f.severity}** | \`${f.cvssScore}\` | ${f.recommendation} |\n`;
      }
      md += `\n`;
    } else {
      md += `## 3. Software Composition Analysis (SCA)\n\n✅ **Zero vulnerable npm supply chain dependencies detected.**\n\n`;
    }

    md += `## 4. Compliance & Verification Signature\n\n`;
    md += `- **Audit Engine**: \`js-ts-vulncore\` (AST Parser + Inter-procedural Taint Tracker + Multi-Format Lockfile Auditor)\n`;
    md += `- **Specification**: FIRST CVSS v3.1 mathematical verification with zero external runtime dependencies.\n`;

    return md;
  }
}
