// Role: Machine-Readable JSON & OASIS SARIF 2.1.0 Security Telemetry Reporter
// Flow: SAST/SCA Findings -> Structured Telemetry & OASIS SARIF 2.1.0 Schema Export (with Graphs & Relationships)
// Invariant: OASIS SARIF 2.1.0 compatible with GitHub Code Scanning; zero external dependencies

import path from 'node:path';

export class JsonReporter {
  static generateJson({ sastFindings = [], scaFindings = [], targetPath = '', durationMs = 0 }) {
    const allFindings = [...sastFindings, ...scaFindings];
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

    for (const f of allFindings) {
      const sev = (f.severity || 'INFO').toUpperCase();
      if (counts[sev] !== undefined) counts[sev]++;
    }

    return JSON.stringify(
      {
        scanner: 'js-ts-vulncore',
        version: '2.1.0',
        timestamp: new Date().toISOString(),
        targetPath,
        durationMs,
        summary: {
          totalFindings: allFindings.length,
          counts,
          passed: counts.CRITICAL + counts.HIGH === 0
        },
        sastFindings,
        scaFindings
      },
      null,
      2
    );
  }

  static generateSarif({
    sastFindings = [],
    scaFindings = [],
    targetPath = '',
    interFileGraph = null,
    graphs = null
  }) {
    const allFindings = [...sastFindings, ...scaFindings];
    const rulesMap = new Map();

    for (const f of allFindings) {
      if (!rulesMap.has(f.ruleId)) {
        rulesMap.set(f.ruleId, {
          id: f.ruleId,
          name: f.ruleName || f.ruleId,
          shortDescription: { text: f.ruleName || f.ruleId },
          fullDescription: { text: f.message || '' },
          defaultConfiguration: {
            level: this.mapSeverityToSarifLevel(f.severity)
          },
          properties: {
            cweId: f.cweId || '',
            cvssScore: f.cvssScore || 0,
            owasp2026: f.owasp2026 || ''
          }
        });
      }
    }

    // Build SARIF graphs if graph data is supplied
    const sarifGraphs = [];
    const fileNodeMap = new Map();

    if (Array.isArray(graphs)) {
      sarifGraphs.push(...graphs);
    } else if (interFileGraph && interFileGraph.modules) {
      const nodes = [];
      const edges = [];
      let nodeIdx = 0;

      for (const filePath of interFileGraph.modules.keys()) {
        const id = `node_${nodeIdx++}`;
        fileNodeMap.set(filePath, id);
        nodes.push({
          id,
          label: { text: path.basename(filePath) },
          location: {
            physicalLocation: {
              artifactLocation: {
                uri: filePath.replace(/\\/g, '/'),
                uriBaseId: '%SRCROOT%'
              }
            }
          }
        });
      }

      let edgeIdx = 0;
      for (const [importingFile, table] of interFileGraph.modules.entries()) {
        const sourceNodeId = fileNodeMap.get(importingFile);
        for (const imp of table.imports.values()) {
          const target = interFileGraph.resolveImportTarget(
            importingFile,
            imp.sourceSpecifier,
            imp.importedName
          );
          if (target && target.targetFile && fileNodeMap.has(target.targetFile)) {
            const targetNodeId = fileNodeMap.get(target.targetFile);
            edges.push({
              id: `edge_${edgeIdx++}`,
              sourceNodeId,
              targetNodeId,
              label: { text: `import { ${imp.importedName} }` }
            });
          }
        }
      }

      sarifGraphs.push({
        id: 'monorepo-call-and-taint-graph',
        description: { text: 'Whole-program inter-file call and taint propagation graph' },
        nodes,
        edges
      });
    }

    const results = allFindings.map((f, resultIdx) => {
      const resObj = {
        ruleId: f.ruleId,
        level: this.mapSeverityToSarifLevel(f.severity),
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: (f.filename || 'unknown').replace(/\\/g, '/'),
                uriBaseId: '%SRCROOT%'
              },
              region: {
                startLine: Math.max(1, f.line || 1),
                startColumn: Math.max(1, f.column || 1)
              }
            }
          }
        ]
      };

      // Add relatedLocations and relationships for taint traces
      if (Array.isArray(f.taintTrace) && f.taintTrace.length > 0) {
        resObj.relatedLocations = f.taintTrace.map((traceStep, traceIdx) => {
          let uri = (f.filename || 'unknown').replace(/\\/g, '/');
          let line = 1;
          const match = traceStep.match(/^([^:]+):(\d+)\s*->\s*(.+)$/);
          if (match) {
            uri = match[1].replace(/\\/g, '/');
            line = parseInt(match[2], 10);
          }
          return {
            id: traceIdx + 1,
            physicalLocation: {
              artifactLocation: {
                uri,
                uriBaseId: '%SRCROOT%'
              },
              region: {
                startLine: line,
                startColumn: 1
              }
            },
            message: { text: traceStep }
          };
        });

        resObj.relationships = resObj.relatedLocations.map((relLoc) => ({
          target: relLoc.id,
          kinds: ['taintSource', 'isContainedBy']
        }));
      }

      return resObj;
    });

    const runObj = {
      tool: {
        driver: {
          name: 'js-ts-vulncore',
          version: '2.1.0',
          informationUri: 'https://github.com/WebSec-Nexus/js-ts-vulncore',
          rules: Array.from(rulesMap.values())
        }
      },
      results
    };

    if (sarifGraphs.length > 0) {
      runObj.graphs = sarifGraphs;
    }

    const sarif = {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [runObj]
    };

    return JSON.stringify(sarif, null, 2);
  }

  static mapSeverityToSarifLevel(severity) {
    const sev = String(severity || '').toUpperCase();
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
    if (sev === 'MEDIUM') return 'warning';
    return 'note';
  }
}
