// Role: Rules Registry, Dispatcher, Severity Filter & Finding Prioritizer
// Flow: Load 12 Core Rules -> Scan Target AST/Source -> Severity Filtering -> Finding Deduplication
// Invariant: Strict CVSS ordering; zero duplicate findings for identical (ruleId, file, line)

import { PrototypePollutionRule } from './prototype_pollution.mjs';
import { DomXssRule } from './dom_xss.mjs';
import { CommandInjectionRule } from './command_injection.mjs';
import { RedosRule } from './redos.mjs';
import { PathTraversalRule } from './path_traversal.mjs';
import { SsrfRule } from './ssrf.mjs';
import { NosqlInjectionRule } from './nosql_injection.mjs';
import { UnsafeDeserializationRule } from './unsafe_deserialization.mjs';
import { HardcodedSecretsRule } from './hardcoded_secrets.mjs';
import { CorsPostmessageRule } from './cors_postmessage.mjs';
import { WeakCryptoRule } from './weak_crypto.mjs';
import { OpenRedirectRule } from './open_redirect.mjs';

export const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

export class RuleManager {
  constructor() {
    this.rules = new Map();
    this.registerDefaultRules();
  }

  register(rule) {
    this.rules.set(rule.id, rule);
  }

  registerDefaultRules() {
    const defaultRules = [
      new PrototypePollutionRule(),
      new DomXssRule(),
      new CommandInjectionRule(),
      new RedosRule(),
      new PathTraversalRule(),
      new SsrfRule(),
      new NosqlInjectionRule(),
      new UnsafeDeserializationRule(),
      new HardcodedSecretsRule(),
      new CorsPostmessageRule(),
      new WeakCryptoRule(),
      new OpenRedirectRule()
    ];
    for (const rule of defaultRules) {
      this.register(rule);
    }
  }

  getRules() {
    return Array.from(this.rules.values());
  }

  getRule(id) {
    return this.rules.get(id) || null;
  }

  runAll({ ast, sourceCode, filename, taintEngine, minSeverity = 'LOW' }) {
    const rawFindings = [];
    const minWeight = SEVERITY_ORDER[minSeverity.toUpperCase()] ?? 0;

    for (const rule of this.rules.values()) {
      try {
        const findings = rule.run({ ast, sourceCode, filename, taintEngine });
        for (const f of findings) {
          const fWeight = SEVERITY_ORDER[f.severity.toUpperCase()] ?? 0;
          if (fWeight >= minWeight) {
            rawFindings.push(f);
          }
        }
      } catch (err) {
        // Silently skip on isolated rule error
      }
    }

    return this.deduplicateAndSort(rawFindings);
  }

  deduplicateAndSort(findings) {
    const seen = new Set();
    const unique = [];

    for (const f of findings) {
      const key = `${f.ruleId}:${f.filename}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        unique.push(f);
      }
    }

    // Sort descending by CVSS score, then line number
    unique.sort((a, b) => {
      if (b.cvssScore !== a.cvssScore) {
        return b.cvssScore - a.cvssScore;
      }
      return a.line - b.line;
    });

    return unique;
  }
}
