// Role: High-Fidelity Catalog of Web Security Sources, Sinks & Sanitizers for JS/TS
// Flow: Symbol & AST Node Matcher -> Source/Sink/Sanitizer Classification -> Taint Analysis
// Invariant: Aligned with OWASP Top 10 (2026 Compliant) & CWE standards; zero external dependencies

export const SourceType = {
  EXPRESS_INPUT: 'EXPRESS_INPUT',
  FASTIFY_INPUT: 'FASTIFY_INPUT',
  HONO_INPUT: 'HONO_INPUT',
  DOM_INPUT: 'DOM_INPUT',
  CLI_INPUT: 'CLI_INPUT',
  NEXTJS_INPUT: 'NEXTJS_INPUT',
  NETWORK_INPUT: 'NETWORK_INPUT'
};

export const SinkCategory = {
  PROTOTYPE_POLLUTION: 'PROTOTYPE_POLLUTION',
  DOM_XSS: 'DOM_XSS',
  COMMAND_INJECTION: 'COMMAND_INJECTION',
  REDOS: 'REDOS',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL',
  SSRF: 'SSRF',
  NOSQL_INJECTION: 'NOSQL_INJECTION',
  UNSAFE_DESERIALIZATION: 'UNSAFE_DESERIALIZATION',
  HARDCODED_SECRETS: 'HARDCODED_SECRETS',
  CORS_POSTMESSAGE: 'CORS_POSTMESSAGE',
  WEAK_CRYPTO: 'WEAK_CRYPTO',
  OPEN_REDIRECT: 'OPEN_REDIRECT',
  HTTP_RESPONSE: 'HTTP_RESPONSE',
  NEXTJS_REVALIDATION: 'NEXTJS_REVALIDATION'
};

export class SourceSinkRegistry {
  constructor() {
    this.sourcePatterns = [
      // Next.js 15: App Router & Server Actions
      { pattern: /^("use server"|'use server')$/, type: SourceType.NEXTJS_INPUT },
      { pattern: /^formData(\.(get|getAll))?(\(.*\))?(\..+)?$/, type: SourceType.NEXTJS_INPUT },
      { pattern: /^(request|req)\.(json|formData)(\(.*\))?(\..+)?$/, type: SourceType.NEXTJS_INPUT },
      { pattern: /^(searchParams|params)(\.(get|getAll))?(\(.*\))?(\..+)?$/, type: SourceType.NEXTJS_INPUT },
      { pattern: /^(cookies|headers)(\(\))?(\.(get|getAll))?(\(.*\))?(\..+)?$/, type: SourceType.NEXTJS_INPUT },
      { pattern: /^(req|request)\.nextUrl(\.searchParams)?(\..+)?$/, type: SourceType.NEXTJS_INPUT },

      // Hono context & request methods
      { pattern: /^c\.req\.(param|query|header|json|text|valid|parseBody|raw)(\(.*\))?(\..+)?$/, type: SourceType.HONO_INPUT },
      { pattern: /^(c|ctx)\.req(\..+)?$/, type: SourceType.HONO_INPUT },

      // Fastify request objects & parameters
      { pattern: /^request\.(query|params|body|headers)(\..+)?$/, type: SourceType.FASTIFY_INPUT },
      { pattern: /^req\.(query|params|body|headers)(\..+)?$/, type: SourceType.FASTIFY_INPUT },
      { pattern: /^fastify\.(query|params|body|headers)(\..+)?$/, type: SourceType.FASTIFY_INPUT },

      // Express / Koa / generic request objects
      { pattern: /^(req|request|ctx)$/, type: SourceType.EXPRESS_INPUT },
      { pattern: /^(req|request|ctx)\.(query|body|params|headers|cookies|files)(\..+)?$/, type: SourceType.EXPRESS_INPUT },

      // DOM entrypoints
      { pattern: /^(location|window\.location)(\.(search|hash|href|pathname))?$/, type: SourceType.DOM_INPUT },
      { pattern: /^(document\.referrer|document\.cookie|window\.name)$/, type: SourceType.DOM_INPUT },

      // Node.js CLI
      { pattern: /^process\.argv/, type: SourceType.CLI_INPUT }
    ];

    this.sinks = {
      [SinkCategory.PROTOTYPE_POLLUTION]: [
        { callee: 'Object.assign', argIndex: 1 },
        { callee: 'lodash.merge', argIndex: 1 },
        { callee: 'merge', argIndex: 1 },
        { callee: 'extend', argIndex: 1 },
        { callee: 'defaultsDeep', argIndex: 1 }
      ],
      [SinkCategory.DOM_XSS]: [
        { prop: 'innerHTML' },
        { prop: 'outerHTML' },
        { prop: 'dangerouslySetInnerHTML' },
        { callee: 'document.write', argIndex: 0 },
        { callee: 'document.writeln', argIndex: 0 },
        { callee: 'c.html', argIndex: 0 },
        { callee: 'reply.send', argIndex: 0 }
      ],
      [SinkCategory.COMMAND_INJECTION]: [
        { callee: 'child_process.exec', argIndex: 0 },
        { callee: 'child_process.execSync', argIndex: 0 },
        { callee: 'exec', argIndex: 0 },
        { callee: 'execSync', argIndex: 0 },
        { callee: 'eval', argIndex: 0 },
        { callee: 'Function', argIndex: 0 },
        { callee: 'vm.runInContext', argIndex: 0 },
        { callee: 'vm.runInThisContext', argIndex: 0 },
        { callee: 'vm.runInNewContext', argIndex: 0 }
      ],
      [SinkCategory.PATH_TRAVERSAL]: [
        { callee: 'fs.readFile', argIndex: 0 },
        { callee: 'fs.readFileSync', argIndex: 0 },
        { callee: 'fs.createReadStream', argIndex: 0 },
        { callee: 'fs.writeFile', argIndex: 0 },
        { callee: 'fs.writeFileSync', argIndex: 0 },
        { callee: 'fs.createWriteStream', argIndex: 0 },
        { callee: 'fs.unlink', argIndex: 0 },
        { callee: 'fs.unlinkSync', argIndex: 0 }
      ],
      [SinkCategory.SSRF]: [
        { callee: 'axios.get', argIndex: 0 },
        { callee: 'axios.post', argIndex: 0 },
        { callee: 'axios', argIndex: 0 },
        { callee: 'fetch', argIndex: 0 },
        { callee: 'http.get', argIndex: 0 },
        { callee: 'http.request', argIndex: 0 },
        { callee: 'https.get', argIndex: 0 },
        { callee: 'https.request', argIndex: 0 },
        { callee: 'got', argIndex: 0 },
        { callee: 'superagent.get', argIndex: 0 }
      ],
      [SinkCategory.NOSQL_INJECTION]: [
        { callee: '$where', argIndex: 0 },
        { callee: 'collection.find', argIndex: 0 },
        { callee: 'collection.findOne', argIndex: 0 },
        { callee: 'mysql.query', argIndex: 0 },
        { callee: 'connection.query', argIndex: 0 },
        { callee: 'pool.query', argIndex: 0 },
        { callee: 'client.query', argIndex: 0 },
        { callee: 'sequelize.query', argIndex: 0 },
        { callee: 'db.query', argIndex: 0 }
      ],
      [SinkCategory.UNSAFE_DESERIALIZATION]: [
        { callee: 'serialize.unserialize', argIndex: 0 },
        { callee: 'node-serialize.unserialize', argIndex: 0 },
        { callee: 'js-yaml.load', argIndex: 0 },
        { callee: 'yaml.load', argIndex: 0 }
      ],
      [SinkCategory.OPEN_REDIRECT]: [
        { callee: 'res.redirect', argIndex: 0 },
        { callee: 'response.redirect', argIndex: 0 },
        { callee: 'reply.redirect', argIndex: 0 },
        { callee: 'c.redirect', argIndex: 0 },
        { callee: 'redirect', argIndex: 0 },
        { prop: 'location.href' },
        { callee: 'location.assign', argIndex: 0 },
        { callee: 'location.replace', argIndex: 0 }
      ],
      [SinkCategory.HTTP_RESPONSE]: [
        { callee: 'reply.send', argIndex: 0 },
        { callee: 'c.text', argIndex: 0 },
        { callee: 'c.html', argIndex: 0 }
      ],
      [SinkCategory.NEXTJS_REVALIDATION]: [
        { callee: 'revalidatePath', argIndex: 0 },
        { callee: 'revalidateTag', argIndex: 0 }
      ],
      [SinkCategory.WEAK_CRYPTO]: [
        { callee: 'crypto.createHash', forbiddenArgs: ['md5', 'sha1'] },
        { callee: 'crypto.createCipher', forbiddenArgs: ['des', 'rc4'] },
        { callee: 'Math.random' }
      ]
    };

    this.sanitizers = [
      { name: 'DOMPurify.sanitize', category: SinkCategory.DOM_XSS },
      { name: 'sanitizeHtml', category: SinkCategory.DOM_XSS },
      { name: 'escapeHtml', category: SinkCategory.DOM_XSS },
      { name: 'encodeURIComponent', category: SinkCategory.DOM_XSS },
      { name: 'validator.escape', category: SinkCategory.DOM_XSS },
      { name: 'path.basename', category: SinkCategory.PATH_TRAVERSAL },
      { name: 'shellQuote.quote', category: SinkCategory.COMMAND_INJECTION },
      { name: 'isSafeUrl', category: SinkCategory.OPEN_REDIRECT },
      { name: 'isWhitelistUrl', category: SinkCategory.OPEN_REDIRECT }
    ];
  }

  isSource(exprStr) {
    if (!exprStr) return false;
    for (const s of this.sourcePatterns) {
      if (s.pattern.test(exprStr)) {
        return { isSource: true, type: s.type };
      }
    }
    return false;
  }

  isSink(category, calleeOrProp, argIndex = 0, argValue = null) {
    if (!category) {
      for (const cat of Object.keys(this.sinks)) {
        if (this.isSink(cat, calleeOrProp, argIndex, argValue)) return true;
      }
      return false;
    }
    const list = this.sinks[category];
    if (!list) return false;
    for (const item of list) {
      if (item.callee && item.callee === calleeOrProp) {
        if (item.forbiddenArgs && argValue) {
          if (item.forbiddenArgs.includes(String(argValue).toLowerCase())) return true;
          return false;
        }
        if (item.argIndex === undefined || item.argIndex === argIndex) return true;
      }
      if (item.prop && item.prop === calleeOrProp) return true;
    }
    return false;
  }

  isSanitizer(calleeName) {
    for (const s of this.sanitizers) {
      if (s.name === calleeName) return s;
    }
    return null;
  }
}
