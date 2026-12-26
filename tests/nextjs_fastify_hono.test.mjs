// Role: Unit Test Suite for Next.js 15 Server Actions, Fastify & Hono Routing Graph
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { JsTsLexer } from '../src/core/js_ts_lexer.mjs';
import { JsTsAstParser } from '../src/core/js_ts_ast_parser.mjs';
import { SourceSinkRegistry, SourceType, SinkCategory } from '../src/core/source_sink_registry.mjs';
import { JsTsTaintEngine } from '../src/core/taint_engine.mjs';
import { CallGraph } from '../src/core/call_graph.mjs';

function parseCode(code) {
  const lexer = new JsTsLexer(code);
  const tokens = lexer.tokenize();
  const parser = new JsTsAstParser(tokens);
  return parser.parse();
}

function runTaint(code) {
  const ast = parseCode(code);
  const engine = new JsTsTaintEngine(ast);
  engine.run();
  return engine;
}

describe('SourceSinkRegistry Next.js 15, Fastify & Hono Expansion', () => {
  const registry = new SourceSinkRegistry();

  it('exposes expanded SourceTypes for FASTIFY_INPUT and HONO_INPUT', () => {
    assert.strictEqual(SourceType.FASTIFY_INPUT, 'FASTIFY_INPUT');
    assert.strictEqual(SourceType.HONO_INPUT, 'HONO_INPUT');
    assert.strictEqual(SourceType.NEXTJS_INPUT, 'NEXTJS_INPUT');
  });

  it('recognizes Next.js 15 source patterns', () => {
    assert.strictEqual(registry.isSource('"use server"').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource("'use server'").type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('formData').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('formData.get').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('formData.get("name")').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('formData.getAll').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('request.json()').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('request.formData()').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('req.json()').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('searchParams').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('searchParams.get("query")').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('params.id').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('cookies().get("token")').type, SourceType.NEXTJS_INPUT);
    assert.strictEqual(registry.isSource('headers().get("authorization")').type, SourceType.NEXTJS_INPUT);
  });

  it('recognizes Fastify source patterns', () => {
    assert.strictEqual(registry.isSource('request.query').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('request.params').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('request.params.userId').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('request.body').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('request.headers').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('req.query').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('req.params').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('req.body').type, SourceType.FASTIFY_INPUT);
    assert.strictEqual(registry.isSource('req.headers').type, SourceType.FASTIFY_INPUT);
  });

  it('recognizes Hono source patterns', () => {
    assert.strictEqual(registry.isSource('c.req.param("id")').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.param').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.query("search")').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.header("x-api-key")').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.json()').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.text()').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.valid("json")').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req.parseBody()').type, SourceType.HONO_INPUT);
    assert.strictEqual(registry.isSource('c.req').type, SourceType.HONO_INPUT);
  });

  it('recognizes expanded sinks across Fastify, Hono, and Next.js', () => {
    // Fastify sinks
    assert.strictEqual(registry.isSink(SinkCategory.OPEN_REDIRECT, 'reply.redirect', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.DOM_XSS, 'reply.send', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.HTTP_RESPONSE, 'reply.send', 0), true);

    // Hono sinks
    assert.strictEqual(registry.isSink(SinkCategory.OPEN_REDIRECT, 'c.redirect', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.DOM_XSS, 'c.html', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.HTTP_RESPONSE, 'c.text', 0), true);

    // Next.js sinks
    assert.strictEqual(registry.isSink(SinkCategory.OPEN_REDIRECT, 'redirect', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.NEXTJS_REVALIDATION, 'revalidatePath', 0), true);
    assert.strictEqual(registry.isSink(SinkCategory.NEXTJS_REVALIDATION, 'revalidateTag', 0), true);

    // Cross-category sink lookup (category omitted)
    assert.strictEqual(registry.isSink(null, 'reply.redirect'), true);
    assert.strictEqual(registry.isSink(null, 'c.html'), true);
    assert.strictEqual(registry.isSink(null, 'revalidatePath'), true);
  });
});

describe('JsTsTaintEngine Next.js 15 Server Actions Analysis', () => {
  it('automatically treats formal parameters of exported functions in a module-level "use server" file as tainted sources', () => {
    const code = `
      "use server";

      export async function createUser(formData) {
        const username = formData.get("username");
        return username;
      }

      function internalHelper(secret) {
        return secret;
      }
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('formData'), 'formData formal parameter should be tainted');
    assert.ok(engine.taintedVars.has('username'), 'username derived from formData should be tainted');
    assert.strictEqual(engine.taintedVars.has('secret'), false, 'internal unexported helper parameter should not be automatically tainted');
  });

  it('automatically treats formal parameters as tainted when "use server" directive is inside function body', () => {
    const code = `
      export async function updateRecord(props) {
        "use server";
        const targetId = props.id;
        return targetId;
      }
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('props'), 'props formal parameter should be tainted');
    assert.ok(engine.taintedVars.has('targetId'), 'targetId should be tainted from props');
  });

  it('supports destructuring formal parameters in Server Actions', () => {
    const code = `
      "use server";

      export const register = async ({ email, password }) => {
        const userEmail = email;
        const userPass = password;
      };
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('email'), 'destructured email param should be tainted');
    assert.ok(engine.taintedVars.has('password'), 'destructured password param should be tainted');
    assert.ok(engine.taintedVars.has('userEmail'), 'userEmail should be tainted');
  });

  it('tracks Next.js 15 App Router request.json() and cookies().get() with await', () => {
    const code = `
      export async function POST(request) {
        const body = await request.json();
        const token = cookies().get("session");
        const auth = headers().get("authorization");
        return { body, token, auth };
      }
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('body'), 'body from await request.json() should be tainted');
    assert.ok(engine.taintedVars.has('token'), 'token from cookies().get() should be tainted');
    assert.ok(engine.taintedVars.has('auth'), 'auth from headers().get() should be tainted');
  });
});

describe('JsTsTaintEngine Fastify & Hono Route Handlers Analysis', () => {
  it('recognizes Hono route handlers and taints variables from c.req.* calls', () => {
    const code = `
      app.get("/user/:id", (c) => {
        const id = c.req.param("id");
        const filter = c.req.query("filter");
        const token = c.req.header("Authorization");
        return c.text(id);
      });
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('id'), 'id from c.req.param should be tainted');
    assert.ok(engine.taintedVars.has('filter'), 'filter from c.req.query should be tainted');
    assert.ok(engine.taintedVars.has('token'), 'token from c.req.header should be tainted');
  });

  it('recognizes Fastify route handlers and taints variables from req.query/params/body', () => {
    const code = `
      app.get("/items/:itemId", (req, reply) => {
        const itemId = req.params.itemId;
        const category = req.query.category;
        const payload = req.body;
        reply.send({ itemId, category });
      });
    `;
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('itemId'), 'itemId from req.params should be tainted');
    assert.ok(engine.taintedVars.has('category'), 'category from req.query should be tainted');
    assert.ok(engine.taintedVars.has('payload'), 'payload from req.body should be tainted');
  });
});

describe('CallGraph Routing Graph Extraction (extractRoutes)', () => {
  it('extracts routes from Express registrations including app.get, app.post, and app.route', () => {
    const code = `
      app.get("/api/health", healthHandler);
      app.post("/api/login", loginHandler);
      app.route("/api/books")
        .get(getBooks)
        .post(createBook);
    `;
    const ast = parseCode(code);
    const routes = CallGraph.extractRoutes(ast);

    assert.strictEqual(routes.length, 4);

    const health = routes.find((r) => r.path === '/api/health');
    assert.ok(health);
    assert.strictEqual(health.method, 'GET');
    assert.strictEqual(health.handlerName, 'healthHandler');
    assert.strictEqual(health.framework, 'Express');

    const login = routes.find((r) => r.path === '/api/login');
    assert.ok(login);
    assert.strictEqual(login.method, 'POST');
    assert.strictEqual(login.handlerName, 'loginHandler');

    const bookGet = routes.find((r) => r.path === '/api/books' && r.method === 'GET');
    assert.ok(bookGet);
    assert.strictEqual(bookGet.handlerName, 'getBooks');

    const bookPost = routes.find((r) => r.path === '/api/books' && r.method === 'POST');
    assert.ok(bookPost);
    assert.strictEqual(bookPost.handlerName, 'createBook');
  });

  it('extracts routes from Fastify registrations including fastify.get and fastify.route', () => {
    const code = `
      fastify.get("/metrics", (req, reply) => {
        reply.send({ up: true });
      });

      fastify.route({
        method: ["GET", "POST"],
        url: "/auth/callback",
        handler: authCallbackHandler
      });
    `;
    const ast = parseCode(code);
    const routes = CallGraph.extractRoutes(ast);

    assert.strictEqual(routes.length, 3);

    const metrics = routes.find((r) => r.path === '/metrics');
    assert.ok(metrics);
    assert.strictEqual(metrics.method, 'GET');
    assert.strictEqual(metrics.handlerName, 'anonymous');
    assert.strictEqual(metrics.framework, 'Fastify');

    const authGet = routes.find((r) => r.path === '/auth/callback' && r.method === 'GET');
    assert.ok(authGet);
    assert.strictEqual(authGet.framework, 'Fastify');
    assert.strictEqual(authGet.handlerName, 'authCallbackHandler');

    const authPost = routes.find((r) => r.path === '/auth/callback' && r.method === 'POST');
    assert.ok(authPost);
    assert.strictEqual(authPost.framework, 'Fastify');
  });

  it('extracts routes from Hono route registrations', () => {
    const code = `
      import { Hono } from "hono";
      const app = new Hono();

      app.get("/hello", (c) => c.text("world"));
      app.post("/submit", submitAction);
    `;
    const ast = parseCode(code);
    const routes = CallGraph.extractRoutes(ast);

    assert.strictEqual(routes.length, 2);

    const hello = routes.find((r) => r.path === '/hello');
    assert.ok(hello);
    assert.strictEqual(hello.method, 'GET');
    assert.strictEqual(hello.handlerName, 'anonymous');
    assert.strictEqual(hello.framework, 'Hono');

    const submit = routes.find((r) => r.path === '/submit');
    assert.ok(submit);
    assert.strictEqual(submit.method, 'POST');
    assert.strictEqual(submit.handlerName, 'submitAction');
    assert.strictEqual(submit.framework, 'Hono');
  });
});
