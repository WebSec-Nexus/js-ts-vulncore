// Role: Inter-procedural Call Graph & Function Summary Engine
// Flow: AST -> Function Definition Catalog -> Call Edge Construction -> Cycle Detection -> Query API
// Invariant: Pure ESM; handles recursive cycles; zero external dependencies

import { NodeTypes } from './js_ts_ast_parser.mjs';

export class FunctionNode {
  constructor(name, params = [], loc = null) {
    this.name = name;
    this.params = params;
    this.loc = loc;
    this.callees = new Set();
    this.callers = new Set();
  }
}

export class CallGraph {
  constructor() {
    this.functions = new Map(); // funcName -> FunctionNode
  }

  build(ast) {
    this.functions.clear();
    this.collectDeclarations(ast);
    this.collectEdges(ast, null);
    return this;
  }

  collectDeclarations(node) {
    if (!node || typeof node !== 'object') return;

    if (node.type === NodeTypes.FUNCTION_DECLARATION && node.id) {
      const name = node.id.name;
      const params = (node.params || []).map((p) => (p.name || 'arg'));
      this.functions.set(name, new FunctionNode(name, params, node.loc));
    } else if (node.type === NodeTypes.METHOD_DEFINITION && node.key) {
      const name = node.key.name;
      const params = (node.params || []).map((p) => (p.name || 'arg'));
      this.functions.set(name, new FunctionNode(name, params, node.loc));
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) this.collectDeclarations(item);
      } else if (child && typeof child === 'object') {
        this.collectDeclarations(child);
      }
    }
  }

  collectEdges(node, currentFunction) {
    if (!node || typeof node !== 'object') return;

    let enclosing = currentFunction;
    if (node.type === NodeTypes.FUNCTION_DECLARATION && node.id) {
      enclosing = node.id.name;
    } else if (node.type === NodeTypes.METHOD_DEFINITION && node.key) {
      enclosing = node.key.name;
    }

    if (node.type === NodeTypes.CALL_EXPRESSION) {
      let calleeName = null;
      if (node.callee.type === NodeTypes.IDENTIFIER) {
        calleeName = node.callee.name;
      } else if (node.callee.type === NodeTypes.MEMBER_EXPRESSION && node.callee.property) {
        calleeName = node.callee.property.name;
      }

      if (calleeName && enclosing && this.functions.has(enclosing)) {
        const callerNode = this.functions.get(enclosing);
        callerNode.callees.add(calleeName);
        if (this.functions.has(calleeName)) {
          this.functions.get(calleeName).callers.add(enclosing);
        }
      }
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) this.collectEdges(item, enclosing);
      } else if (child && typeof child === 'object') {
        this.collectEdges(child, enclosing);
      }
    }
  }

  hasCycle(startFunc) {
    const visited = new Set();
    const inStack = new Set();

    const dfs = (funcName) => {
      visited.add(funcName);
      inStack.add(funcName);

      const fNode = this.functions.get(funcName);
      if (fNode) {
        for (const callee of fNode.callees) {
          if (!visited.has(callee)) {
            if (dfs(callee)) return true;
          } else if (inStack.has(callee)) {
            return true;
          }
        }
      }

      inStack.delete(funcName);
      return false;
    };

    return dfs(startFunc);
  }

  getTransitiveCallees(funcName, maxDepth = 10) {
    const result = new Set();
    const queue = [{ name: funcName, depth: 0 }];
    const visited = new Set([funcName]);

    while (queue.length > 0) {
      const { name, depth } = queue.shift();
      if (depth >= maxDepth) continue;

      const fNode = this.functions.get(name);
      if (!fNode) continue;

      for (const callee of fNode.callees) {
        result.add(callee);
        if (!visited.has(callee)) {
          visited.add(callee);
          queue.push({ name: callee, depth: depth + 1 });
        }
      }
    }

    return Array.from(result);
  }

  static extractRoutes(ast) {
    const cg = new CallGraph();
    return cg.extractRoutes(ast);
  }

  extractRoutes(ast) {
    const routes = [];
    if (!ast) return routes;

    const fileDefaultFramework = this.detectFileFramework(ast);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION && node.callee) {
        const routeData = this.matchRouteRegistration(node, fileDefaultFramework);
        if (routeData) {
          if (Array.isArray(routeData)) {
            routes.push(...routeData);
          } else {
            routes.push(routeData);
          }
        }
      }

      for (const key of Object.keys(node)) {
        if (key === 'loc') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) walk(item);
        } else if (child && typeof child === 'object') {
          walk(child);
        }
      }
    };

    walk(ast);
    return routes;
  }

  detectFileFramework(ast) {
    let framework = null;
    const walk = (node) => {
      if (!node || typeof node !== 'object' || framework) return;

      if (node.type === 'ImportDeclaration' && node.source) {
        const src = String(node.source).toLowerCase();
        if (src.includes('hono')) framework = 'Hono';
        else if (src.includes('fastify')) framework = 'Fastify';
        else if (src.includes('express')) framework = 'Express';
      }

      if (node.type === NodeTypes.NEW_EXPRESSION || node.type === 'NewExpression') {
        const calleeStr = this.getNodeString(node.callee);
        if (calleeStr === 'Hono') framework = 'Hono';
      }

      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.getNodeString(node.callee);
        if (calleeStr === 'fastify' || calleeStr === 'require("fastify")') framework = 'Fastify';
        if (calleeStr === 'express' || calleeStr === 'require("express")') framework = 'Express';
      }

      for (const key of Object.keys(node)) {
        if (key === 'loc') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) walk(item);
        } else if (child && typeof child === 'object') {
          walk(child);
        }
      }
    };

    walk(ast);
    return framework;
  }

  matchRouteRegistration(callNode, fileDefaultFramework) {
    if (!callNode.callee || callNode.callee.type !== NodeTypes.MEMBER_EXPRESSION) {
      return null;
    }

    const prop = callNode.callee.property;
    const methodName = prop ? String(prop.name || prop.value || '').toLowerCase() : '';
    const routeVerbs = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'all', 'use', 'route'];
    if (!routeVerbs.includes(methodName)) {
      return null;
    }

    const receiverNode = callNode.callee.object;
    const receiverName = this.getNodeString(receiverNode);

    // Fastify / route registration with options object: fastify.route({ method, url, handler })
    if (methodName === 'route') {
      if (callNode.arguments?.[0]?.type === NodeTypes.OBJECT_LITERAL) {
        const obj = callNode.arguments[0];
        const methodProp = obj.properties?.find((p) => (p.key?.name || p.key?.value) === 'method');
        const urlProp = obj.properties?.find((p) => ['url', 'path'].includes(p.key?.name || p.key?.value));
        const handlerProp = obj.properties?.find((p) => (p.key?.name || p.key?.value) === 'handler');

        const path = urlProp?.value?.value ? String(urlProp.value.value) : '/';
        const handlerName = this.extractHandlerName(handlerProp?.value);
        const loc = callNode.loc || { line: 1, column: 0 };
        const framework = receiverName.toLowerCase().includes('hono') ? 'Hono' : 'Fastify';

        const methodVals = [];
        if (methodProp?.value?.type === NodeTypes.ARRAY_LITERAL) {
          for (const el of methodProp.value.elements || []) {
            if (el?.value) methodVals.push(String(el.value).toUpperCase());
          }
        } else if (methodProp?.value?.value) {
          methodVals.push(String(methodProp.value.value).toUpperCase());
        } else {
          methodVals.push('GET');
        }

        return methodVals.map((m) => ({
          method: m,
          path,
          handlerName,
          loc,
          framework
        }));
      }
      // app.route('/path') without object options is a builder prefix, not an endpoint handler
      return null;
    }

    // Chained route handling: app.route('/path').get(handler).post(handler)
    let routePath = null;
    if (receiverNode && receiverNode.type === NodeTypes.CALL_EXPRESSION) {
      const prefixInfo = this.extractChainedRoutePrefix(receiverNode);
      if (prefixInfo) {
        routePath = prefixInfo.path;
      }
    }

    const args = callNode.arguments || [];
    let handlerNode = null;

    if (!routePath) {
      if (args.length >= 2) {
        routePath = this.extractPath(args[0]);
        handlerNode = args[args.length - 1];
      } else if (args.length === 1) {
        if (methodName === 'use') {
          routePath = '/';
          handlerNode = args[0];
        } else {
          routePath = this.extractPath(args[0]);
          handlerNode = null;
        }
      }
    } else {
      handlerNode = args[0] || null;
    }

    if (!routePath) return null;

    const handlerName = this.extractHandlerName(handlerNode);
    const framework = this.resolveFramework(receiverName, handlerNode, fileDefaultFramework);
    const loc = callNode.loc || { line: 1, column: 0 };

    return {
      method: methodName.toUpperCase(),
      path: routePath,
      handlerName,
      loc,
      framework
    };
  }

  extractChainedRoutePrefix(node) {
    if (!node || node.type !== NodeTypes.CALL_EXPRESSION) return null;
    if (node.callee?.type === NodeTypes.MEMBER_EXPRESSION) {
      const mName = node.callee.property?.name?.toLowerCase();
      if (mName === 'route' && node.arguments?.[0]) {
        return { path: this.extractPath(node.arguments[0]) };
      }
      return this.extractChainedRoutePrefix(node.callee.object);
    }
    return null;
  }

  resolveFramework(receiverName, handlerNode, fileDefaultFramework) {
    const lowerRec = receiverName.toLowerCase();
    if (lowerRec.includes('fastify')) return 'Fastify';
    if (lowerRec.includes('hono')) return 'Hono';

    if (handlerNode && Array.isArray(handlerNode.params)) {
      const p0 = handlerNode.params[0]?.name;
      const p1 = handlerNode.params[1]?.name;

      if (p1 === 'reply' || p0 === 'request') return 'Fastify';
      if (p0 === 'c' || p0 === 'ctx') return 'Hono';
      if (p1 === 'res') return 'Express';
    }

    if (fileDefaultFramework) return fileDefaultFramework;
    return 'Express';
  }

  extractPath(argNode) {
    if (!argNode) return '/';
    if (argNode.type === NodeTypes.LITERAL && argNode.value !== undefined) {
      return String(argNode.value);
    }
    if (argNode.type === NodeTypes.TEMPLATE_LITERAL) {
      let full = '';
      for (const q of argNode.quasis || []) {
        full += q.value || '';
      }
      return full || '/';
    }
    return this.getNodeString(argNode) || '/';
  }

  extractHandlerName(node) {
    if (!node) return 'anonymous';
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.FUNCTION_DECLARATION && node.id) return node.id.name;
    if (node.type === NodeTypes.FUNCTION_EXPRESSION && node.id) return node.id.name;
    if (node.type === NodeTypes.MEMBER_EXPRESSION) return this.getNodeString(node);
    return 'anonymous';
  }

  getNodeString(node) {
    if (!node) return '';
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.LITERAL) return String(node.value);
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      const objStr = this.getNodeString(node.object);
      const propStr = this.getNodeString(node.property);
      return `${objStr}.${propStr}`;
    }
    if (node.type === NodeTypes.CALL_EXPRESSION) {
      return `${this.getNodeString(node.callee)}()`;
    }
    return '';
  }
}
