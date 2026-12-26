// Role: High-Performance Data Flow & Taint Analysis Engine for JavaScript & TypeScript
// Flow: AST -> Variable Scope Tracking -> Expression Propagation -> Tainted Variable Map -> Sinks
// Invariant: Tracks object destructuring, property chains, template literals; honors sanitizers

import { NodeTypes } from './js_ts_ast_parser.mjs';
import { SourceSinkRegistry } from './source_sink_registry.mjs';

export class TaintInfo {
  constructor(source, sourceLine, variableChain = [], sanitizers = []) {
    this.isTainted = true;
    this.source = source;
    this.sourceLine = sourceLine;
    this.variableChain = [...variableChain];
    this.sanitizers = [...sanitizers];
  }

  clone(extraVar = null, extraSanitizer = null) {
    const nextChain = extraVar ? [...this.variableChain, extraVar] : [...this.variableChain];
    const nextSan = extraSanitizer ? [...this.sanitizers, extraSanitizer] : [...this.sanitizers];
    return new TaintInfo(this.source, this.sourceLine, nextChain, nextSan);
  }
}

export class JsTsTaintEngine {
  constructor(ast, filename = '<anonymous>') {
    this.ast = ast;
    this.filename = filename;
    this.registry = new SourceSinkRegistry();
    this.taintedVars = new Map(); // varName -> TaintInfo
    this.scopeStack = [new Map()]; // stack of lexical scopes
    this.functionSummaries = new Map(); // funcName -> { params: [], returnExpr: ASTNode }
    this.hasModuleUseServer = false;
    this.exportedNames = new Set();
    this.activeRouteContext = null;
  }

  run() {
    this.collectFunctionSummaries(this.ast);
    this.collectExports();
    this.checkModuleDirectives();
    this.traverse(this.ast);
    return this.taintedVars;
  }

  checkModuleDirectives() {
    this.hasModuleUseServer = false;
    if (!this.ast || !Array.isArray(this.ast.body)) return;
    for (const stmt of this.ast.body) {
      if (this.isUseServerDirective(stmt)) {
        this.hasModuleUseServer = true;
        break;
      }
    }
  }

  isUseServerDirective(stmt) {
    if (!stmt) return false;
    if (stmt.type === NodeTypes.EXPRESSION_STATEMENT && stmt.expression) {
      const expr = stmt.expression;
      if (expr.type === NodeTypes.LITERAL) {
        const val = String(expr.value || '').trim();
        if (val === 'use server') return true;
      }
    }
    return false;
  }

  isFunctionUseServer(funcNode) {
    if (!funcNode || !funcNode.body) return false;
    const body = funcNode.body;
    if (body.type === NodeTypes.BLOCK_STATEMENT && Array.isArray(body.body)) {
      for (const stmt of body.body) {
        if (this.isUseServerDirective(stmt)) return true;
        if (stmt.type !== NodeTypes.EXPRESSION_STATEMENT) break;
      }
    }
    return false;
  }

  collectExports() {
    this.exportedNames = new Set();
    if (!this.ast || !Array.isArray(this.ast.body)) return;
    for (const stmt of this.ast.body) {
      if (stmt.isExported || stmt.exported) {
        if (stmt.type === NodeTypes.FUNCTION_DECLARATION && stmt.id) {
          this.exportedNames.add(stmt.id.name);
        } else if (stmt.type === NodeTypes.VARIABLE_DECLARATION) {
          for (const decl of stmt.declarations || []) {
            if (decl.id?.name) this.exportedNames.add(decl.id.name);
          }
        }
      }
      if (stmt.type === 'ExportNamedDeclaration' && Array.isArray(stmt.specifiers)) {
        for (const spec of stmt.specifiers) {
          const name = typeof spec === 'string' ? spec : (spec.exported || spec.local || spec.name);
          if (name) this.exportedNames.add(name);
        }
      }
    }
  }

  isServerAction(funcNode, isExported = false) {
    if (this.isFunctionUseServer(funcNode)) return true;
    if (this.hasModuleUseServer && (isExported || funcNode.isExported || funcNode.exported || (funcNode.id && this.exportedNames.has(funcNode.id.name)))) {
      return true;
    }
    return false;
  }

  taintFunctionParameters(funcNode, reason = 'ServerAction') {
    if (!funcNode || !Array.isArray(funcNode.params)) return;
    for (const param of funcNode.params) {
      const names = this.extractAllParamNames(param);
      for (const name of names) {
        const line = param.loc?.line || funcNode.loc?.line || 1;
        this.setTaint(name, new TaintInfo(name, line, [name]));
      }
    }
  }

  extractAllParamNames(param) {
    if (!param) return [];
    if (param.type === NodeTypes.IDENTIFIER) {
      return [param.name];
    }
    if (param.type === 'AssignmentPattern') {
      return this.extractAllParamNames(param.left);
    }
    if (param.type === 'ObjectPattern' || param.type === NodeTypes.OBJECT_LITERAL) {
      const names = [];
      for (const prop of param.properties || []) {
        if (prop.type === NodeTypes.PROPERTY || prop.key) {
          const val = prop.value || prop.key;
          names.push(...this.extractAllParamNames(val));
        } else if (prop.type === 'RestElement') {
          names.push(...this.extractAllParamNames(prop.argument));
        }
      }
      return names;
    }
    if (param.type === 'ArrayPattern' || param.type === NodeTypes.ARRAY_LITERAL) {
      const names = [];
      for (const elem of param.elements || []) {
        if (elem) names.push(...this.extractAllParamNames(elem));
      }
      return names;
    }
    if (param.type === 'RestElement') {
      return this.extractAllParamNames(param.argument);
    }
    return [];
  }

  enterScope() {
    this.scopeStack.push(new Map());
  }

  exitScope() {
    this.scopeStack.pop();
  }

  setTaint(varName, taintInfo) {
    const curScope = this.scopeStack[this.scopeStack.length - 1];
    curScope.set(varName, taintInfo);
    this.taintedVars.set(varName, taintInfo);
  }

  getTaint(varName) {
    for (let i = this.scopeStack.length - 1; i >= 0; i--) {
      if (this.scopeStack[i].has(varName)) {
        return this.scopeStack[i].get(varName);
      }
    }
    return this.taintedVars.get(varName) || null;
  }

  removeTaint(varName) {
    for (let i = this.scopeStack.length - 1; i >= 0; i--) {
      if (this.scopeStack[i].has(varName)) {
        this.scopeStack[i].delete(varName);
      }
    }
    this.taintedVars.delete(varName);
  }

  collectFunctionSummaries(node) {
    if (!node || typeof node !== 'object') return;

    if (node.type === NodeTypes.FUNCTION_DECLARATION && node.id) {
      const funcName = node.id.name;
      const paramNames = (node.params || []).map((p) => this.extractParamName(p)).filter(Boolean);
      const returnExpr = this.findReturnExpression(node.body);
      this.functionSummaries.set(funcName, { params: paramNames, returnExpr });
    }

    for (const key of Object.keys(node)) {
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) this.collectFunctionSummaries(item);
      } else if (child && typeof child === 'object') {
        this.collectFunctionSummaries(child);
      }
    }
  }

  findReturnExpression(blockNode) {
    if (!blockNode || !Array.isArray(blockNode.body)) return null;
    for (const stmt of blockNode.body) {
      if (stmt.type === NodeTypes.RETURN_STATEMENT) {
        return stmt.argument;
      }
    }
    return null;
  }

  extractParamName(param) {
    if (!param) return null;
    if (param.type === NodeTypes.IDENTIFIER) return param.name;
    if (param.type === 'AssignmentPattern') return this.extractParamName(param.left);
    return null;
  }

  traverse(node) {
    if (!node || typeof node !== 'object') return;

    switch (node.type) {
      case NodeTypes.VARIABLE_DECLARATION:
        this.handleVariableDeclaration(node);
        break;

      case NodeTypes.ASSIGNMENT_EXPRESSION:
        this.handleAssignmentExpression(node);
        break;

      case NodeTypes.FUNCTION_DECLARATION: {
        const isExported = Boolean(node.isExported || node.exported || (node.id && this.exportedNames?.has(node.id.name)));
        const isAction = this.isServerAction(node, isExported);
        this.enterScope();
        if (isAction) {
          this.taintFunctionParameters(node, 'NextServerAction');
        }
        if (node.body) this.traverse(node.body);
        this.exitScope();
        return;
      }

      case NodeTypes.ARROW_FUNCTION_EXPRESSION:
      case NodeTypes.FUNCTION_EXPRESSION: {
        const prevRouteContext = this.activeRouteContext;
        if (node.routeInfo) {
          this.activeRouteContext = node.routeInfo;
        }
        const isAction = node.isServerAction || this.isServerAction(node, Boolean(node.isExported || node.exported));
        this.enterScope();
        if (isAction) {
          this.taintFunctionParameters(node, 'NextServerAction');
        }
        if (node.body) this.traverse(node.body);
        this.exitScope();
        this.activeRouteContext = prevRouteContext;
        return;
      }

      case NodeTypes.CALL_EXPRESSION:
        this.inspectRouteRegistration(node);
        break;

      case NodeTypes.BLOCK_STATEMENT:
        this.enterScope();
        if (Array.isArray(node.body)) {
          for (const stmt of node.body) this.traverse(stmt);
        }
        this.exitScope();
        return;
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc' || key === 'type') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) this.traverse(item);
      } else if (child && typeof child === 'object') {
        this.traverse(child);
      }
    }
  }

  inspectRouteRegistration(node) {
    if (!node || !node.callee) return;
    let methodName = null;
    let receiverName = null;

    if (node.callee.type === NodeTypes.MEMBER_EXPRESSION) {
      methodName = node.callee.property?.name?.toLowerCase();
      receiverName = this.nodeToString(node.callee.object);
    }

    const routeVerbs = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'all', 'use', 'route'];
    if (!methodName || !routeVerbs.includes(methodName)) return;

    if (methodName === 'route' && node.arguments?.[0]?.type === NodeTypes.OBJECT_LITERAL) {
      const handlerProp = node.arguments[0].properties?.find((p) => p.key?.name === 'handler');
      if (handlerProp?.value) {
        this.tagRouteHandler(handlerProp.value, 'Fastify', receiverName);
      }
      return;
    }

    for (const arg of node.arguments || []) {
      if (arg && (arg.type === NodeTypes.ARROW_FUNCTION_EXPRESSION || arg.type === NodeTypes.FUNCTION_EXPRESSION)) {
        this.tagRouteHandler(arg, null, receiverName);
      }
    }
  }

  tagRouteHandler(fnNode, explicitFramework = null, receiverName = '') {
    if (!fnNode || !Array.isArray(fnNode.params)) return;
    const p0 = fnNode.params[0]?.name;
    const p1 = fnNode.params[1]?.name;

    let framework = explicitFramework;
    if (!framework) {
      if (receiverName === 'fastify' || p1 === 'reply' || p0 === 'request') {
        framework = 'Fastify';
      } else if (receiverName === 'hono' || p0 === 'c' || p0 === 'ctx') {
        framework = 'Hono';
      } else if (p1 === 'res') {
        framework = 'Express';
      } else if (p0 === 'c') {
        framework = 'Hono';
      } else {
        framework = 'Fastify';
      }
    }

    if (framework === 'Hono') {
      fnNode.routeInfo = {
        framework: 'Hono',
        contextParam: p0 || 'c'
      };
    } else if (framework === 'Fastify') {
      fnNode.routeInfo = {
        framework: 'Fastify',
        requestParam: p0 || 'req',
        replyParam: p1 || 'reply'
      };
    } else {
      fnNode.routeInfo = {
        framework: 'Express',
        requestParam: p0 || 'req',
        responseParam: p1 || 'res'
      };
    }
  }

  handleVariableDeclaration(node) {
    const isExported = Boolean(node.isExported || node.exported);
    for (const decl of node.declarations || []) {
      if (decl.init && (decl.init.type === NodeTypes.ARROW_FUNCTION_EXPRESSION || decl.init.type === NodeTypes.FUNCTION_EXPRESSION)) {
        const isVarExported = isExported || (decl.id?.name && this.exportedNames?.has(decl.id.name));
        if (this.isServerAction(decl.init, isVarExported)) {
          decl.init.isServerAction = true;
        }
      }
      const initTaint = this.evaluateTaint(decl.init);

      if (decl.id.type === NodeTypes.IDENTIFIER) {
        const varName = decl.id.name;
        if (initTaint) {
          this.setTaint(varName, initTaint.clone(varName));
        } else {
          this.removeTaint(varName);
        }
      } else if (decl.id.type === 'ObjectPattern') {
        // Destructuring: const { a, b: c } = req.body
        const baseExprStr = this.nodeToString(decl.init);
        const isBaseSource = this.registry.isSource(baseExprStr);

        for (const prop of decl.id.properties || []) {
          if (prop.type === NodeTypes.PROPERTY) {
            const keyName = prop.key ? prop.key.name : null;
            const targetName = prop.value ? (prop.value.name || keyName) : keyName;
            if (targetName) {
              if (initTaint) {
                this.setTaint(targetName, initTaint.clone(targetName));
              } else if (isBaseSource) {
                const srcDesc = `${baseExprStr}.${keyName}`;
                this.setTaint(targetName, new TaintInfo(srcDesc, decl.loc.line, [targetName]));
              }
            }
          } else if (prop.type === 'RestElement' && (prop.argument?.name || prop.argument?.type === NodeTypes.IDENTIFIER)) {
            const targetName = prop.argument.name;
            if (targetName) {
              if (initTaint) {
                this.setTaint(targetName, initTaint.clone(targetName));
              } else if (isBaseSource) {
                this.setTaint(targetName, new TaintInfo(baseExprStr, decl.loc.line, [targetName]));
              }
            }
          }
        }
      } else if (decl.id.type === 'ArrayPattern') {
        for (const elem of decl.id.elements || []) {
          if (!elem) continue;
          const targetName = elem.type === NodeTypes.IDENTIFIER ? elem.name : (elem.type === 'RestElement' ? elem.argument?.name : null);
          if (targetName && initTaint) {
            this.setTaint(targetName, initTaint.clone(targetName));
          }
        }
      }
    }
  }

  handleAssignmentExpression(node) {
    const leftName = this.nodeToString(node.left);
    const rightTaint = this.evaluateTaint(node.right);

    if (leftName) {
      if (rightTaint) {
        this.setTaint(leftName, rightTaint.clone(leftName));
      } else if (node.operator === '=') {
        // Reassignment to constant or safe value clears taint
        this.removeTaint(leftName);
      }
    }
  }

  evaluateTaint(node) {
    if (!node) return null;

    // 0. Unary Expression check (e.g. await request.json() or await c.req.json())
    if (node.type === NodeTypes.UNARY_EXPRESSION || node.type === 'UnaryExpression') {
      return this.evaluateTaint(node.argument);
    }

    // 1. Direct Source Match (e.g. req.query, req.body.username)
    const exprStr = this.nodeToString(node);
    const sourceMatch = this.registry.isSource(exprStr);
    if (sourceMatch) {
      return new TaintInfo(exprStr, node.loc?.line || 1, [exprStr]);
    }

    // 1b. Route handler active context check
    if (this.activeRouteContext) {
      if (this.activeRouteContext.framework === 'Hono') {
        const cName = this.activeRouteContext.contextParam;
        if (exprStr === `${cName}.req` || exprStr.startsWith(`${cName}.req.`)) {
          return new TaintInfo(exprStr, node.loc?.line || 1, [exprStr]);
        }
      } else if (this.activeRouteContext.framework === 'Fastify') {
        const reqName = this.activeRouteContext.requestParam;
        if (new RegExp(`^${reqName}\\.(query|params|body|headers)(\\..+)?$`).test(exprStr)) {
          return new TaintInfo(exprStr, node.loc?.line || 1, [exprStr]);
        }
      }
    }

    // 2. Member Expression Check (e.g. req.query.id where req.query is source, or obj.prop where obj is tainted)
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      const objTaint = this.evaluateTaint(node.object);
      if (objTaint) {
        const propStr = this.nodeToString(node.property);
        return objTaint.clone(`${objTaint.variableChain.slice(-1)[0] || 'obj'}.${propStr}`);
      }
      const fullStr = this.nodeToString(node);
      const rootSource = this.extractRootSource(node);
      if (rootSource) {
        return new TaintInfo(fullStr, node.loc?.line || 1, [fullStr]);
      }
    }

    // 3. Identifier lookup
    if (node.type === NodeTypes.IDENTIFIER) {
      const t = this.getTaint(node.name);
      if (t) return t;
    }

    // 4. Binary Expressions (e.g. "prefix " + user_input)
    if (node.type === NodeTypes.BINARY_EXPRESSION) {
      const leftT = this.evaluateTaint(node.left);
      if (leftT) return leftT;
      const rightT = this.evaluateTaint(node.right);
      if (rightT) return rightT;
    }

    // 5. Template Literals (e.g. `cmd ${user_input}`)
    if (node.type === NodeTypes.TEMPLATE_LITERAL) {
      for (const expr of node.expressions || []) {
        const exprT = this.evaluateTaint(expr);
        if (exprT) return exprT;
      }
    }

    // 5b. Conditional / Ternary Expressions (e.g. cond ? tainted : safe)
    if (node.type === NodeTypes.CONDITIONAL_EXPRESSION || node.type === 'ConditionalExpression') {
      const conT = this.evaluateTaint(node.consequent);
      if (conT) return conT;
      const altT = this.evaluateTaint(node.alternate);
      if (altT) return altT;
      const testT = this.evaluateTaint(node.test);
      if (testT) return testT;
    }

    // 5c. Object Literals (e.g. { ...req.body } or { user: req.query.name })
    if (node.type === NodeTypes.OBJECT_LITERAL) {
      for (const prop of node.properties || []) {
        if (prop.type === 'SpreadElement') {
          const sT = this.evaluateTaint(prop.argument);
          if (sT) return sT;
        } else if (prop.value) {
          const vT = this.evaluateTaint(prop.value);
          if (vT) return vT;
        }
      }
    }

    // 5d. Array Literals (e.g. [ ...req.body.items ] or [req.query.id])
    if (node.type === NodeTypes.ARRAY_LITERAL) {
      for (const elem of node.elements || []) {
        if (!elem) continue;
        const arg = elem.type === 'SpreadElement' ? elem.argument : elem;
        const eT = this.evaluateTaint(arg);
        if (eT) return eT;
      }
    }

    // 6. Function Calls, New Expressions & Sanitizers
    if (node.type === NodeTypes.CALL_EXPRESSION || node.type === NodeTypes.NEW_EXPRESSION || node.type === 'NewExpression') {
      const calleeStr = this.nodeToString(node.callee);
      const sanitizer = this.registry.isSanitizer(calleeStr);
      if (sanitizer) {
        const argTaint = this.evaluateTaint(node.arguments?.[0]);
        if (argTaint) {
          return argTaint.clone(null, sanitizer.name);
        }
      }

      // Check if callee itself is a source! (e.g. c.req.param, cookies().get, formData.get, request.json)
      const calleeSource = this.registry.isSource(calleeStr);
      if (calleeSource) {
        return new TaintInfo(calleeStr, node.loc?.line || 1, [calleeStr]);
      }

      // Also check active route context for callee:
      if (this.activeRouteContext?.framework === 'Hono') {
        const cName = this.activeRouteContext.contextParam;
        if (calleeStr.startsWith(`${cName}.req.`)) {
          return new TaintInfo(calleeStr, node.loc?.line || 1, [calleeStr]);
        }
      }

      // Method call on tainted object: e.g. params.get(...)
      if (node.callee && node.callee.type === NodeTypes.MEMBER_EXPRESSION) {
        const objTaint = this.evaluateTaint(node.callee.object);
        if (objTaint) {
          return objTaint.clone(this.nodeToString(node));
        }
      }

      // Constructor or parser calls with tainted arguments: e.g. new URLSearchParams(location.search)
      if (calleeStr.includes('URLSearchParams') || calleeStr.includes('String')) {
        for (const arg of node.arguments || []) {
          const argT = this.evaluateTaint(arg);
          if (argT) return argT.clone(calleeStr);
        }
      }

      // Check inter-procedural summary
      if (this.functionSummaries.has(calleeStr)) {
        const summary = this.functionSummaries.get(calleeStr);
        for (let i = 0; i < (node.arguments || []).length; i++) {
          const argT = this.evaluateTaint(node.arguments[i]);
          if (argT) {
            // If argument is tainted and referenced in return expression, function return is tainted
            return argT.clone(`return(${calleeStr})`);
          }
        }
      }
    }

    return null;
  }

  extractRootSource(memberNode) {
    let cur = memberNode;
    while (cur && (cur.type === NodeTypes.MEMBER_EXPRESSION || cur.type === NodeTypes.UNARY_EXPRESSION)) {
      if (cur.type === NodeTypes.UNARY_EXPRESSION) {
        cur = cur.argument;
      } else {
        cur = cur.object;
      }
    }
    const rootName = this.nodeToString(cur);
    if (['req', 'request', 'ctx', 'c', 'formData', 'cookies', 'headers', 'params', 'searchParams', 'location'].includes(rootName)) {
      return rootName;
    }
    if (this.activeRouteContext) {
      if (this.activeRouteContext.contextParam === rootName || this.activeRouteContext.requestParam === rootName) {
        return rootName;
      }
    }
    return null;
  }

  nodeToString(node) {
    if (!node) return '';
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.LITERAL) return String(node.value);
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      const objStr = this.nodeToString(node.object);
      const propStr = this.nodeToString(node.property);
      return node.computed ? `${objStr}[${propStr}]` : `${objStr}.${propStr}`;
    }
    if (node.type === NodeTypes.CALL_EXPRESSION) {
      const calleeStr = this.nodeToString(node.callee);
      return `${calleeStr}()`;
    }
    if (node.type === NodeTypes.UNARY_EXPRESSION || node.type === 'UnaryExpression') {
      return this.nodeToString(node.argument);
    }
    return '';
  }
}
