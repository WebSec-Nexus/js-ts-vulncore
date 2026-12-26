# Formal Security Model & Taint Calculus: js-ts-vulncore

**Classification**: High-Assurance Static Data Flow Analysis  
**Specification Version**: 1.0.0

---

## 1. Formal Mathematical Taint Lattice

Data flow analysis in `js-ts-vulncore` models program state as a bounded lattice $\langle \mathcal{L}, \sqsubseteq, \sqcup, \sqcap, \bot, \top \rangle$:

- $\bot$ (Bottom): Untainted data (literals, internal mathematical computations, hardcoded constants).
- $\mathcal{T}(s, \pi, \Sigma)$: Tainted data originating from input source $s \in \mathcal{S}$ at source line $\pi \in \mathbb{N}$, propagating through variable chain $\pi$, subjected to a set of sanitizers $\Sigma \subseteq \mathcal{Z}$.
- $\top$ (Top): Undefined or contradictory taint state.

---

## 2. Source-Sink-Sanitizer Calculus

### 2.1. Untrusted Input Sources ($\mathcal{S}$)
Any expression deriving from user-controlled network, IPC, or client-side environmental inputs:
- Web framework requests: `req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies` (Express, Koa, Fastify, Next.js).
- Client-side DOM inputs: `location.search`, `location.hash`, `window.name`, `document.referrer`, `event.data`.
- GraphQL context: `ctx.args`, `root.input`.

### 2.2. Dangerous Sinks ($\mathcal{K}$)
System execution or reflection points capable of code execution, memory modification, or arbitrary state corruption:
- Code Execution: `eval()`, `Function()`, `setTimeout(string)`, `vm.runInContext()`.
- Command Execution: `child_process.exec()`, `spawn()`, `execSync()`.
- Filesystem Access: `fs.readFile()`, `fs.writeFile()`, `fs.createReadStream()`.
- Client DOM Injection: `element.innerHTML`, `document.write()`, `dangerouslySetInnerHTML`.
- HTTP Clients: `fetch()`, `axios.get()`, `http.request()`.
- Database Queries: `collection.find({ query })`, `knex.raw()`.

### 2.3. Sanitizers and Neutralizers ($\mathcal{Z}$)
Verified transformations that neutralize specific threat classes:
- HTML Sanitization: `DOMPurify.sanitize()`, `validator.escape()`.
- Path Canonicalization: `path.basename()`.
- Type Casting / Normalization: `parseInt()`, `Number()`, `Boolean()`.
- Prototype Hardening: `Object.freeze()`, `Object.preventExtensions()`.

---

## 3. Propagation Invariants

1. **Assignment Propagation**:
   $$\text{let } v = e \implies \tau(v) = \tau(e)$$

2. **Destructuring Propagation**:
   $$\text{let } \{ k \} = e \implies \tau(k) = \begin{cases} \tau(e) & \text{if } e \text{ is tainted} \\ \mathcal{T}(e.k) & \text{if } e \in \mathcal{S} \end{cases}$$

3. **String Concatenation & Template Literals**:
   $$\tau(e_1 + e_2) = \tau(e_1) \sqcup \tau(e_2)$$
   $$\tau(\text{\`\dots \$\{e\} \dots\`}) = \tau(e)$$

4. **Sanitizer Application**:
   $$\tau(f(e)) = \begin{cases} \tau(e) \setminus \{\kappa\} & \text{if } f \in \mathcal{Z}_\kappa \\ \tau(e) & \text{otherwise} \end{cases}$$

---

## 4. False-Positive Elimination Strategy

To achieve a 0% false-positive rate on sanitized codebases (`tests/fixtures/safe/`):
1. **Constant Reassignment Detection**: When a variable previously marked tainted is reassigned to a literal (`x = "constant"`), the taint engine immediately unbinds the taint from the current scope.
2. **Explicit Verification Checks**: Detection rules verify whether a known sanitizer is present in the variable's taint history before generating a finding.
3. **Bound Verification in Path Traversal**: Verifies whether `path.normalize()` is accompanied by explicit directory boundary assertions (`path.resolve()`, `startsWith()`).
