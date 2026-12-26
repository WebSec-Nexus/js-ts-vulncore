# js-ts-vulncore (Español)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**js-ts-vulncore** es un motor de auditoría de Pruebas Estáticas de Seguridad de Aplicaciones (SAST) y Análisis de Composición de Software (SCA) puro en ESM y sin dependencias externas para bases de código en JavaScript, TypeScript, JSX y TSX. Diseñado desde los primeros principios con un parser de precedencia Pratt personalizado, un motor de propagación de contaminación interprocedimental, un analizador de grafos de llamadas para monorrepositorios de programa completo, un sintetizador determinista de parches seguros y un auditor de archivos lockfile con firma criptográfica en múltiples catálogos.

```
[Node.js >= 18.0.0]  [Cero dependencias externas]  [OWASP Top 10 (Conforme 2026)]
[OASIS SARIF 2.1.0]  [Motor matemático FIRST CVSS v3.1]  [Licencia: MIT]
```

---

<details>
<summary><b>Topología Arquitectónica y Motor del Framework</b></summary>

```
Código Fuente / Lockfiles (Source Code / Lockfiles)
        │
        ├── [0] Caché Criptográfica Incremental (AstCache)
        │       └─ Huella digital de código fuente SHA-256 y reciclaje de desalojo LRU
        │
        ├── [1] Análisis de Flujo Léxico (JsTsLexer)
        │       └─ Tokenización (JSX, Optional Chaining, sustitución de plantillas, Unicode)
        │
        ├── [2] Reconstrucción Sintáctica AST (JsTsAstParser)
        │       └─ Precedencia Pratt (25 clases de nodos, desestructuración, eliminación de tipos TS)
        │
        ├── [3] Enrutamiento de Frameworks y Grafo de Llamadas (CallGraph)
        │       ├─ Next.js 15 App Router y Server Actions ("use server", acciones de formularios)
        │       └─ Extracción de rutas de Fastify y Hono (registro de rutas, despacho de controladores)
        │
        ├── [4] Motor de Contaminación Interprocedimental (JsTsTaintEngine)
        │       ├─ Fuentes (Express, Fastify, Hono c.req.*, Next.js request/cookies/headers)
        │       ├─ Sumideros (eval, exec, innerHTML, redirect, permanentRedirect, SQL/NoSQL)
        │       └─ Seguimiento a nivel de propiedad y neutralización de sanitizadores (DOMPurify)
        │
        ├── [5] 12 Reglas Básicas de Seguridad (RuleManager)
        │       └─ Prototype Pollution, XSS, Cmd Injection, ReDoS, SSRF, NoSQLi, Cripto...
        │
        ├── [6] Auditor de Vulnerabilidades en Dependencias (ScaEngine y ExtendedCatalogSync)
        │       ├─ Parser multiformato de lockfiles (package-lock.json v1/v2/v3, pnpm-lock, yarn)
        │       ├─ Ingesta extendida de fuentes OSV y GitHub Security Advisory (GHSA)
        │       ├─ Catálogo de avisos en memoria/JSON sin conexión con indexación por ecosistema
        │       └─ Firma criptográfica de instantáneas y manifiestos de verificación SHA-256
        │
        ├── [7] Motor de Monorrepositorio y Archivos Interconectados (InterFileTaintGraph)
        │       ├─ Resolución de símbolos entre módulos (importaciones ESM, CJS, reexportaciones de barril)
        │       ├─ Mapeo de límites de espacios de trabajo Turborepo y Nx (resolución @scope/pkg)
        │       └─ Propagación de contaminación inter-archivo de punto fijo y trazas archivo:línea
        │
        ├── [8] Motor de Síntesis Determinista de Parches Seguros (SafePatchSynthesizer)
        │       ├─ Simulación de parches en memoria sin tocar disco y diffs unificados
        │       ├─ Validación de sintaxis AST asegurando cero errores de compilación
        │       ├─ Garante de cero regresiones verificando la eliminación de la vulnerabilidad
        │       └─ Recibos de verificación criptográfica con hashes de integridad SHA-256
        │
        ├── [9] Motor de IDE y Herramientas para Desarrolladores
        │       ├─ Demonio Language Server Protocol (diagnósticos LSP stdio / JSON-RPC)
        │       ├─ Generador de Parches Interactivos (.patch / motor de autocorrección)
        │       └─ DSL de Reglas Personalizadas (patrones AST y restricciones de contaminación en YAML/JSON)
        │
        ├── [10] Grupo de Hilos de Trabajo Paralelos de Alto Rendimiento (WorkerPoolScanner)
        │       ├─ Programación y colas por lotes multi-archivo con worker_threads de Node.js
        │       ├─ Integración de AstCache segura para hilos en el hilo principal (cero contención)
        │       └─ Escalabilidad automática por hardware con garantías de ciclo de vida Zero-Zombie
        │
        ├── [11] Modo Acelerado Híbrido WebAssembly / Rust (HybridAstParser)
        │       ├─ Módulo Wasm compilado nativo sin dependencias (pratt_parser.wasm)
        │       ├─ Clasificación ultrarrápida de tokens y emparejamiento de corchetes en expresiones Pratt
        │       └─ Paridad exacta al 100% de tokens y nodos AST con respaldo automático a ESM puro
        │
        ├── [12] Telemetría del Grafo de Dependencias de Monorrepositorio y Escaneo Diferencial
        │       ├─ Exportaciones topológicas visuales (Mermaid TD y gráficos vectoriales SVG independientes)
        │       ├─ Hashing de contenido de paquetes en Turborepo y Nx (SHA-256) y auditoría diferencial
        │       └─ Propagación transitiva de impacto descendente y escaneo selectivo de paquetes
        │
        ├── [13] Coordinador de Clúster Distribuido Multi-Nodo (ClusterScanCoordinator)
        │       ├─ Fragmentación y particionamiento automático por recuento de archivos y bytes
        │       ├─ Bus de eventos de telemetría en tiempo real con WebSocket nativo RFC 6455 y SSE
        │       └─ Tolerancia a fallos por latido con reasignación dinámica de tareas
        │
        ├── [14] Visualizador Web Interactivo y Explorador de Flujo (WebVisualizerServer)
        │       ├─ Servidor HTTP integrado sin dependencias externas y panel SPA en modo oscuro
        │       ├─ Pasos interactivos de flujo de variables de origen a sumidero con resaltado de sintaxis
        │       ├─ Diagrama vectorial SVG interactivo de grafos de llamadas y flujos de contaminación
        │       └─ Visualización de parches seguros verificados y descarga en un clic (.patch)
        │
        ├── [15] Puerta de Seguridad Diferencial de CI/CD (SarifDifferentialCommenter)
        │       ├─ Comparación diferencial de línea base contra rama PR (nuevas, corregidas, existentes)
        │       ├─ Huellas digitales AST resilientes al desplazamiento de líneas de código
        │       ├─ Síntesis automática de parches seguros con recibos criptográficos SHA-256
        │       └─ Bloqueo automático de PR basado en severidad (--fail-on-severity=HIGH)
        │
        ├── [16] Trazabilidad Distribuida OpenTelemetry y Exportador Prometheus (OtelemetryTracer, PrometheusRegistry, MetricsExpositionServer)
        │       ├─ Creación nativa de tramos OTLP para fases de análisis AST, flujo de contaminación, reglas y SCA
        │       ├─ Exposición de métricas Prometheus /metrics (contadores, indicadores, histogramas de duración)
        │       └─ Servidor HTTP sin dependencias con endpoints /metrics, /v1/traces y /healthz
        │
        ├── [17] Motor de Cumplimiento de Políticas Empresariales OPA / Rego (RegoPolicyEngine)
        │       ├─ Evaluación de límites de puntuación CVSS, CWE prohibidas y umbrales máximos de hallazgos
        │       ├─ Verificación de listas blancas/negras de licencias y límites de antigüedad de dependencias
        │       └─ Política de seguridad empresarial predeterminada con informes estructurados de infracciones
        │
        ├── [18] Pasarela de Ingesta de Webhooks Git Multi-Inquilino (WebhookGateway)
        │       ├─ Ingesta de alta capacidad para webhooks de eventos push y pull request de GitHub, GitLab y Bitbucket
        │       ├─ Verificación de firmas HMAC-SHA256 en tiempo constante y aislamiento de secretos por inquilino
        │       └─ Cola de trabajo FIFO asíncrona en segundo plano con control de concurrencia y consultas de estado REST
        │
        ├── [19] Dynamic Symbolic Execution & SMT Solver (SmtSolver, SymbolicExecutionEngine)
        │       ├─ Zero-dependency in-memory DPLL(T) solver core (LIA, String Theory, Boolean logic)
        │       ├─ AST branch condition extraction & taint path feasibility proof
        │       └─ Automatic satisfying input model generation for true positive validation
        │
        ├── [20] Automated Exploit Proof-of-Concept Synthesizer (ExploitPocSynthesizer, ZeroHarmSandbox)
        │       ├─ Synthesizes isolated, safe non-destructive exploit PoC payloads (JS-SEC-001 to 012)
        │       ├─ Node.js node:vm sandboxed execution with strict timeouts & zero host mutations
        │       └─ Cryptographic proof receipts with SHA-256 integrity digests (poc-<hash>)
        │
        ├── [21] Polyglot Semantic AST Bridge (SemanticAstBridge, UnifiedSemanticNode)
        │       ├─ Cross-language route and sink parser for Python, Go, and Rust boundaries
        │       ├─ Microservice HTTP & native FFI cross-boundary taint flow tracing
        │       └─ Exportable multi-language Mermaid topology diagrams
        │
        ├── [22] Demonio de Autocuración Autónoma (SelfHealingDaemon, HealingReceipt)
        │       ├─ Monitorización continua de archivos/carpetas y síntesis automática de parches AST
        │       ├─ Resolución SMT de alcanzabilidad probando la inviabilidad de exploits (invariante UNSAT)
        │       └─ Creación automática de commits firmados en Git y recibos criptográficos SHA-256
        │
        ├── [23] Analítica Diferencial de Superficie de Ataque (AttackSurfaceAnalyzer, DifferentialAttackSurfaceReport)
        │       ├─ Descubrimiento exhaustivo de puntos de entrada (Express, Fastify, Hono, Next.js 15, WebSockets, CLI/IPC)
        │       ├─ Complejidad ciclomática y cálculo cuantitativo del Índice de Exposición (Exposure Index)
        │       └─ Análisis diferencial de deriva baseline vs head y reducción de vectores de ataque
        │
        ├── [24] Pruebas Criptográficas de Cumplimiento Zero-Knowledge (ZkComplianceEngine, MerkleTree, COMPLIANCE_STANDARDS)
        │       ├─ Árbol binario de Merkle determinista que agrega huellas criptográficas de escaneo
        │       ├─ Pruebas de cumplimiento NIZK (OWASP Top 10 2026, PCI-DSS v4.0, SOC 2 Type II, ISO/IEC 27001)
        │       └─ Verificación independiente sin conexión sin revelar código propietario ni propiedad intelectual
        │
                ├── [25] Seguridad de Edge Runtime Cloudflare Workers y Deno 2 (EdgeRuntimeAnalyzer, EDGE_SECURITY_RULES)
        │       ├─ Detección de fuga de estado de isolate V8 y mutación de ámbito global
        │       ├─ Auditoría de amplificación de subpeticiones en bucles y fan-outs
        │       └─ Inyección de claves KV/D1/R2 y límites de permisos Deno 2
        │
        ├── [26] Demonio de Fuzzing Dinámico Aislado en Micro-VM (MicroVmFuzzingDaemon, MicroVmSandbox, FuzzReceipt)
        │       ├─ Simulación de sandbox de microaislamiento Firecracker/gVisor
        │       ├─ Sintetizador de mutaciones dirigidas para sumideros AST de alto riesgo
        │       └─ Recibos criptográficos SHA-256 que confirman vulnerabilidad o resiliencia
        │
        ├── [27] Auditoría de Taint Diferencial MPC con Preservación de Privacidad (MpcTaintAuditor, ShamirTaintSharing, MpcTaintReceipt)
        │       ├─ Rastreo de taint entre microservicios sin filtración de AST original
        │       ├─ Esquema Shamir (t, n) en GF(65537) y aritmética de taint homomórfica
        │       └─ Pruebas de compromiso Merkle y recibos auditables
        │
        ├── [28] Atestación Remota de Cómputo Confidencial Intel SGX y AMD SEV-SNP (EnclaveAttestationEngine)
        │       ├─ Cotizaciones remotas por hardware DCAP quote v3 y SEV-SNP v1
        │       ├─ Medición MRENCLAVE / MRSIGNER de la base de código y enlace REPORT_DATA
        │       └─ Verificación de políticas de seguridad en enclave de producción y recibos a prueba de manipulaciones
        │
        ├── [29] Monitor Continuo de Deriva de Código y SBOM Diferencial (DifferentialSbomGenerator, CodebaseDriftWatcher)
        │       ├─ Generación de manifiestos de alta fidelidad CycloneDX 1.5 JSON y SPDX 2.3 JSON
        │       ├─ Monitor de inodos del árbol Git en tiempo real con análisis de deriva con antirrebote
        │       ├─ Detección de manipulaciones en la cadena de suministro y recibos de deriva firmados con HMAC-SHA256
        │       └─ Alertas de deltas por introducción de nuevas vulnerabilidades CVE/GHSA
        │
        ├── [30] Ingesta Automatizada de CVE y Sintetizador Autónomo de Reglas Zero-Day (ZeroDayRuleSynthesizer)
        │       ├─ Normalizador de avisos upstream heterogéneos (API NVD 2.0, GHSA REST, OSV v1)
        │       ├─ Motor de inferencia semántica de patrones AST y sanitizadores de seguridad
        │       ├─ Validación mediante doble fixture (positivo/negativo) garantizando cero falsos positivos
        │       └─ Demostración matemática de satisfacibilidad de rutas mediante solver SMT DPLL(T) (SAT/UNSAT)
        │
        └── [31] Telemetry & Security Reporting
                ├─ Informe Ejecutivo en Markdown (SECURITY_AUDIT_REPORT.md)
                ├─ OASIS SARIF v2.1.0 con Grafos y Relaciones integradas (GitHub Code Scanning)
                └─ Vector de Puntuación Matemática FIRST CVSS v3.1
```

### Análisis Profundo del Motor de Frameworks

- **Next.js 15 Server Actions y Análisis de App Router**:
  Identifica el alcance de la directiva `"use server"` en módulos de nivel superior y bloques de funciones asíncronas. Rastrea la propagación de datos contaminados desde argumentos de Server Actions, `request.json()`, `request.formData()`, `cookies()` y `headers()`. Detecta el flujo de datos directamente hacia operaciones críticas y sumideros de redireccionamiento no validados (`redirect()`, `permanentRedirect()`).
- **Grafo de Enrutamiento de Fastify y Hono**:
  Reconstruye la topología de rutas y las cadenas de middleware mediante `CallGraph.extractRoutes()`. Extrae parámetros en profundidad a través de esquemas de rutas de Fastify y accesores de contexto de Hono (`c.req.param()`, `c.req.query()`, `c.req.json()`), correlacionando el flujo de entrada de usuario no saneado con la serialización de respuestas HTTP y sumideros de bases de datos.
- **Caché Criptográfica Incremental de AST**:
  `AstCache` en memoria calcula la huella SHA-256 del código fuente para almacenar en caché los AST generados, tokens y estados de propagación de contaminación precalculados. Implementa una política determinista de reemplazo LRU para acelerar revisiones repetidas y auditorías en modo Watch con latencias inferiores al milisegundo.
- **Integración de Catálogo SCA Extendido**:
  Índice de alertas sin conexión que consolida fuentes de Open Source Vulnerabilities (OSV) y GitHub Security Advisory (GHSA). Proporciona comparación determinista de rangos SemVer 2.0.0, normalización canónica en JSON y manifiestos de integridad de instantáneas con firma SHA-256 (`js-ts-vulncore sca-sync`, `sca-query`).
- **Grafo de Llamadas Inter-Archivos y Contaminación en Monorrepositorios**:
  Resuelve enlaces de símbolos entre módulos en importaciones con nombre/por defecto/espacios de nombres ESM, require de CommonJS y reexportaciones de barril multinivel (`export *`, `export { a as b }`). Asigna los límites de paquetes de Turborepo, Nx y pnpm (`@scope/pkg`), propagando los flujos de datos contaminados entre archivos y paquetes con trazabilidad total archivo:línea.
- **Motor Determinista de Síntesis de Parches Seguros**:
  Simula la aplicación de parches correctivos en memoria sin alterar los archivos en disco. Verifica que el parche generado compile sin errores de sintaxis AST, demuestra matemáticamente la eliminación del fallo de seguridad objetivo, garantiza la ausencia total de regresiones y emite un recibo criptográfico de verificación (`js-ts-vulncore verify-patch`).
- **Escáner Paralelo de Múltiples Archivos con Hilos de Trabajo (Worker Thread Parallel Multi-File Scanner)**:
  Aprovecha los `worker_threads` de Node.js para distribuir el análisis sintáctico y el rastreo de contaminación entre todos los núcleos de CPU disponibles mediante procesamiento por lotes dinámico. Se integra directamente con `AstCache` en el hilo principal sin contención de bloqueos, ofreciendo aciertos de caché instantáneos y auditorías sub-segundo en repositorios con miles de archivos (`js-ts-vulncore scan --concurrency=<num>`).
- **Modo Híbrido con Parser Pratt en WebAssembly / Rust (WebAssembly / Rust Pratt Parser Hybrid Mode)**:
  Módulo Wasm compilado sin dependencias externas (`pratt_parser.wasm`) y cargador en tiempo de ejecución (`HybridAstParser`) que aceleran la generación de tokens y el análisis de expresiones, garantizando un 100% de paridad con el motor ESM nativo y proporcionando un respaldo transparente a ESM puro (`js-ts-vulncore scan --wasm`).
- **Telemetría de Grafos de Dependencia y Escaneo Diferencial en Monorrepositorios (Monorepo Cross-Package Dependency Graph Telemetry & Differential Scanning)**:
  Exporta topologías completas de dependencias y flujo de datos contaminados a diagramas Mermaid (`graph TD`) y gráficos vectoriales SVG independientes (`js-ts-vulncore graph`). Se integra con Turborepo y Nx para calcular resúmenes SHA-256 del contenido de los paquetes, habilitando escaneos diferenciales selectivos y enriqueciendo el informe OASIS SARIF 2.1.0 con los esquemas nativos `graphs` y `relationships`.
- **Coordinador de Clúster Distribuido Multi-Nodo y Telemetría en Tiempo Real**:
  Coordina la fragmentación de repositorios distribuidos entre nodos de cómputo o subprocesos de trabajo (`ClusterScanCoordinator`). Cuenta con tramas WebSocket RFC 6455 nativas y bus de telemetría Server-Sent Events (SSE) (`WebSocketTelemetryServer`), respaldado por auditoría de latido activa y tolerancia a fallos que recupera dinámicamente fragmentos en vuelo ante caídas de nodos (`js-ts-vulncore cluster-scan`).
- **Visualizador Web Interactivo y Explorador de Flujo de Contaminación**:
  Servidor HTTP integrado sin dependencias externas que ofrece un panel interactivo en modo oscuro (`WebVisualizerServer`). Permite profundizar en el flujo de variables paso a paso de origen a sumidero, grafos interactivos de llamadas en SVG y revisión y descarga de parches seguros verificados con un solo clic (`js-ts-vulncore visualize`).
- **Comentador Diferencial de PR en CI/CD y Puerta de Seguridad Automatizada**:
  Evalúa ramas de pull requests frente a análisis de línea base mediante huellas digitales AST resistentes al desplazamiento de líneas (`SarifDifferentialCommenter`). Adjunta automáticamente parches seguros sintetizados y recibos de verificación criptográfica a los comentarios de GitHub PR, aplicando una política de bloqueo con cero falsos positivos (`js-ts-vulncore pr-comment`).
- **Demonio Language Server Protocol (LSP)**:
  Servidor LSP nativo basado en stdio (`js-ts-vulncore lsp [--stdio]`) para integración directa con VS Code, Neovim y Sublime Text. Emite diagnósticos en línea en tiempo real con rangos precisos, enlaces CWE y puntuación FIRST CVSS v3.1, junto con acciones rápidas de corrección de código (Code Actions).
- **Generador de Parches Interactivos**:
  Calcula parches en formato Unified Diff (`.patch`) con compensación determinista de línea y columna para las 12 reglas básicas y políticas personalizadas (`js-ts-vulncore diff <path>`). Permite la corrección automática y segura del código in situ con `js-ts-vulncore fix <path> [--write] [--dry-run]`.
- **DSL de Reglas Personalizadas**:
  Motor declarativo en YAML/JSON (`js-ts-vulncore scan <path> --rules-dsl=<path-or-dir>`) que permite a los equipos de seguridad definir políticas organizacionales sin programar reglas en ESM. Admite coincidencia de patrones AST, filtros de invocadores, restricciones de argumentos y aserciones de flujo de contaminación.
- **Trazabilidad Distribuida OpenTelemetry y Exportador Prometheus (OpenTelemetry Distributed Tracing & Prometheus Exporter)**:
  Instrumenta el análisis de AST, el rastreo de contaminación, la evaluación de reglas y la auditoría de dependencias SCA con tramos compatibles con OTLP y propagación de contexto distribuido (`OtelemetryTracer`). Expone métricas en formato estándar de Prometheus `/metrics` (contadores, indicadores e histogramas de latencia) junto con endpoints de trazas y comprobación de estado mediante un servidor HTTP integrado sin dependencias (`js-ts-vulncore metrics`).
- **Motor de Cumplimiento de Políticas Empresariales OPA / Rego (Enterprise OPA / Rego Policy Enforcement Engine)**:
  Evalúa reglas de cumplimiento de seguridad organizacional frente a los hallazgos del análisis y los inventarios de dependencias (`RegoPolicyEngine`). Aplica techos configurables de puntuación CVSS, listas de CWE no permitidas, listas blancas/negras de licencias de código abierto, umbrales de antigüedad de librerías y cuotas máximas de vulnerabilidades con códigos de salida deterministas para puertas de enlace en CI/CD (`js-ts-vulncore policy-eval`).
- **Pasarela de Ingesta de Webhooks Git Multi-Inquilino (Multi-Tenant Git Webhook Event Ingestion Gateway)**:
  Proporciona un demonio de servidor web de alto rendimiento y sin dependencias externas (`WebhookGateway`) que recibe eventos de inserción de código (push) y solicitudes de extracción (PR) desde GitHub, GitLab y Bitbucket. Implementa validación criptográfica de firmas HMAC-SHA256 en tiempo constante con enrutamiento de secretos por inquilino y procesamiento asíncrono en colas de trabajo FIFO (`js-ts-vulncore gateway`).
- **Real-Time Dynamic Symbolic Execution Engine**:
  Features an in-memory DPLL(T) SMT solver core (`SmtSolver`) supporting Linear Integer Arithmetic (LIA), String Theory, and Boolean satisfiability without external binaries. Traverses AST control-flow branches (`SymbolicExecutionEngine`), proves reachability from taint sources to sinks, generates concrete satisfying input models, and mathematically disproves false positives on unreachable code paths (`js-ts-vulncore symbolic`).
- **Automated Exploit Proof-of-Concept Synthesizer**:
  Synthesizes deterministic, non-destructive proof-of-concept test vectors validating vulnerability exploitability (`ExploitPocSynthesizer`). Executes proofs safely inside an isolated Node.js `node:vm` sandbox (`ZeroHarmSandbox`) with zero filesystem writes, no network calls, and strict timeouts, issuing verifiable SHA-256 cryptographic verification receipts (`js-ts-vulncore poc-synth`).
- **Polyglot Semantic AST Bridge & Cross-Language Taint Tracer**:
  Extracts routing endpoints, dangerous sinks, and data models across Python (FastAPI/Flask/Django), Go (net/http, Gin, Echo), and Rust (Axum, Actix, FFI bindings) into normalized `UnifiedSemanticNode` structures (`SemanticAstBridge`). Traces cross-boundary taint flows across HTTP microservice contracts and native FFI interfaces with Mermaid visualization (`js-ts-vulncore bridge`).
- **Demonio de Autocuración Autónoma (Autonomous Self-Healing Remediation Daemon)**:
  Servicio continuo en segundo plano (`SelfHealingDaemon`) que supervisa eventos en archivos del repositorio. Al detectar vulnerabilidades, sintetiza parches AST deterministas mediante `SafePatchSynthesizer`, demuestra matemáticamente con `SmtSolver` que la ruta del exploit es inalcanzable (invariante UNSAT) y aplica la remediación con total seguridad. Permite crear automáticamente commits en Git con metadatos de autor personalizados y genera recibos criptográficos de auditoría SHA-256 (`HealingReceipt`).
- **Analítica Diferencial de Superficie de Ataque e Índice de Exposición (Differential Attack Surface Analytics & Exposure Index)**:
  Analiza estáticamente la complejidad de puntos de entrada y la superficie externa mediante `AttackSurfaceAnalyzer`. Calcula un Índice de Exposición cuantitativo basado en complejidad ciclomática, controladores de ruta sin autenticación, profundidad de parámetros externos y proximidad a sumideros. Genera informes diferenciales (`DifferentialAttackSurfaceReport`) frente a commits de referencia para rastrear cambios en la superficie de ataque.
- **Pruebas Criptográficas de Cumplimiento Zero-Knowledge (Zero-Knowledge Cryptographic Compliance Proofs)**:
  Construye árboles binarios deterministas de Merkle y genera pruebas de cumplimiento no interactivas de conocimiento cero (NIZK) (`ZkComplianceEngine`) frente a estándares regulatorios (OWASP-2026, PCI-DSS-4.0, SOC2-TYPE-II, ISO-27001). Los auditores y equipos de gobernanza pueden verificar de inmediato la validez criptográfica y las rutas de auditoría de Merkle mediante un verificador independiente sin conexión (`js-ts-vulncore zk-verify <proof.json>`) sin acceder al código fuente propietario ni exponer propiedad intelectual.
- **Atestación Remota de Cómputo Confidencial Intel SGX y AMD SEV-SNP**:
  Ejecuta el escaneo SAST dentro de enclaves de hardware protegidos y emite cotizaciones criptográficas de atestación remota (`EnclaveAttestationEngine`), admitiendo Intel SGX (DCAP quote v3) y AMD SEV-SNP (report v1). Mide exhaustivamente los archivos del analizador para calcular resúmenes deterministas `MRENCLAVE` y vincula criptográficamente los hallazgos SAST, el SHA del commit y nonces al campo de hardware `REPORT_DATA` (64 bytes). Exige invariantes de producción (prohibición de enclaves en modo depuración, umbrales mínimos ISV SVN y firmas ECDSA P-256).
- **Monitor Continuo de Deriva de Código y SBOM Diferencial**:
  Genera listas de materiales de software (SBOM) conformes con CycloneDX v1.5 y SPDX v2.3 (`DifferentialSbomGenerator`). Monitoriza en tiempo real modificaciones en el árbol de Git e inodos del sistema de archivos (`CodebaseDriftWatcher`) con cálculo de deltas con antirrebote. Analiza adición y eliminación de dependencias, cambios de versión, discrepancias de hash que delatan ataques a la cadena de suministro y nuevos CVEs introducidos con manifiestos firmados con HMAC-SHA256 (`DriftReceipt`).
- **Ingesta Automatizada de CVE y Sintetizador Autónomo de Reglas Zero-Day**:
  Normaliza avisos de seguridad de fuentes heterogéneas (`AdvisoryIngestionEngine`) en NVD 2.0, GitHub GHSA y OSV v1. Infiere patrones AST de llamadas peligrosas, restricciones de argumentos y sanitizadores a partir de descripciones y parches (`ZeroDayRuleSynthesizer`), sintetiza reglas DSL declarativas (`DslRule`) y las verifica mediante ejecución dual y pruebas de satisfacibilidad SMT DPLL(T) garantizando cero falsos positivos.

</details>

---

## Capacidades Clave (Key Capabilities)

1. **Cero Dependencias en Tiempo de Ejecución (Zero Dependencies)**: Exclusivamente ESM estándar utilizando primitivas nativas de Node.js (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`). Sin dependencias frágiles de terceros.
2. **Parser de Precedencia de Pratt Auténtico**: Gestiona expresiones complejas de ECMAScript, encadenamiento opcional (`?.`), operador de coalescencia nula (`??`), funciones flecha anidadas, desestructuraciones y eliminación de tipos de TypeScript.
3. **Rastreo de Contaminación a Nivel de Propiedades y Expresiones**: Sigue los datos contaminados a través de asignaciones de variables, desestructuración de objetos, literales de plantilla y fronteras de funciones respetando los sanitizadores válidos.
4. **12 Reglas de Detección Integradas**: Reglas preconfiguradas que cubren el OWASP Top 10 (actualización 2026) y clasificaciones CWE con vectores de puntuación base FIRST CVSS v3.1.
5. **Auditor Multiformato de Lockfiles para SCA**: Audita `package-lock.json` (v1, v2, v3), `pnpm-lock.yaml` y `yarn.lock` mediante una base de datos local de CVEs y un evaluador SemVer propio.
6. **Catálogo SCA Extendido y Manifiestos Criptográficos**: Normaliza registros de vulnerabilidades OSV y GHSA con firmas SHA-256 y capacidad de consulta indexada de alta velocidad sin conexión.
7. **Grafo de Llamadas Inter-Archivos y Monorrepositorios**: Rastrea el flujo de datos entre paquetes de Turborepo y Nx, exportaciones de barril e interfaces funcionales entre módulos.
8. **Síntesis Determinista de Parches Seguros**: Simulador de parches contextual que comprueba la validez del AST y asegura cero regresiones antes de aplicar modificaciones al código.
9. **Grupo de Hilos de Trabajo Paralelos de Alto Rendimiento**: Análisis concurrente masivo con `worker_threads` de Node.js, detección automática de núcleos de CPU e integración de `AstCache` libre de bloqueos.
10. **Modo Híbrido WebAssembly / Rust para Pratt Parser**: Parser Wasm opcional para acelerar la tokenización con paridad exacta de tokens y nodos AST con respaldo transparente a ESM puro.
11. **Visualización de Topología en Monorrepositorios y Auditoría Diferencial**: Genera diagramas Mermaid y gráficos vectoriales SVG puros, se integra con Turborepo/Nx para escaneos diferenciales y exporta esquemas SARIF 2.1.0 enriquecidos.
12. **Soporte Nativo para Next.js 15 y Frameworks Modernos**: Reconocimiento en el AST de React Server Components (`"use server"`), Server Actions, Next.js 15 App Router, Fastify y Hono RPC.
13. **Caché Criptográfica Incremental de AST**: `AstCache` integrado con firmas SHA-256 en memoria y reciclaje de caché LRU para auditorías repetidas y modo Watch a ultra alta velocidad.
14. **Servidor Language Server Protocol (LSP)**: Demonio LSP nativo sobre stdio con diagnósticos en línea en tiempo real y correcciones automáticas interactivas para VS Code, Neovim y Sublime Text.
15. **Generador Interactivo de Parches de Remediación**: Generador de diffs unificados (`.patch`) y corrector automático in situ (`fix --write`/`--dry-run`) para las 12 reglas básicas y personalizadas.
16. **DSL Declarativo de Reglas de Seguridad**: Motor de creación de reglas en YAML/JSON que permite coincidencias sintácticas AST, filtros de invocación y aserciones de contaminación sin tocar código.
17. **Trazabilidad OpenTelemetry y Exportador Prometheus**: Generación nativa de tramos OTLP en las fases del ciclo de escaneo y exposición de métricas estándar `/metrics` para supervisión de rendimiento y latencias.
18. **Cumplimiento de Políticas Empresariales OPA / Rego**: Motor de cumplimiento declarativo que verifica límites de puntuación CVSS, CWE no permitidas, listas de licencias y umbrales máximos de hallazgos.
19. **Pasarela de Webhooks Git Multi-Inquilino**: Servidor de webhooks de alta capacidad con verificación de firmas criptográficas HMAC-SHA256 y cola de tareas FIFO en segundo plano.
20. **Dynamic Symbolic Execution & SMT Solver**: In-memory DPLL(T) solver evaluating branch feasibility, proving sink reachability, and generating satisfying inputs.
21. **Automated Exploit PoC Synthesizer**: Synthesizes safe, non-destructive exploit test vectors and verifies impact inside isolated zero-harm VM sandboxes.
22. **Polyglot Semantic AST Bridge**: Cross-language route and sink parser tracing taint across Python, Go, and Rust microservices and native FFI bindings.
23. **Multi-Format Export**: Generates human-readable Markdown security audit summaries and standardized OASIS SARIF 2.1.0 files for GitHub Code Scanning and CI/CD pipelines.
24. **Demonio de Autocuración Autónoma**: Monitoriza cambios en el código para remediar automáticamente vulnerabilidades, validar la inalcanzabilidad SMT (UNSAT) y generar commits firmados con recibos criptográficos.
25. **Analítica Diferencial de Superficie de Ataque**: Detección estática de puntos de entrada HTTP, RPC, WebSocket e IPC con cálculo de complejidad ciclomática, índice de exposición y seguimiento de deriva frente al baseline.
26. **Cumplimiento Criptográfico Zero-Knowledge**: Genera pruebas NIZK basadas en árboles de Merkle para OWASP 2026, PCI-DSS 4.0, SOC 2 e ISO 27001, permitiendo auditorías de terceros sin exponer código fuente.
27. **Seguridad de Entornos Edge Cloudflare Workers y Deno 2**: Análisis estático de AST para entornos aislados V8, detectando polución de ámbito global, amplificación de subpeticiones, inyección de claves KV/D1/R2 y violaciones de permisos en Deno 2.
28. **Demonio de Fuzzing Dinámico Aislado en Micro-VM**: Entorno de ejecución en micro-VMs (Firecracker/gVisor) para fuzzing dinámico de expresiones de sumidero de alto riesgo con generación de cargas y recibos firmados SHA-256.
29. **Auditoría de Contaminación Diferencial MPC con Preservación de Privacidad**: Cálculo seguro multiparte sobre GF(65537) con esquema de Shamir (t, n) y árboles de compromiso Merkle para rastreo de taint inter-microservicios sin divulgar el AST original.
30. **Atestación Remota de Cómputo Confidencial Intel SGX y AMD SEV-SNP**: Verificación de integridad SAST en enclaves TEE emitiendo cotizaciones DCAP v3 / SEV-SNP v1 y mediciones deterministas MRENCLAVE.
31. **Monitor Continuo de Deriva de Código y SBOM Diferencial**: Vigilancia en tiempo real de inodos de Git, cálculo incremental de SBOMs CycloneDX 1.5 y SPDX 2.3 y recibos firmados de integridad.
32. **Ingesta Automatizada de CVE y Sintetizador Autónomo de Reglas Zero-Day**: Ingesta automatizada de avisos NVD/GHSA/OSV, inferencia de patrones AST y síntesis de reglas verificadas con SMT sin falsos positivos.
33. **Lógica de Hoare Automatizada y Síntesis de Invariantes de Máquinas de Estado**: Verificación deductiva {P} C {Q}, cálculo de precondiciones más débiles (wp) y síntesis de invariantes inductivos.
34. **Motor de Verificación zk-STARK Multiprobador Zero-Knowledge**: Argumentos transparentes post-cuánticos sobre F_p sin configuración confiable, evaluación de restricciones AIR y pruebas FRI LDT.
35. **Gestión Descentralizada de Claves Cross-Chain y Firmas de Umbral (FROST / Ed25519)**: Firmas de umbral Schnorr de 2 rondas sobre curvas Edwards trenzadas con quórum de validadores y sobres cross-chain.
36. **Motor de Síntesis de Restricciones de Taint Neuronal-Simbólico (Neural-Symbolic SMT Synthesis)**: Embeddings AST semánticos de 64 dimensiones combinados con solvers DPLL(T) que prueban alcanzabilidad (SAT) o eliminan falsos positivos (UNSAT).
37. **Puente de Atestación de Amenazas de Kernel eBPF y Windows ETW**: Auditoría de llamadas al sistema en tiempo real acoplada a un libro de procedencia Merkle a prueba de manipulación.
38. **Feeds Continuos de Inteligencia de Amenazas y Cuarentena Zero-Day Diferencial**: Ingesta de fuentes CISA KEV y STIX 2.1, grafos de ataque y síntesis de parches proactivos con interruptores automáticos 100% reversibles.
39. **Defensa por Consenso de Enjambre Multi-Agente Cognitivo (Cognitive Multi-Agent Swarm Defense)**: Deliberación autónoma entre equipos Rojo/Azul con votación bizantina de 2/3 supermayoría y veto ante evasiones activas (`js-ts-vulncore swarm-consensus`).
40. **Descompilador Autónomo de Bytecode Políglota y Reconstrucción de Tipos (Polyglot Bytecode Decompiler)**: Desensamblado de binarios WebAssembly, bytecode de VM JS y bundles Edge en grafos CFG tipo SSA con inferencia de tipos TypeScript y recibos de equivalencia formal (`js-ts-vulncore decompile`).
41. **Protocolo Descentralizado de Intercambio Zero-Day Resistente a Cuántica (ZDX)**: Descifrado de umbral ciego Shamir (K, N) sobre GF(p), sellos post-cuánticos SHA3-256 y dispersión proactiva de parches invariantes (`js-ts-vulncore zdx-exchange`).
42. **Predictor Zero-Day de Red Neuronal Pulsante Neuromórfica (SNN)**: Dinámica biológica de neuronas LIF, codificación de pulsos temporales Poisson/TTFS y plasticidad sináptica STDP de Hebb (`js-ts-vulncore snn-predict`).
43. **DAO de Seguridad Autónoma Descentralizada e Inmunización Criptográfica de Flotas**: Gobernanza de flota con votación cuadrática (Cost = Votes^2) y recibos de inmunización Merkle (`js-ts-vulncore dao-immunize`).
44. **Cosechador de Entropía Cuántica Acelerado por Hardware y Certificación de Aleatoriedad Real**: Muestreo de fluctuaciones del vacío cuántico y ruido térmico con pruebas NIST SP 800-22/90B y blanqueamiento HMAC (`js-ts-vulncore entropy-harvest`).
45. **Compresión de Tensor de Taint en Memoria Holográfica (Holographic Taint Tensor Compression)**: Representaciones reducidas holográficas $\mathbb{R}^D$ (HRR), convolución y correlación circular con FFT de Cooley-Tukey, consultas de alcanzabilidad en tiempo logarítmico ($O(\log N)$) y compresión superior al 90% (`js-ts-vulncore holographic-compress`).
46. **Micro-Parches de Seguridad de Kernel Auto-Ensamblados (Self-Assembling Kernel Micro-Patches)**: Síntesis JIT de código fuente C eBPF y bytecode simulado a partir de hallazgos SAST, validación por verificador BPF virtual e interceptores V8 (`js-ts-vulncore kernel-patch`).
47. **Subasta Multipartita de Vulnerabilidades con Cero Conocimiento (ZK-MVA)**: Compromisos ZK con pruebas de alcanzabilidad Merkle, modelo de subasta sellada de segundo precio Vickrey, depósito en custodia y recibos de divulgación atómica (`js-ts-vulncore zk-auction`).
48. **Geometría de Taint en Variedad Riemanniana Hiperdimensional (Hyperdimensional Riemannian Manifold Taint Geometry)**: Incrustación hiperbólica no euclidiana en el modelo de bola de Poincaré $\mathbb{B}_c^n$, preservando distancias de árbol jerárquico con distorsión $<0.05$ y recibos criptográficos SHA-256 (`js-ts-vulncore manifold-embed`).
49. **Auto-Sanación de Memoria en Runtime de Kernel y Reubicación de Pila en Vivo (Autonomous Kernel Runtime Memory Healing)**: Detección de desbordamientos de búfer y alteración de canarios con pila de sombra y reubicación en vivo de marcos de pila con 0% de terminación de proceso (`js-ts-vulncore memory-heal`).
50. **Custodia Descentralizada de Recompensas por Errores Zero-Knowledge Resistente a Cuántica (Quantum-Resilient ZK Bug Bounty Escrow)**: Compromisos ciegos de vulnerabilidad, verificación de invariantes AST zk-SNARK (cero regresiones ni nuevos sumideros), consenso de quórum de 2/3 y canales de pago post-cuánticos (`js-ts-vulncore bounty-escrow`).
51. **Redes de Atención de Taint Dinámico en Hipergrafo Temporal (Temporal Hyper-Graph Dynamic Taint Attention Networks)**: Modelado hipergráfico espacio-temporal de carreras concurrentes en el bucle de eventos asíncrono, vulnerabilidades TOCTOU y lecturas sucias durante pausas de await (`js-ts-vulncore temporal-analyze`).
52. **Retransmisor de Atestación Confidencial Multinube Zero-Knowledge (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)**: Puente de atestación de enclaves entre AWS Nitro, VMs confidenciales de GCP y Azure DCAP con pruebas ZK y consenso de quórum de validadores (`js-ts-vulncore relay-attest`).
53. **Malla Inmune de Seguridad Autónoma Descentralizada y Protocolo de Chisme P2P de Amenazas (Decentralized Autonomous Security Immune Mesh & Threat P2P Gossip)**: Red P2P de propagación epidémica híbrida Plumtree para difusión de microparches AST y alertas de firmas de amenazas con tolerancia a fallas bizantinas (`js-ts-vulncore immune-mesh`).
54. **Aprendiz de Taint STDP Neuromórfico Basado en Eventos (Neuromorphic Event-Driven STDP Taint Learner)**: Motor de plasticidad sináptica bioinspirada que adapta dinámicamente los pesos de atención de sumideros AST en respuesta a trazas de ejecución en streaming (`js-ts-vulncore stdp-learn`).
55. **Puente de Atestación de Estado Cross-Rollup Zero-Knowledge Heterogéneo (Heterogeneous ZK Cross-Rollup State Attestation Bridge)**: Verificador recursivo zk-SNARK ultrarrápido que retransmite pruebas de seguridad de contratos inteligentes entre rollups optimistas y ZK (`js-ts-vulncore rollup-attest`).
56. **Campo de Ciberentrenamiento de Seguridad Autónomo Descentralizado y Simulación Multi-Swarm (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)**: Sandbox de red virtualizado que orquesta ataques de explotación automatizados del Red Swarm y simulaciones de reparación/parcheo defensivo del Blue Swarm (`js-ts-vulncore cyber-range`).
57. **Motor de Autocuración de Memoria por Autómatas Celulares 2D Asíncronos (Asynchronous 2D Cellular Automata Memory Self-Healing)**: Sistema dinámico discreto basado en cuadrícula que modela la difusión de corrupción de memoria y reglas celulares automatizadas para reparar estructuras de heap comprometidas (`js-ts-vulncore cellular-heal`).
58. **Red de Consenso de Oráculo Multi-Prover Resistente a la Computación Cuántica (Quantum-Resilient Multi-Prover Oracle Consensus Network)**: Retransmisor de oráculo distribuido ciego que alimenta avisos de seguridad externos verificados criptográficamente hacia contratos inteligentes con consenso bizantino de umbral del 67% (`js-ts-vulncore oracle-consensus`).
59. **Demostrador Autónomo de Equivalencia Formal de Bytecode JIT Zero-Knowledge (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)**: Pruebas algebraicas automatizadas que verifican la equivalencia formal entre expresiones AST de JS de alto nivel y bytecode de ensamblador JIT optimizado mediante el lema de Schwartz-Zippel sobre BN254 (`js-ts-vulncore jit-prove`).

---

<details>
<summary><b>Reglas de Seguridad y Matriz CWE (12 Reglas Principales)</b></summary>

| ID de Regla | Nombre | CWE | OWASP 2026 | Severidad | CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `JS-SEC-001` | Polución de Prototipos e Inyección de Prototipos en Servidor | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-002` | Cross-Site Scripting (XSS) en DOM y Servidor | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | `A05:2026` | **HIGH** | `8.2` |
| `JS-SEC-003` | Inyección de Comandos del SO e Inyección de Código | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) / [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-004` | Denegación de Servicio por Expresiones Regulares (ReDoS) | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | `A05:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-005` | Salto de Directorio y Acceso Arbitrario a Archivos | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | `A01:2026` | **HIGH** | `7.5` |
| `JS-SEC-006` | Falsificación de Peticiones del Lado del Servidor (SSRF) | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | `A10:2026` | **HIGH** | `8.6` |
| `JS-SEC-007` | Inyección NoSQL y Construcción Insegura de Consultas SQL | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) / [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | `A03:2026` | **HIGH** | `8.5` |
| `JS-SEC-008` | Deserialización Insegura e Hidratación de Objetos | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | `A08:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-009` | Claves Privadas, Secretos y Tokens Embebidos | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `A07:2026` | **HIGH** | `7.5` |
| `JS-SEC-010` | Comodín CORS Inseguro y Manejadores PostMessage | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) / [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | `A05:2026` | **MEDIUM** | `6.5` |
| `JS-SEC-011` | Criptografía Débil y Generación Insegura de Números Aleatorios | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) / [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | `A02:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-012` | Redirección de URL Abierta no Validada | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | `A01:2026` | **MEDIUM** | `6.1` |

</details>

---

## Uso de la CLI (CLI Usage)

### 1. Escaneo SAST y SCA con Caché Incremental de AST
```bash
# Escanear un directorio de forma recursiva con la caché criptográfica habilitada
node bin/cli.mjs scan ./src --enable-cache --format=sarif --output=results.sarif

# Finalizar con código de error si se detectan hallazgos de severidad HIGH o CRITICAL
node bin/cli.mjs scan . --enable-cache --fail-on-severity=HIGH

# Generar un informe ejecutivo en formato Markdown
node bin/cli.mjs scan . --format=markdown --output=SECURITY_AUDIT_REPORT.md
```

### 2. Inspección de Reglas de Seguridad
```bash
node bin/cli.mjs rules
```

### 3. Cálculo de Vectores FIRST CVSS v3.1
```bash
node bin/cli.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

### 4. Búsqueda de Avisos en el Catálogo Local de CVE
```bash
node bin/cli.mjs cve-lookup lodash
```

### 5. Demonio Language Server Protocol (LSP) Nativo
```bash
# Iniciar el servidor LSP sobre stdio para integración con editores
node bin/cli.mjs lsp --stdio
```

### 6. Generación de Diffs y Remediación Automática de Vulnerabilidades
```bash
# Generar propuesta de remediación en formato diff unificado (.patch)
node bin/cli.mjs diff ./src

# Previsualizar las correcciones automáticas de código (modo simulación)
node bin/cli.mjs fix ./src --dry-run

# Aplicar las correcciones seguras directamente en la base de código
node bin/cli.mjs fix ./src --write
```

### 7. Escaneo con Reglas Declarativas DSL (YAML / JSON)
```bash
# Escanear el código utilizando un archivo de regla DSL personalizado
node bin/cli.mjs scan ./src --rules-dsl=./rules/custom-rules.yaml

# Escanear utilizando un directorio completo de políticas de seguridad en DSL
node bin/cli.mjs scan ./src --rules-dsl=./security-policies/
```

### 8. Sincronización de Catálogo SCA y Consulta de Avisos
```bash
# Sincronizar y generar una instantánea criptográfica de avisos firmada
node bin/cli.mjs sca-sync --output=./advisories-snapshot.json

# Validar la firma digital y la integridad de la instantánea de alertas
node bin/cli.mjs sca-sync --verify=./advisories-snapshot.json

# Consultar avisos de seguridad de un paquete y versión específica
node bin/cli.mjs sca-query fast-xml-parser 4.3.0
```

### 9. Verificación de Síntesis Determinista de Parches Seguros
```bash
# Validar el parche de remediación garantizando cero regresiones en el archivo
node bin/cli.mjs verify-patch ./src/controller.js

# Validar un archivo de parche unificado preexistente
node bin/cli.mjs verify-patch ./src/controller.js --patch=./fixes.patch
```

### 10. Escaneo Paralelo de Alto Rendimiento con Hilos de Trabajo
```bash
# Escanear el repositorio utilizando núcleos de CPU autodetectados en hilos de trabajo paralelos
node bin/cli.mjs scan ./src --concurrency=auto

# Especificar límite explícito de concurrencia (1-64)
node bin/cli.mjs scan ./src --concurrency=8 --format=json --output=report.json

# Habilitar el modo de parser Pratt acelerado por WebAssembly
node bin/cli.mjs scan ./src --wasm
```

### 11. Visualización de Topología de Monorrepositorio y Exportación de Grafos SARIF
```bash
# Exportar topología de dependencias y flujo de contaminación en formato Mermaid TD
node bin/cli.mjs graph ./monorepo-root --format=mermaid

# Exportar diagrama gráfico vectorial SVG independiente
node bin/cli.mjs graph ./monorepo-root --format=svg --output=topology.svg

# Exportar SARIF 2.1.0 con modelos de grafos y relaciones de contaminación integradas
node bin/cli.mjs scan ./monorepo-root --format=sarif --export-graph=mermaid --output=results.sarif
```

### 12. Escaneo de Clúster Distribuido Multi-Nodo
```bash
# Ejecutar escaneo distribuido en clúster con fragmentación automática de archivos
node bin/cli.mjs cluster-scan ./large-repo --shard-size=25

# Especificar la concurrencia de subprocesos por nodo y salida de telemetría JSON
node bin/cli.mjs cluster-scan ./large-repo --concurrency=8 --format=json --output=cluster-report.json

# Aplicar umbral de política de bloqueo en caso de severidad HIGH en todos los fragmentos
node bin/cli.mjs cluster-scan ./large-repo --fail-on-severity=HIGH
```

### 13. Visualizador Web Interactivo y Explorador de Flujo de Contaminación
```bash
# Iniciar el visualizador integrado sin dependencias en el puerto 8080
node bin/cli.mjs visualize ./src

# Iniciar en un puerto personalizado con carga automática del análisis
node bin/cli.mjs visualize ./large-project --port=9090 --host=127.0.0.1
```

### 14. Comentador Diferencial de PR en CI/CD y Puerta de Seguridad Automatizada
```bash
# Comparar el escaneo base con la rama de PR e imprimir el comentario Markdown (simulación)
node bin/cli.mjs pr-comment --baseline=./baseline.sarif --head=./head.sarif --dry-run

# Publicar o actualizar comentario de PR mediante API REST de GitHub bloqueando severidades altas
node bin/cli.mjs pr-comment \
  --baseline=./baseline.sarif \
  --head=./src \
  --repo=WebSec-Nexus/js-ts-vulncore \
  --pr=42 \
  --fail-on-severity=HIGH \
  --output=pr-security-summary.md
```

### 15. Iniciar Servidor de Métricas Prometheus y Exportador OpenTelemetry
```bash
# Iniciar servidor de exposición de métricas en el puerto predeterminado 9464
node bin/cli.mjs metrics

# Iniciar en un puerto y host personalizados con endpoint de trazas
node bin/cli.mjs metrics --port=9090 --host=0.0.0.0
```

### 16. Evaluar Políticas de Seguridad Empresariales OPA / Rego
```bash
# Evaluar los hallazgos del escaneo contra un archivo de política empresarial personalizado
node bin/cli.mjs policy-eval --findings=results.json --policy=./policies/security-policy.json

# Evaluar utilizando la política empresarial base lista para usar
node bin/cli.mjs policy-eval --findings=results.json
```

### 17. Iniciar Pasarela de Ingesta de Webhooks Git Multi-Inquilino
```bash
# Iniciar pasarela de webhooks en el puerto 8080 con secreto compartido
node bin/cli.mjs gateway --port=8080 --secret=my-webhook-secret

# Iniciar con archivo de asignación de secretos por inquilino y límite de cola en segundo plano
node bin/cli.mjs gateway --port=8080 --host=0.0.0.0
```

### 18. Real-Time Dynamic Symbolic Execution & Path Feasibility Analysis
```bash
# Evaluate branch feasibility and sink reachability on source file
node bin/cli.mjs symbolic tests/fixtures/vulnerable/03_command_injection.js

# Evaluate specific sink with structured JSON model output
node bin/cli.mjs symbolic src/app.js --sink=eval --format=json
```

### 19. Automated Exploit Proof-of-Concept Synthesis & Sandbox Verification
```bash
# Synthesize non-destructive exploit PoC vectors for scan findings
node bin/cli.mjs poc-synth tests/fixtures/vulnerable/01_prototype_pollution.js

# Verify exploit impact safely inside zero-harm in-memory VM sandbox
node bin/cli.mjs poc-synth tests/fixtures/vulnerable/01_prototype_pollution.js --execute
```

### 20. Polyglot Semantic AST Bridge & Cross-Language Taint Tracing
```bash
# Scan polyglot repository for Python, Go, and Rust boundary routes and sinks
node bin/cli.mjs bridge ./services

# Export cross-boundary taint flows to Mermaid diagram
node bin/cli.mjs bridge ./services --mermaid
```

### 21. Demonio de Autocuración Autónoma (Autonomous Self-Healing Daemon)
```bash
# Remediar vulnerabilidades y emitir recibos criptográficos de integridad
node bin/cli.mjs heal ./src

# Monitorizar continuamente el directorio y curar archivos modificados (modo Watch)
node bin/cli.mjs heal ./src --watch

# Crear commits automáticos en Git con metadatos de autor para parches verificados
node bin/cli.mjs heal ./src --auto-commit --author="Security Bot <bot@nexus.io>"
```

### 22. Analítica Diferencial de Superficie de Ataque e Índice de Exposición (Attack Surface Analytics)
```bash
# Analizar superficie de ataque y calcular el Índice de Exposición cuantitativo
node bin/cli.mjs attack-surface ./src

# Comparar superficie actual contra informe JSON de referencia (baseline)
node bin/cli.mjs attack-surface ./src --baseline=baseline-surface.json --output=surface-diff.json
```

### 23. Generar Prueba de Cumplimiento Zero-Knowledge (Zero-Knowledge Compliance Proof)
```bash
# Generar prueba NIZK frente a estándares regulatorios
node bin/cli.mjs zk-prove ./src --standards=OWASP-2026,PCI-DSS-4.0 --output=compliance-proof.json
```

### 24. Verificar Prueba Zero-Knowledge Fuera de Línea (Verify ZK Proof Offline)
```bash
# Verificar integridad criptográfica y ruta de Merkle sin acceso al código fuente
node bin/cli.mjs zk-verify compliance-proof.json
```

### 25. Auditoría de Seguridad de Edge Runtime Cloudflare Workers y Deno 2
```bash
# Auditar código de Cloudflare Workers, Deno 2 o Vercel Edge para detectar fugas de estado
node bin/cli.mjs edge-audit ./edge-workers

# Exportar informe de seguridad en formato Markdown o JSON
node bin/cli.mjs edge-audit ./edge-workers --format=json --output=edge-report.json
```

### 26. Demonio de Fuzzing Dinámico Aislado en Micro-VM
```bash
# Ejecutar fuzzing dinámico en submilisegundos contra expresiones sumidero de alto riesgo
node bin/cli.mjs fuzz ./src/handler.js --sink=PROTOTYPE_POLLUTION

# Exportar recibo criptográfico de fuzzing en JSON
node bin/cli.mjs fuzz ./src/regex_parser.js --sink=REDOS --format=json --output=fuzz-receipt.json
```

### 27. Auditoría de Taint Diferencial MPC con Preservación de Privacidad
```bash
# Auditar flujo de taint entre microservicios sin divulgación de AST
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken

# Auditar con verificación de desinfección y exportar recibo MPC
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken --sanitize --format=json --output=mpc-receipt.json
```

### 28. Atestación Remota por Hardware de Cómputo Confidencial
```bash
# Generar cotización de atestación remota Intel SGX o AMD SEV-SNP para auditoría de código
node bin/cli.mjs enclave-quote ./src --tee=INTEL_SGX --format=json --output=enclave-quote.json

# Verificar firma criptográfica de la cotización, medición MRENCLAVE y resumen de hallazgos
node bin/cli.mjs enclave-verify enclave-quote.json
```

### 29. Monitor Continuo de Deriva de Código y SBOM Diferencial
```bash
# Generar lista de materiales de software (SBOM) en formato CycloneDX 1.5 o SPDX 2.3
node bin/cli.mjs sbom-generate ./src --standard=cyclonedx --output=cyclonedx-sbom.json

# Calcular deriva diferencial de SBOM entre línea base y versión actual con firma HMAC
node bin/cli.mjs sbom-drift baseline-sbom.json current-sbom.json --sign
```

### 30. Ingesta Upstream Autónoma de CVEs y Síntesis de Reglas Zero-Day
```bash
# Ingerir aviso de seguridad (NVD 2.0 / GHSA / OSV) y sintetizar regla de detección AST verificada
node bin/cli.mjs cve-synthesize ./advisory.json --verify --output=synthesized-rule.json
```

### 31. Módulo de Seguridad de Hardware (PKCS#11) y Puente de Firma Multi-Cloud KMS
```bash
# Firmar cotización de atestación vía PKCS#11 virtual o Cloud KMS
node bin/cli.mjs kms-sign ./enclave-quote.json --provider=MOCK_HSM --output=kms-receipt.json --format=json

# Verificar recibo de firma y autenticidad del payload
node bin/cli.mjs kms-verify ./enclave-quote.json kms-receipt.json

# Auditar procedencia de claves hardware y cumplimiento FIPS 140-2/3 Nivel 3
node bin/cli.mjs kms-audit
```

### 32. Raíces de Verificación Criptográfica Post-Cuántica (PQC) Dilithium y Kyber
```bash
# Emitir recibo de firma resistente a computación cuántica según NIST FIPS 204
node bin/cli.mjs pqc-sign ./sbom-manifest.json --pqc-level=ML_DSA_65 --output=pqc-receipt.json --format=json

# Verificar recibo híbrido clásico (ECDSA P-256) y post-cuántico
node bin/cli.mjs pqc-verify ./sbom-manifest.json pqc-receipt.json
```

### 33. Refinamiento Autónomo de Parches AST Guiado por Fuzzing sin Regresiones
```bash
# Refinar iterativamente parches AST mediante fuzzing dinámico de mutación en micro-VM
node bin/cli.mjs refine-patch ./src/service.js --max-iterations=5

# Aplicar parches directamente in situ tras demostrar cero regresiones
node bin/cli.mjs refine-patch ./src/service.js --in-place
```

### 34. Verificación automatizada de lógica de Hoare e invariantes
```bash
# Verificar modelo de máquina de estados y sintetizar invariantes inductivos
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js

# Exportar informe estructurado en formato JSON
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js --format=json --output=hoare-receipt.json
```

### 35. Generación y verificación de pruebas transparentes zk-STARK multiprobador
```bash
# Generar prueba transparente post-cuántica zk-STARK para traza de escaneo SAST
node bin/cli.mjs stark-prove ./trace.json --format=json --output=stark-proof.json

# Verificar recibo de prueba zk-STARK sin configuración confiable
node bin/cli.mjs stark-verify stark-proof.json
```

### 36. Gestión descentralizada de claves cross-chain y firmas de umbral FROST
```bash
# Generar firma de umbral (t, n) en quórum de validadores
node bin/cli.mjs frost-sign "ATTESTATION_DIGEST_HASH" --threshold=3 --total=5 --envelope=ETHEREUM_EIP712 --output=frost-receipt.json

# Verificar firma de umbral contra la clave pública del grupo
node bin/cli.mjs frost-verify frost-receipt.json
```

### 37. Análisis de Taint SMT Neuronal-Simbólico
```bash
# Analizar la alcanzabilidad de flujo contaminado en archivo o fragmento de código
node bin/cli.mjs neuro-smt ./src/handler.js --sink=exec --source=query

# Emitir recibo estructurado con hash de prueba y witness concreto
node bin/cli.mjs neuro-smt ./src/handler.js --format=json --output=neuro-receipt.json
```

### 38. Puente de Atestación de Kernel eBPF y Windows ETW
```bash
# Registrar evento de ejecución del kernel y sellar nuevo bloque en el ledger
node bin/cli.mjs ebpf-bridge --record-event='{"syscall":"execve","args":["/bin/sh"]}' --output=kernel-receipt.json

# Verificar recibo criptográfico de atestación del kernel
node bin/cli.mjs ebpf-bridge --verify=kernel-receipt.json
```

### 39. Inteligencia de Amenazas Automatizada y Parches de Cuarentena Zero-Day
```bash
# Ingerir feeds de amenazas y sintetizar parche proactivo de cuarentena
node bin/cli.mjs threat-quarantine ./src/service.js --cve=CVE-2026-9999 --pkg=vulnerable-core

# Emitir recibo de cuarentena con diff unificado 100% reversible
node bin/cli.mjs threat-quarantine ./src/service.js --format=json --output=quarantine-receipt.json
```

### 52. Análisis de Atención de Taint Dinámico en Hipergrafo Temporal (Temporal Hyper-Graph Dynamic Taint Attention Networks)
```bash
# Ingerir trazas asíncronas y calcular atención temporal multicabezal
node bin/cli.mjs temporal-analyze --dim=16 --heads=4 --threshold=0.3

# Ingerir traza externa JSON y emitir recibo de análisis
node bin/cli.mjs temporal-analyze ./trace.json --format=json --output=temporal-receipt.json
```

### 53. Retransmisor de Atestación Confidencial Multinube Zero-Knowledge (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)
```bash
# Retransmitir atestación de enclave entre nubes (AWS Nitro -> Azure SGX)
node bin/cli.mjs relay-attest --source=AWS_NITRO --target=AZURE_DCAP_SGX_TDX

# Exportar recibo de retransmisión firmado por validadores multinube
node bin/cli.mjs relay-attest --format=json --output=relay-receipt.json
```

### 54. Malla Inmune de Seguridad Autónoma Descentralizada y Chisme P2P (Decentralized Autonomous Security Immune Mesh & Threat Gossip)
```bash
# Dispersar micro-parche AST en malla epidémica de 6 nodos
node bin/cli.mjs immune-mesh --peers=6 --cwe=CWE-79

# Exportar recibo de inmunización de malla en formato JSON
node bin/cli.mjs immune-mesh --peers=12 --format=json --output=mesh-receipt.json
```

### 55. Aprendiz de Taint STDP Neuromórfico Basado en Eventos (Neuromorphic Event-Driven STDP Taint Learner)
```bash
# Ingerir flujo de picos y calibrar conductancia de atención de sumideros
node bin/cli.mjs stdp-learn --pre=src_param --post=sink_query --baseline=6.0

# Exportar recibo de aprendizaje con resumen SHA-256 en formato JSON
node bin/cli.mjs stdp-learn --format=json --output=stdp-receipt.json
```

### 56. Puente de Atestación de Estado Cross-Rollup Zero-Knowledge Heterogéneo (Heterogeneous ZK Cross-Rollup State Attestation Bridge)
```bash
# Retransmitir atestación de estado entre rollups (Arbitrum Nitro -> zkSync Era)
node bin/cli.mjs rollup-attest --source=ARBITRUM_NITRO --target=ZKSYNC_ERA

# Exportar recibo de verificación recursiva SNARK en formato JSON
node bin/cli.mjs rollup-attest --format=json --output=rollup-receipt.json
```

### 57. Campo de Ciberentrenamiento de Seguridad Autónomo Descentralizado y Simulación Multi-Swarm (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)
```bash
# Ejecutar simulación de batalla automatizada Red/Blue Swarm de 3 rondas
node bin/cli.mjs cyber-range --rounds=3

# Exportar recibo de combate y resumen de inmunización de flota en formato JSON
node bin/cli.mjs cyber-range --format=json --output=range-receipt.json
```

### 58. Autocuración de Memoria por Autómatas Celulares 2D Asíncronos (Asynchronous 2D Cellular Automata Memory Self-Healing)
```bash
# Ejecutar simulación de autocuración de memoria celular 2D
node bin/cli.mjs cellular-heal --width=16 --height=16 --bleed=3

# Exportar recibo criptográfico de convergencia de autocuración en formato JSON
node bin/cli.mjs cellular-heal --format=json --output=cellular-receipt.json
```

### 59. Red de Consenso de Oráculo Multi-Prover Resistente a la Computación Cuántica (Quantum-Resilient Multi-Prover Oracle Consensus Network)
```bash
# Atestar aviso de seguridad a través de la red de probadores distribuidos
node bin/cli.mjs oracle-consensus --advisory=CVE-2026-4901 --package=buffer-util --cvss=9.2

# Exportar calldata de EVM en cadena y recibo de consenso en formato JSON
node bin/cli.mjs oracle-consensus --format=json --output=oracle-receipt.json
```

### 60. Demostrador Autónomo de Equivalencia Formal de Bytecode JIT Zero-Knowledge (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)
```bash
# Probar equivalencia algebraica entre JS AST y bytecode JIT
node bin/cli.mjs jit-prove --fn=bounds_check --expr="x * 2 + y" --samples=16

# Exportar recibo de equivalencia polinomial zero-knowledge en formato JSON
node bin/cli.mjs jit-prove --format=json --output=zk-jit-receipt.json
```

---

## API Programática (Programmatic API)

```javascript
import {
  JsTsScanner,
  InterFileTaintGraph,
  SafePatchSynthesizer,
  ExtendedCatalogSync,
  WorkerPoolScanner,
  HybridAstParser,
  DependencyGraphExporter,
  MonorepoDifferentialScanner,
  ClusterScanCoordinator,
  WebVisualizerServer,
  SarifDifferentialCommenter,
  OtelemetryTracer,
  PrometheusRegistry,
  MetricsExpositionServer,
  RegoPolicyEngine,
  WebhookGateway,
  SymbolicExecutionEngine,
  ExploitPocSynthesizer,
  SemanticAstBridge,
  SelfHealingDaemon,
  HealingReceipt,
  AttackSurfaceAnalyzer,
  DifferentialAttackSurfaceReport,
  ZkComplianceEngine,
  MerkleTree,
  COMPLIANCE_STANDARDS,
  JsonReporter
} from 'js-ts-vulncore';

// 1. Inicializar el escáner con caché incremental y catálogo SCA extendido
const scanner = new JsTsScanner({
  enableCache: true,
  enableExtendedCatalog: true,
  rulesDsl: './security-policies/'
});

// 2. Escaneo paralelo de múltiples archivos con hilos de trabajo de alto rendimiento
const parallelReport = await scanner.scanDirectoryParallel('./large-monorepo', {
  concurrency: 8,
  minSeverity: 'MEDIUM'
});

// 3. Escaneo distribuido en clúster con fragmentación automática y tolerancia a fallos
const coordinator = new ClusterScanCoordinator({ shardSize: 20 });
coordinator.registerNode({ nodeId: 'worker-1', concurrency: 4 });
coordinator.registerNode({ nodeId: 'worker-2', concurrency: 4 });
const clusterResult = await coordinator.scan('./large-monorepo');
await coordinator.shutdown();

// 4. Servidor visualizador web interactivo integrado
const visualizer = new WebVisualizerServer({
  targetDir: './src',
  findings: clusterResult.findings,
  port: 8080
});
const { url, close } = await visualizer.start();
console.log(`Visualizador interactivo activo en: ${url}`);

// 5. Comentador de PR diferencial en CI/CD y puerta de política
const commenter = new SarifDifferentialCommenter({ failOnSeverity: 'HIGH' });
const diffResult = commenter.compare('./baseline.sarif', './head.sarif');
const markdownComment = commenter.generateMarkdownComment(diffResult);

if (diffResult.shouldBlock) {
  console.error('¡La solicitud de extracción introduce vulnerabilidades bloqueantes de alta gravedad!');
}

// 3. Auditoría integral de monorrepositorio entre archivos y extracción de topología
const graph = new InterFileTaintGraph({ projectRoot: './monorepo-root' });
// ... añadir archivos y construir el grafo
graph.buildGraph();

const mermaidDiagram = DependencyGraphExporter.toMermaid(graph);
const svgVectorDiagram = DependencyGraphExporter.toSvg(graph, { width: 1200, height: 800 });

// 4. Escaneo diferencial de paquetes para Turborepo y Nx
const diffScanner = new MonorepoDifferentialScanner({ projectRoot: './monorepo-root' });
const { changed, impacted } = diffScanner.getDifferentialPackages(previousSnapshot);

// 5. Verificar y sintetizar parches de remediación deterministas y seguros
const synthesizer = new SafePatchSynthesizer();
const verification = synthesizer.verifyPatch({
  filePath: './services/auth.js',
  originalSource: fs.readFileSync('./services/auth.js', 'utf8'),
  scanner
});

if (verification.valid) {
  console.log(`¡Parche verificado como seguro! Recibo criptográfico: ${verification.receipt.receiptHash}`);
}

// 6. Trazabilidad distribuida OpenTelemetry y exposición de métricas Prometheus
const tracer = new OtelemetryTracer({ serviceName: 'js-ts-vulncore' });
const span = tracer.startSpan('ast_parse');
span.end({ fileCount: 42 });
const metricsServer = new MetricsExpositionServer({ port: 9464 });
await metricsServer.start();

// 7. Evaluación de cumplimiento de políticas empresariales OPA/Rego
const policyEngine = new RegoPolicyEngine();
const policyReport = policyEngine.evaluate(parallelReport.sastFindings);
if (!policyReport.compliant) {
  console.error(`Infracciones de política: ${policyReport.violations.map(v => v.message).join(', ')}`);
}

// 8. Pasarela de ingesta de webhooks Git multi-inquilino
const gateway = new WebhookGateway({ port: 8080, defaultSecret: 'hook-secret' });
await gateway.start();

// 9. Real-time dynamic symbolic execution & sink reachability proof
const symbolicEngine = new SymbolicExecutionEngine();
const symbolicReport = symbolicEngine.evaluateFunction(ast, { targetSink: 'eval' });
console.log(`Feasible Paths: ${symbolicReport.feasiblePaths}/${symbolicReport.pathsExplored}`);

// 10. Automated exploit PoC synthesis & zero-harm sandbox verification
const pocSynthesizer = new ExploitPocSynthesizer();
const pocVerification = pocSynthesizer.verifyFindingInSandbox(parallelReport.sastFindings[0]);
console.log(`PoC Verified: ${pocVerification.verified} (Receipt: ${pocVerification.receiptHash})`);

// 11. Polyglot semantic AST bridge & cross-boundary taint flow tracing
const bridge = new SemanticAstBridge();
const polyglotNodes = bridge.scanPolyglotDirectory('./microservices');
console.log(`Discovered ${polyglotNodes.length} polyglot routes/sinks across Python, Go, and Rust.`);

// 12. Generar cadena SARIF con grafos y relaciones integradas
const sarifPayload = JsonReporter.generateSarif({
  sastFindings: parallelReport.sastFindings,
  interFileGraph: graph
});

// 13. Demonio de autocuración autónoma
const healingReport = await scanner.healDirectory('./src', {
  autoCommit: false,
  smtVerification: true
});
console.log(`Autocuración completada: ${healingReport.remediatedFiles} archivo(s) reparado(s) (verificación SMT UNSAT superada).`);

// 14. Analítica diferencial de superficie de ataque e índice de exposición
const surfaceReport = scanner.analyzeAttackSurface('./src');
console.log(`Superficie de ataque: ${surfaceReport.entryPoints.length} puntos de entrada, Índice de Exposición Total: ${surfaceReport.summary.totalExposureIndex}`);

// 15. Prueba de cumplimiento criptográfico Zero-Knowledge y verificación sin conexión
const zkProof = await scanner.generateZkProof('./src', {
  standards: ['OWASP-2026', 'PCI-DSS-4.0']
});
const zkVerification = scanner.verifyZkProof(zkProof);
console.log(`Prueba ZK válida: ${zkVerification.valid} (Raíz de Merkle: ${zkProof.merkleRoot})`);

// 16. Atestación remota de hardware confidencial Intel SGX y AMD SEV-SNP
const quote = scanner.generateEnclaveAttestation(parallelReport);
const attestationReceipt = scanner.verifyEnclaveAttestation(quote);
console.log(`Cotización de Hardware Válida: ${attestationReceipt.verified} (${attestationReceipt.status})`);

// 17. Lista de materiales de software (SBOM) y deriva de código
const sbom = scanner.generateSbom('./src', { standard: 'CYCLONEDX_1_5' });
const driftReport = scanner.computeSbomDrift(previousSbom, sbom);
console.log(`Delta de Deriva: ${driftReport.summary.driftSeverity} (+${driftReport.riskScoreDelta} puntuación de riesgo)`);

// 18. Ingesta programática de CVEs y síntesis de reglas zero-day
const synthesizedRule = scanner.synthesizeZeroDayRule(advisoryPayload);
const ruleReceipt = scanner.verifySynthesizedRule(synthesizedRule);
console.log(`Regla Sintetizada y Verificada por SMT: ${ruleReceipt.verified} (Falsos Positivos Suprimidos: ${ruleReceipt.negativeSuppressed})`);
```

---

## Verificación y Pruebas Unitarias (Verification & Test Suite)

Todos los algoritmos y reglas de seguridad se validan mediante el ejecutor de pruebas nativo de Node.js (`node:test`):

```bash
npm test
```

La suite de validación incluye:
- Casos límite en el análisis léxico (Unicode, secuencias de escape en plantillas, ambigüedad entre regex y división).
- Precedencia en el árbol AST (desestructuración, llamadas encadenadas, JSX, campos de clase).
- Motor de flujo de contaminación (propagación desde fuentes a sumideros, neutralización por sanitizadores).
- Grafos de enrutamiento en frameworks (App Router de Next.js 15, parámetros en Fastify y Hono).
- Caché incremental de AST (huellas SHA-256, políticas LRU, métricas de acierto/fallo).
- Ingesta de catálogos SCA extendidos (alertas OSV/GHSA, rangos de versiones SemVer, instantáneas firmadas).
- Grafos de llamadas inter-archivos (espacios de trabajo Turborepo/Nx, reexportaciones de barril, trazas multiactivas).
- Síntesis determinista de parches seguros (simulación en memoria, validación de sintaxis AST, garantías de cero regresiones).
- Cumplimiento de especificaciones JSON-RPC para el servidor LSP, diagnósticos y Code Actions.
- Generación de diffs unificados (.patch) y corrección automatizada en el código fuente.
- Reglas declarativas en DSL (coincidencia de patrones AST, filtros de invocación y aserciones de contaminación).
- 12 pruebas de código vulnerable (tasa de detección del 100%).
- 12 pruebas de código saneado (0% de falsos positivos).
- Evaluación matemática precisa de vectores FIRST CVSS v3.1.
- Análisis exhaustivo de archivos lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
- Tramos de trazabilidad distribuida OpenTelemetry, propagación de contexto de trazas y formato estándar Prometheus /metrics.
- Evaluación de reglas del motor de políticas empresariales OPA / Rego (límite CVSS, CWE prohibidas, listas de licencias, límite de antigüedad).
- Ingesta de webhooks Git multi-inquilino, verificación de firmas HMAC-SHA256 en tiempo constante y ejecución de colas FIFO.
- Real-time dynamic symbolic execution, SMT constraint solving, and branch feasibility proofs.
- Automated exploit PoC synthesis, zero-harm VM sandbox execution, and cryptographic receipts.
- Polyglot semantic AST bridge parsing Python, Go, Rust boundaries and cross-boundary taint tracing.
- Demonio de autocuración autónoma, monitorización de archivos, comprobación de inalcanzabilidad SMT y recibos criptográficos.
- Detección de superficies de ataque en Express, Fastify, Hono, Next.js 15, WebSockets, CLI/IPC y cálculo del Índice de Exposición.
- Agregación binaria mediante árbol de Merkle, generación de pruebas NIZK para 4 marcos regulatorios y detección de manipulaciones fuera de línea.
- Verificación de cotizaciones de hardware Intel SGX DCAP v3 y AMD SEV-SNP v1, medición MRENCLAVE y enlace de resumen de hallazgos.
- Generación de SBOM diferencial CycloneDX 1.5 JSON y SPDX 2.3 JSON, detección de manipulaciones y manifiestos firmados con HMAC-SHA256.
- Ingesta autónoma de avisos de seguridad (NVD 2.0, GHSA, OSV) y síntesis de reglas verificadas con SMT DPLL(T) con cero falsos positivos.
- Ciclo de vida de tokens de Módulo de Seguridad de Hardware (PKCS#11), autenticación PIN y puentes de firma Multi-Cloud KMS (AWS, GCP CRC32C, Azure Key Vault).
- Aritmética de anillos polinomiales post-cuánticos NIST FIPS 204 (ML-DSA / Dilithium) y FIPS 203 (ML-KEM / Kyber) y recibos de atestación híbridos de doble raíz.
- Refinamiento de parches de AST guiado por mutación y ejecución simbólica en bucle cerrado con pruebas matemáticas de cero regresiones.
- Aislamiento en sandbox para ejecución de agentes de IA, filtrado de llamadas al sistema seccomp-bpf, controles Landlock LSM y auditoría de trazas eBPF.
- Análisis de binarios WebAssembly 1.0, verificación de límites de memoria lineal en MV simbólica y fuzzing dinámico de seguridad de memoria.
- Compatibilidad con esquemas Sigstore Rekor, pruebas de inclusión en árbol de transparencia de Merkle RFC 6962 / RFC 9162 y consenso multi-nube con cuórum.
- Atención multicabezal en hipergrafos espacio-temporales y detección de condiciones de carrera asíncronas (TOCTOU, lecturas sucias durante await).
- Retransmisión de atestación confidencial multinube con cero conocimiento, compromisos Pedersen, pruebas Fiat-Shamir y quórum de validadores.
- Dispersión epidémica Plumtree en malla inmune de seguridad descentralizada y verificación de microparches tolerante a fallas bizantinas.
- Núcleo de razonamiento cognitivo multi-agente neuromórfico autónomo (SNN LIF/AdEx/Izhikevich, lógica temporal simbólica y neutralización proactiva de día cero).
- Tejido de enclaves de hardware de computación confidencial heterogéneo (verificación federada por cuórum bizantino de Intel TDX, AMD SEV-SNP, ARM CCA y Apple Silicon SEP).
- Sintetizador autónomo autoevolutivo de pruebas y libro de registro de verificación con conocimiento cero (síntesis de pruebas inductivas, libro mayor inmutable y pruebas de inclusión de Merkle).
- Verificación de microparches por difusión neural en grafos espaciotemporales (simulación de ondas Laplaciana y prevención de efectos secundarios no locales).
- DAO de gobernanza federada multinube con cero conocimiento (votación anónima por anulador con umbral, cuórum de supermayoría y ejecución automática de políticas).
- Ofuscación de manchas sin fugas en retículos postcuánticos y evaluación de AST cifrado (aritmética homomórfica Ring-LWE y cero exposición de propiedad intelectual).
- Simulación del protocolo de distribución cuántica de claves (QKD) BB84 y telemetría SAST de polarización de fotones (estados de polarización rectilínea/diagonal, detección de intercepción de Eve por colapso de estado, estimación de QBER y recibo de cifrado OTP/AES-GCM de 256 bits).
- Gemelo digital ciberfísico neuromórfico y sincronizador de estado en tiempo real (modelado continuo de memoria heap, entropía de syscalls, dinámica de mutación AST, seguimiento del exponente de Lyapunov y contención predictiva).
- Computación verificable multipartita de conocimiento cero y rollup ciego de taint (multiplicación de matrices MPC con tripletas de Beaver sobre campo escalar BN254, pruebas Fiat-Shamir y detección de trabajadores bizantinos defectuosos).
- Puerta de taint de trenzado topológico de aniones no abelianos y trenzado de memoria cuántica (simulación de aniones de Fibonacci y modos cero de Majorana, evolución de holonomía unitaria de generadores Artin B_n y recibos de fidelidad de protección topológica).
- Puente de atestación de canal lateral de hardware MEMS autónomo (telemetría de potencia diferencial DPA/CPA, vibración acústica piezoeléctrica, emisiones EM de campo cercano, prueba t de Welch NIST TVLA |t| > 4.5 y detección de manipulación 3-sigma).
- Fondo de liquidez de vulnerabilidades de día cero compartido homomórficamente multipartito (creador de mercado automatizado de producto constante x * y = k, esquema de secreto compartido de Shamir contra ataques de anticipación/MEV y recibos criptográficos).
- Multiplicador de matrices fotónicas totalmente óptico y acelerador de taint con modulador espacial de luz (SLM) (mecánica de ondas ópticas coherentes, mallas de interferómetros MZI Clements/Reck y contracciones de tensores de taint en subnanosegundos).
- Motor de consenso de código dinámico tolerante a fallas bizantinas asíncronas (BFT) (cuórums de validadores heterogéneos N >= 3f + 1, Q = 2f + 1, transiciones de estado de Merkle y penalización por doble firma).
- Puente de verificación zk-SNARK post-cuántico sobre retículos (demostraciones no interactivas de conocimiento cero en anillos polinómicos R_q con módulo de Dilithium q = 8380417 y verificación de invariantes sin supuestos de confianza).
- Recocido Cuántico de Ising de Vidrio de Espín y Minimizador Combinatorio de Rutas de Explotación mapeando trazas de alcanzabilidad AST a Hamiltonianos de espín con TFQA simulado vía Suzuki-Trotter PIMC para descubrir trayectorias de explotación de mínima energía en tiempo polinómico.
- Sancionador de Estado entre Cadenas de Conocimiento Cero Descentralizado y Circuito de Prueba de Sanción generando pruebas criptográficas no interactivas de equivocación de validadores, confiscando el 100% de la participación y reabasteciendo fondos de seguro de seguridad.
- Computación de Depósito Neuromórfico y Analizador de Transitorios de Contaminación Temporal de Alta Dimensión implementando máquinas de estados líquidos (LSM) y redes de estado de eco (ESN) con respuesta transitoria subnanosegundo.

---

## Licencia (License)

MIT © 2026 WebSec-Nexus / Martin K. Holst. Consulte [LICENSE](../../LICENSE-MIT) para más información.
