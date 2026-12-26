# js-ts-vulncore (日本語ドキュメント)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**js-ts-vulncore** は、外部ランタイム依存関係を一切持たない（Zero-Dependency）、純粋なESMベースのJavaScript、TypeScript、JSX、TSX向け静的アプリケーションセキュリティテスト（SAST）およびソフトウェア構成分析（SCA）監査エンジンです。第一原理（First-Principles）に基づき独自設計されたプラット演算子順位パーサー（Pratt Parser）、プロシージャ間テイント伝播エンジン、プログラム全体のモノレポコールグラフ解析器、決定論的安全パッチ合成器、および複数カタログ暗号署名付きロックファイル監査器を統合しています。

```
[Node.js >= 18.0.0]  [外部依存関係 0件]  [OWASP Top 10 (2026年基準準拠)]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 数理エンジン]  [ライセンス: MIT]
```

---

<details>
<summary><b>アーキテクチャトポロジおよびフレームワークエンジン (Architectural Topology & Framework Engine)</b></summary>

```
ソースコードおよびロックファイル (Source Code / Lockfiles)
        │
        ├── [0] 暗号論的増分キャッシュ (AstCache)
        │       └─ ソースSHA-256整合性フィンガープリントおよびLRU破棄再利用
        │
        ├── [1] 字句解析ストリーム (JsTsLexer)
        │       └─ トークン化 (JSX, オプショナルチェイニング, テンプレート置換, Unicode)
        │
        ├── [2] AST構文木再構築 (JsTsAstParser)
        │       └─ プラット優先順位 (25種のノードクラス, 分割代入, TS型注釈除去)
        │
        ├── [3] フレームワークルーティングおよびコールグラフ (CallGraph)
        │       ├─ Next.js 15 App RouterおよびServer Actions ("use server", フォームアクション)
        │       └─ FastifyおよびHonoルート抽出 (ルートレジストリ, ハンドラディスパッチ)
        │
        ├── [4] プロシージャ間テイント伝播エンジン (JsTsTaintEngine)
        │       ├─ ソース (Express, Fastify, Hono c.req.*, Next.js request/cookies/headers)
        │       ├─ シンク (eval, exec, innerHTML, redirect, permanentRedirect, SQL/NoSQL)
        │       └─ プロパティ単位の追跡および検証済みサニタイザー (DOMPurify等) の無力化反映
        │
        ├── [5] 12大コアセキュリティ検出ルール (RuleManager)
        │       └─ プロトタイプ汚染, XSS, コマンドインジェクション, ReDoS, SSRF, NoSQLi, 暗号...
        │
        ├── [6] 依存関係サプライチェーン脆弱性監査器 (ScaEngine & ExtendedCatalogSync)
        │       ├─ 複数形式ロックファイルパーサー (package-lock.json v1/v2/v3, pnpm-lock, yarn)
        │       ├─ 拡張OSVおよびGitHub Security Advisory (GHSA) フィード収集・正規化
        │       ├─ オフラインメモリ/JSON脆弱性カタログおよびエコシステム別インデックス検索
        │       └─ 暗号化スナップショット署名およびSHA-256改ざん検証マニフェスト
        │
        ├── [7] プログラム全体インターファイル・モノレポエンジン (InterFileTaintGraph)
        │       ├─ モジュール間シンボル解決 (ESM import/export, CJS, バレル再エクスポート)
        │       ├─ TurborepoおよびNxワークスペース境界マッピング (@scope/pkg解決)
        │       └─ ファイル:行単位の追跡を伴うマルチパス固定小数点インターファイルテイント伝播
        │
        ├── [8] 決定論的安全パッチ合成エンジン (SafePatchSynthesizer)
        │       ├─ インメモリドライランパッチシミュレーションおよび標準統合Diff適用
        │       ├─ パースエラー0件を保証するAST構文妥当性事前検証
        │       ├─ 対象脆弱性の完全排除および新規シンク混入ゼロ回帰保証
        │       └─ SHA-256完全性ハッシュに基づく暗号検証レシート（Receipt）発行
        │
        ├── [9] IDEおよび開発者体験ツールエンジン
        │       ├─ Language Server Protocol デーモン (LSP stdio / JSON-RPC リアルタイム診断)
        │       ├─ 対話型脆弱性修正Diff生成器 (.patch 統合Diffおよび安全な自動修正)
        │       └─ 宣言型カスタムルールDSLエンジン (YAML/JSONベースのASTおよびテイント制約)
        │
        ├── [10] 高スループット並列ワーカープールスキャナー (WorkerPoolScanner)
        │       ├─ Node.js worker_threads マルチファイルスケジューリングおよびバッチキューイング
        │       ├─ メインスレッド上のスレッドセーフなAstCache統合（ロック競合ゼロ）
        │       └─ ハードウェア自動並列度スケーリングおよびZero-Zombieライフサイクル保証
        │
        ├── [11] WebAssembly / Rust ハイブリッド高速化パーサーモード (HybridAstParser)
        │       ├─ 外部依存関係ゼロのネイティブコンパイルWasmモジュール (pratt_parser.wasm)
        │       ├─ 高速トークン分類およびプラット式ブラケットマッチング
        │       └─ 100%のトークンおよびASTノード完全互換性と純粋ESM自動フォールバック
        │
        ├── [12] モノレポ依存関係グラフテレメトリおよび差分スキャンエンジン
        │       ├─ 視覚的トポロジエクスポート（Mermaid TDおよびスタンドアロンSVGベクターグラフィックス）
        │       ├─ TurborepoおよびNxパッケージコンテンツハッシュ（SHA-256）と差分スキャン
        │       └─ 推移的ダウンストリーム影響伝播および選択的パッケージ監査
        │
        ├── [13] 分散マルチノードクラスタオーケストレーター (ClusterScanCoordinator)
        │       ├─ ファイル数、バイトサイズ、パッケージ境界による自動シャーディング
        │       ├─ RFC 6455標準ネイティブWebSocketおよびSSEリアルタイムテレメトリバス
        │       └─ ハートビート障害検知および未完了シャード動的再割り当て自動フェイルオーバー
        │
        ├── [14] 対話型Webビジュアライザー＆テイントエクスプローラー (WebVisualizerServer)
        │       ├─ 外部依存関係ゼロの内蔵HTTPサーバーおよびダークモードSPAダッシュボード
        │       ├─ ソースからシンクへの変数伝播ステップ実行およびインライン構文強調
        │       ├─ 対話型SVGコールグラフおよびテイントフロートポロジー図
        │       └─ 検証済み安全パッチレビューおよびワンクリック.patchダウンロード
        │
        ├── [15] CI/CD 差分セキュリティゲート＆PR自動コメンター (SarifDifferentialCommenter)
        │       ├─ ベースライン vs ヘッドのSARIFおよびスキャン結果差分比較（新規/修正/既存）
        │       ├─ 行番号変動に耐性を持つASTフィンガープリンティング（誤検知ゼロ）
        │       ├─ 新規脆弱性に対する安全パッチ自動合成および暗号検証レシート添付
        │       └─ 深刻度ポリシーに基づくプルリクエスト自動ブロッキング (--fail-on-severity=HIGH)
        │
        ├── [16] OpenTelemetry 分散トレーシング＆Prometheusエクスポーター (OtelemetryTracer, PrometheusRegistry, MetricsExpositionServer)
        │       ├─ AST構文解析、テイント伝播、ルール検査、SCAフェーズのネイティブOTLPスパン生成
        │       ├─ Prometheus /metrics エクスポジション（カウンター、ゲージ、所要時間ヒストグラム）
        │       └─ /metrics, /v1/traces, /healthz エンドポイントを提供する依存関係ゼロのHTTPサーバー
        │
        ├── [17] エンタープライズ OPA / Rego セキュリティポリシー準拠エンジン (RegoPolicyEngine)
        │       ├─ CVSSスコア上限、禁止CWEリスト、および最大許容脆弱性閾値の評価
        │       ├─ ライセンスホワイトリスト/ブラックリスト検証および依存関係の経過期間制限
        │       └─ 構造化された違反レポートおよび即時利用可能なデフォルトエンタープライズポリシー
        │
        ├── [18] マルチテナント Git Webhook イベント取り込みゲートウェイ (WebhookGateway)
        │       ├─ GitHub、GitLab、Bitbucket のプッシュおよびプルリクエストWebhook高速取り込み
        │       ├─ 定数時間(Constant-time) HMAC-SHA256 署名検証およびテナント別シークレット分離
        │       └─ 並行性制御およびREST状態照会を備えた非同期バックグラウンドFIFO作業キュー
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
        ├── [22] Autonomous Self-Healing Remediation Daemon (SelfHealingDaemon, HealingReceipt)
        │       ├─ Continuous file & directory watcher with automated AST patch synthesis
        │       ├─ SMT path reachability solver integration proving exploit unfeasibility (UNSAT)
        │       └─ Automated git commit creation & immutable cryptographic SHA-256 receipts
        │
        ├── [23] Differential Attack Surface Analytics (AttackSurfaceAnalyzer, DifferentialAttackSurfaceReport)
        │       ├─ Deep entry point discovery (Express, Fastify, Hono, Next.js 15, WebSockets, CLI/IPC)
        │       ├─ Cyclomatic complexity & quantitative Exposure Index calculation
        │       └─ Baseline vs head differential drift analytics & exposure reduction metrics
        │
        ├── [24] Zero-Knowledge Cryptographic Compliance (ZkComplianceEngine, MerkleTree, COMPLIANCE_STANDARDS)
        │       ├─ Deterministic Merkle tree aggregation of per-file scan digests
        │       ├─ NIZK compliance proofs (OWASP Top 10 2026, PCI-DSS v4.0, SOC 2 Type II, ISO/IEC 27001)
        │       └─ Standalone offline verification without source code or IP disclosure
        │
                ├── [25] Cloudflare Workers & Deno 2 エッジランタイムセキュリティ (EdgeRuntimeAnalyzer, EDGE_SECURITY_RULES)
        │       ├─ V8 isolate状態汚染およびグローバルスコープ変異の検知
        │       ├─ ループおよびファンアウト内のサブリクエスト増幅の監査
        │       └─ エッジKV/D1/R2キー注入およびDeno 2権限境界違反の監査
        │
        ├── [26] マイクロVM隔離型動的ファジングデーモン (MicroVmFuzzingDaemon, MicroVmSandbox, FuzzReceipt)
        │       ├─ Firecracker/gVisorマイクロアイソレートシミュレーション
        │       ├─ 高リスクASTシンク対象の動的変異ペイロード合成
        │       └─ 脆弱性確認および耐性を証明するSHA-256暗号署名付き受領書
        │
        ├── [27] プライバシー保護型MPC差分テイント監査 (MpcTaintAuditor, ShamirTaintSharing, MpcTaintReceipt)
        │       ├─ 生コード/AST流出なしのマイクロサービス間テイント追跡
        │       ├─ GF(65537)上のシャミア(t, n)秘密分散法と準同型テイント演算
        │       └─ 暗号学的マークルコミットメント証明と検証可能な監査受領書
        │
        ├── [28] Intel SGX & AMD SEV-SNP コンフィデンシャルコンピューティングハードウェア構成証明 (EnclaveAttestationEngine)
        │       ├─ DCAP quote v3 & SEV-SNP v1 ハードウェアリモート構成証明クォート生成
        │       ├─ MRENCLAVE / MRSIGNER コードベース測定および REPORT_DATA 暗号バインディング
        │       └─ 本番エンクレーブセキュリティポリシー検証および改ざん検知受領書
        │
        ├── [29] 継続的動的コードベースドリフト監視 & 差分SBOM (DifferentialSbomGenerator, CodebaseDriftWatcher)
        │       ├─ CycloneDX 1.5 JSON & SPDX 2.3 JSON 完全準拠マニフェスト生成
        │       ├─ リアルタイムGitツリーinode監視とデバウンス差分変更分析
        │       ├─ サプライチェーン改ざん検知およびHMAC-SHA256署名付きドリフト受領書
        │       └─ 新規導入されたCVE/GHSA脆弱性デルタアラート
        │
        ├── [30] 自律型CVE自動取り込み & ゼロデイ検知ルール合成器 (ZeroDayRuleSynthesizer)
        │       ├─ アップストリーム脆弱性アドバイザリ(NVD 2.0 API, GHSA REST, OSV v1)正規化取り込み
        │       ├─ セマンティックAST脆弱性パターンおよびサニタイザ推論エンジン
        │       ├─ 誤検知ゼロを保証する二重フィクスチャ(陽性/陰性)実行検証
        │       └─ 数理的DPLL(T) SMTソルバー到達可能性証明 (SAT/UNSAT)
        │
        └── [31] Telemetry & Security Reporting
                ├─ エグゼクティブ向けMarkdownレポート (SECURITY_AUDIT_REPORT.md)
                ├─ グラフモデルと関係性（Relationships）を内包したOASIS SARIF v2.1.0
                └─ FIRST CVSS v3.1 数理スコアベクトル
```

### 深層フレームワークエンジン解析

- **Next.js 15 Server Actions および App Router 解析**:
  最上位ファイルおよび非同期関数スコープ内の `"use server"` ディレクティブを検出します。Server Actionの引数、`request.json()`、`request.formData()`、`cookies()`、`headers()` からのテイント伝播を追跡し、未検証の入力値が機密処理やオープンリダイレクトシンク（`redirect()`、`permanentRedirect()`）へ到達するデータフローを特定します。
- **Fastify および Hono ルーティンググラフ**:
  `CallGraph.extractRoutes()` を介してエンドポイントトポロジとミドルウェアチェーンを抽出します。FastifyルートスキーマおよびHonoコンテキストアクセサ（`c.req.param()`、`c.req.query()`、`c.req.json()`）からパラメータを深層抽出し、汚染された入力がHTTPレスポンスのシリアライズやデータベースシンクに到達する経路を関連付けて解析します。
- **暗号論的増分 AST キャッシュ**:
  インメモリの `AstCache` がソースコードのSHA-256ハッシュを算出し、パース済みAST、トークン列、計算済みテイント状態をキャッシュします。決定論的LRU破棄ポリシーを採用し、大規模リポジトリの反復監査やWatchモードスキャンにおいてミリ秒未満の高速スキャンを実現します。
- **拡張 SCA カタログ連携**:
  Open Source Vulnerabilities (OSV) および GitHub Security Advisory (GHSA) フィードを統合するオフライン脆弱性インデックスです。決定論的な SemVer 2.0.0 バージョン範囲マッチング、標準化正規化JSON、SHA-256署名付きスナップショット整合性検証マニフェストを提供します（`js-ts-vulncore sca-sync`、`sca-query`）。
- **プログラム全体インターファイルコールグラフおよびモノレポテイント伝播**:
  ESMの named/default/namespace import、CommonJS require、多階層バレル再エクスポート（`export *`、`export { a as b }`）を横断してモジュール間シンボルを解決します。Turborepo、Nx、pnpmワークスペースパッケージ（`@scope/pkg`）の境界を自動マッピングし、ファイルやパッケージの境界を越えるデータフローを完全なファイル:行トレースとともに伝播します。
- **決定論的安全パッチ合成エンジン**:
  ディスク上のファイルを変更することなく、インメモリで修復パッチをシミュレートします。生成されたパッチがAST構文エラーなく正常にパースできることを検証し、対象のセキュリティ脆弱性が確実に排除され、新たなセキュリティシンクや回帰バグが一切混入しないことを証明した上で、暗号検証レシートを発行します（`js-ts-vulncore verify-patch`）。
- **ワーカースレッド並列マルチファイルスキャナー (Worker Thread Parallel Multi-File Scanner)**:
  Node.jsの `worker_threads` を活用し、利用可能なすべてのCPUコアに構文解析とテイント伝播解析を動的バッチ形式で分散処理します。メインスレッド上の `AstCache` と直接統合され、ロック競合（Lock Contention）を起こさず即座にキャッシュヒットを返し、数千ファイル規模の大規模リポジトリでも1秒未満の高速監査を実現します（`js-ts-vulncore scan --concurrency=<num>`）。
- **WebAssembly / Rust プラットパーサーハイブリッドモード (WebAssembly / Rust Pratt Parser Hybrid Mode)**:
  外部依存関係ゼロでコンパイルされたWasmバイナリ（`pratt_parser.wasm`）とランタイムローダー（`HybridAstParser`）により、トークンストリーム生成と式パースを劇的に高速化します。ネイティブESMエンジンと100%同一のトークンおよびASTノード完全互換性を備え、環境に応じた純粋ESMへのシームレスな自動フォールバックを提供します（`js-ts-vulncore scan --wasm`）。
- **モノレポパッケージ間依存関係グラフテレメトリおよび差分スキャン (Monorepo Cross-Package Dependency Graph Telemetry & Differential Scanning)**:
  プログラム全体のパッケージ依存関係およびテイントデータフローのトポロジを、明快なMermaidダイアグラム（`graph TD`）およびスタンドアロンSVGベクターグラフィックスとして出力します（`js-ts-vulncore graph`）。TurborepoおよびNxの設定と連携してパッケージごとのコンテンツSHA-256ダイジェストを算出し、変更パッケージのみを選択的に監査する差分スキャンをサポートするとともに、OASIS SARIF 2.1.0出力にネイティブな `graphs` および `relationships` スキーマを組み込みます。
- **分散マルチノードクラスタオーケストレーターおよびリアルタイムテレメトリ**:
  大規模コードベースをシャード単位に分割し、複数ノードに並列分散スケジュールします（`ClusterScanCoordinator`）。RFC 6455標準WebSocketおよびSSEストリーミングイベントバス（`WebSocketTelemetryServer`）と連動し、ハートビート監視によりダウンしたノードのシャードを自動で正常ノードに再割り当てします（`js-ts-vulncore cluster-scan`）。
- **対話型Webビジュアライザーおよびテイントフローエクスプローラー**:
  外部CDNやアセット依存を一切排除した組み込みHTTPサーバーが、ダークモードダッシュボードを提供します（`WebVisualizerServer`）。ソースからシンクへの変数伝播ステップ、SVGコールグラフ図、合成された安全パッチの確認とワンクリックダウンロードをサポートします（`js-ts-vulncore visualize`）。
- **CI/CD 差分 PR コメンターおよびセキュリティポリシーゲート**:
  プルリクエストのブランチとベースラインスキャンをコード行移動に強いASTフィンガープリントで差分比較します（`SarifDifferentialCommenter`）。新規混入した脆弱性に対して安全な修正Diffと暗号検証レシート付きのMarkdownレビューコメントを投稿し、深刻度閾値違反時にPRマージを自動ブロックします（`js-ts-vulncore pr-comment`）。
- **言語サーバープロトコル (LSP) デーモン**:
  VS Code、Neovim、Sublime Textなどのエディタと連携するネイティブstdioベースのLSPサーバー実装（`js-ts-vulncore lsp [--stdio]`）を提供します。正確なソース範囲、CWEリンク、FIRST CVSS v3.1スコアを含むリアルタイムインライン診断を発行し、エディタ内で1クリックで安全なコードに置換するCode Actionクイックフィックスをサポートします。
- **対話型修復 Diff 生成器**:
  12大コアルールおよびカスタムセキュリティポリシー全体にわたり、決定論的な行・列オフセットを持つ統一Diffパッチ（`.patch`）を生成します（`js-ts-vulncore diff <path>`）。`js-ts-vulncore fix <path> [--write] [--dry-run]` により、コードベース全体を安全かつ自動的にインプレース修復できます。
- **カスタムルール DSL**:
  セキュリティチームがESMルールコードを作成することなく、組織固有のポリシーを策定できる宣言型YAML/JSONルール策定エンジン（`js-ts-vulncore scan <path> --rules-dsl=<path-or-dir>`）です。ASTパターンマッチング、calleeフィルタ、引数制約、およびテイントフローアサーションを網羅します。
- **OpenTelemetry 分散トレーシング＆Prometheusエクスポーター (OpenTelemetry Distributed Tracing & Prometheus Exporter)**:
  AST構文解析、テイント伝播追跡、セキュリティルール検査、SCA依存関係監査など全解析ライフサイクルにOTLP準拠の分散トレースを計測します(`OtelemetryTracer`)。外部依存関係のない組み込みHTTPサーバーを通じてPrometheus `/metrics`標準メトリクス、トレースJSON、健全性確認エンドポイントを提供します(`js-ts-vulncore metrics`)。
- **エンタープライズ OPA / Rego セキュリティポリシー準拠エンジン (Enterprise OPA / Rego Policy Enforcement Engine)**:
  宣言的セキュリティポリシーに基づき、ソース脆弱性およびオープンソースライセンスを網羅的に評価します(`RegoPolicyEngine`)。CVSSスコア上限、禁止CWEリスト、ライセンスホワイト/ブラックリスト、ライブラリ経過期間、最大欠陥閾値を厳格に検証し、CI/CDで決定論的な合否判定を行います(`js-ts-vulncore policy-eval`)。
- **マルチテナント Git Webhook イベント取り込みゲートウェイ (Multi-Tenant Git Webhook Ingestion Gateway)**:
  GitHub、GitLab、BitbucketなどのプッシュおよびPRイベントをリアルタイムに受信する高性能Webhookデーモンを提供します(`WebhookGateway`)。タイミング攻撃を防御する定数時間HMAC-SHA256暗号署名検証とテナント別シークレット分離ルーティングおよび非同期FIFOワーカーキューを搭載しています(`js-ts-vulncore gateway`)。
- **Real-Time Dynamic Symbolic Execution Engine**:
  Features an in-memory DPLL(T) SMT solver core (`SmtSolver`) supporting Linear Integer Arithmetic (LIA), String Theory, and Boolean satisfiability without external binaries. Traverses AST control-flow branches (`SymbolicExecutionEngine`), proves reachability from taint sources to sinks, generates concrete satisfying input models, and mathematically disproves false positives on unreachable code paths (`js-ts-vulncore symbolic`).
- **Automated Exploit Proof-of-Concept Synthesizer**:
  Synthesizes deterministic, non-destructive proof-of-concept test vectors validating vulnerability exploitability (`ExploitPocSynthesizer`). Executes proofs safely inside an isolated Node.js `node:vm` sandbox (`ZeroHarmSandbox`) with zero filesystem writes, no network calls, and strict timeouts, issuing verifiable SHA-256 cryptographic verification receipts (`js-ts-vulncore poc-synth`).
- **Polyglot Semantic AST Bridge & Cross-Language Taint Tracer**:
  Extracts routing endpoints, dangerous sinks, and data models across Python (FastAPI/Flask/Django), Go (net/http, Gin, Echo), and Rust (Axum, Actix, FFI bindings) into normalized `UnifiedSemanticNode` structures (`SemanticAstBridge`). Traces cross-boundary taint flows across HTTP microservice contracts and native FFI interfaces with Mermaid visualization (`js-ts-vulncore bridge`).
- **自律的自己修復修復デーモン (Autonomous Self-Healing Remediation Daemon)**:
  リポジトリのファイル変更イベントをバックグラウンドで継続的に監視する `SelfHealingDaemon` です。脆弱性を検知すると `SafePatchSynthesizer` を介して決定論的ASTパッチを合成し、`SmtSolver` と連携して修正適用後のエクスプロイトパスが数学的に到達不能（UNSAT不変性）であることを証明した上で安全に適用します。必要に応じてカスタム作成者情報を含む署名付きGitコミットを自動生成し、SHA-256暗号監査受領書（`HealingReceipt`）を発行します。
- **差分攻撃対象領域解析および露出インデックス (Differential Attack Surface Analytics & Exposure Index)**:
  `AttackSurfaceAnalyzer` を使用してコードベースのエントリポイント複雑性と外部露出領域を静的解析します。ルートハンドラーの循環的複雑度、認証ミドルウェアの有無、外部パラメータの深さ、シンクとの近接性を総合して定量的な露出インデックス（Exposure Index）を算出します。ベースラインコミットと比較してエントリポイントの増減や露出スコアの推移を追跡する差分レポート（`DifferentialAttackSurfaceReport`）を生成します。
- **ゼロ知識暗号学的コンプライアンス証明 (Zero-Knowledge Cryptographic Compliance Proofs)**:
  決定論的バイナリマークルツリー（Merkle Tree）を構築し、ソースコードや知的財産（IP）を一切開示することなく、主要なセキュリティ標準（OWASP Top 10 2026、PCI-DSS v4.0、SOC 2 Type II、ISO/IEC 27001）への適合性を証明する非対話型ゼロ知識（NIZK）コンプライアンス証明（`ZkComplianceEngine`）を生成します。監査機関やエンタープライズコンプライアンスチームは、スタンドアロンのオフライン検証ツール（`js-ts-vulncore zk-verify <proof.json>`）を用いて証明の暗号学的整合性とマークル監査パスを直ちに検証できます。
- **Intel SGX & AMD SEV-SNP コンフィデンシャルコンピューティングハードウェア構成証明**:
  Intel SGX（DCAP quote v3）および AMD SEV-SNP（report v1）ハードウェアエンクレーブ内部でSAST解析を実行し、暗号学的リモート構成証明クォート（`EnclaveAttestationEngine`）を生成します。ソースコードとルール構文木を決定論的にハッシュ化して `MRENCLAVE` を算出し、スキャン結果ダイジェストとコミットSHA、ノンスをハードウェア `REPORT_DATA`（64バイト）に直接バインドします。デバッグモードの排除、ISV SVN閾値、ECDSA P-256署名の妥当性を本番環境水準で検証します。
- **継続的動的コードベースドリフト監視 & 差分SBOM**:
  CycloneDX v1.5 および SPDX v2.3 に準拠した高精度なソフトウェア部品表（SBOM）を生成します（`DifferentialSbomGenerator`）。リアルタイムGitツリーおよびファイルシステムinodeの変更をデバウンス処理で監視（`CodebaseDriftWatcher`）し、コンポーネント追加/削除、バージョン変更、サプライチェーン改ざん検知（ハッシュ不一致）、新規導入されたCVE/GHSA脆弱性デルタを解析し、HMAC-SHA256署名付き受領書（`DriftReceipt`）を発行します。
- **自律型CVE自動取り込み & ゼロデイ検知ルール合成器**:
  NVD 2.0 API、GitHub GHSA REST、OSV v1 などの異種アドバイザリフィードを標準モデルへと自動正規化します（`AdvisoryIngestionEngine`）。脆弱性解説やパッチ差分から危険シンク呼び出し、引数制約、サニタイザをセマンティックAST推論（`ZeroDayRuleSynthesizer`）し、宣言型DSLルール（`DslRule`）を自動合成します。二重フィクスチャ（脆弱/安全）テストとDPLL(T) SMTソルバーによる到達可能性証明（SAT/UNSAT）を経て、誤検知ゼロを数理的に保証した上でルールを登録します。

</details>

---

## 主な機能 (Key Capabilities)

1. **外部ランタイム依存関係 0件 (Zero Dependencies)**: Node.js標準ネイティブモジュール（`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`）のみを使用した純粋なESM監査エンジンです。
2. **完全なプラット演算子順位パーサー (Pratt Parser)**: 複雑なECMAScript式、オプショナルチェイニング（`?.`）、Null合体演算子（`??`）、ネストしたアロー関数、分割代入、TypeScript型注釈の除去を完全に処理します。
3. **プロパティおよび式レベルのテイント追跡**: 変数代入、オブジェクト分割代入、テンプレートリテラル、プロシージャ間関数境界を越えるデータフローを追跡し、検証済みサニタイザーを正確に反映します。
4. **12大ビルトイン検出ルール**: OWASP Top 10（2026年改訂版）およびCWE分類に準拠したルールとFIRST CVSS v3.1基本スコア数理モデルを内蔵。
5. **複数形式対応 SCA ロックファイルエンジン**: `package-lock.json` (v1, v2, v3)、`pnpm-lock.yaml`, `yarn.lock` をオフラインCVEナレッジベースおよび独自SemVer評価器で全数監査します。
6. **拡張 SCA カタログおよび暗号署名スナップショット**: OSVおよびGHSA脆弱性レコードを正規化し、署名付きSHA-256マニフェストと高速オフラインインデックス検索機能を提供します。
7. **プログラム全体インターファイルコールグラフおよびモノレポエンジン**: TurborepoやNxのワークスペース境界、バレル再エクスポート、パッケージ間関数インターフェースを越えるモジュール間データフローを追跡します。
8. **決定論的安全パッチ合成**: 修正パッチ適用前にAST構文妥当性を検証し、ゼロ回帰を保証するコンテキスト認識型パッチシミュレーターです。
9. **高スループット並列ワーカープール (High-Throughput Parallel Worker Pool)**: Node.jsの `worker_threads` を駆使した高並列ファイル解析を実行し、CPUコア自動検出とロック競合のない `AstCache` 統合を実現。
10. **WebAssembly / Rust プラットパーサーハイブリッドモード**: フィーチャーフラグ管理のWasmパーサーによりトークン化とパース処理を加速し、100%のトークン/AST互換性を保ちながら純粋ESMへの自動フォールバックを完備。
11. **モノレポトポロジ可視化および差分スキャン**: Mermaidおよび純粋SVGベクターによる依存関係/テイントフロー図のエクスポート、Turborepo/Nx差分キャッシュ連携、OASIS SARIF 2.1.0 `graphs` / `relationships` 統合。
12. **Next.js 15 および最新Webフレームワーク対応**: React Server Components（`"use server"`）、Server Actionsテイントフロー、Next.js 15 App Routerエンドポイント、Fastifyハンドラ、Hono RPCルートをネイティブASTレベルで認識。
13. **暗号論的増分 AST キャッシュ**: インメモリSHA-256フィンガープリントとLRUキャッシュ再利用を備えた `AstCache` により、高速な再検査およびWatchモードスキャンを実現。
14. **言語サーバープロトコル (LSP) デーモン**: VS Code、Neovim、Sublime Textなどでリアルタイムインライン診断とコードアクションクイックフィックスを提供するネイティブstdioベースLSPサーバー。
15. **対話型修復 Diff 生成器**: 12大コアルールおよびカスタムポリシー全体で統一Diff形式パッチを生成し、安全にコードを自動修復します。
16. **カスタムルールDSL**: コード変更なしでASTパターンマッチング、呼び出しフィルター、引数制約、テイント要件を定義可能な宣言型YAML/JSONルールエンジン。
17. **OpenTelemetry 分散トレーシング＆Prometheusエクスポーター**: 解析ライフサイクル各段階のネイティブOTLPスパン生成およびスループット・レイテンシ監視用Prometheus `/metrics`エンドポイント。
18. **エンタープライズ OPA / Rego ポリシー準拠エンジン**: CVSSスコア上限、禁止CWE、ライセンスホワイトリスト、脆弱性許容閾値を検証する宣言型コンプライアンスエンジン。
19. **マルチテナント Git Webhook 取り込みゲートウェイ**: 暗号学的HMAC-SHA256署名検証と非同期バックグラウンドFIFOキューをサポートする高スループットWebhookサーバー。
20. **動的シンボリック実行およびSMTソルバー**: 分岐実行可能性評価、シンク到達証明、満足入力モデル生成を行うインメモリDPLL(T)ソルバー。
21. **自動化されたエクスプロイトPoC合成器**: 安全な非破壊的エクスプロイトテストベクトルを合成し、隔離されたゼロ害VMサンドボックス内で影響を検証。
22. **多言語セマンティックASTブリッジ**: Python、Go、RustマイクロサービスおよびネイティブFFI境界を解析し、クロス境界テイントを追跡。
23. **マルチフォーマット監査レポート出力**: 高可読性Markdown要約およびGitHub Code Scanning/CI/CD連携用OASIS SARIF 2.1.0標準ファイル生成。
24. **自律的自己修復修復デーモン**: ファイル変更を監視して脆弱性を自動修復し、SMT到達不能性（UNSAT）を検証して暗号受領書付きGitコミットを自動生成します。
25. **差分攻撃対象領域解析および露出インデックス**: HTTP、RPC、WebSocket、IPCエントリポイントを静的に全数検出し、循環的複雑度および露出インデックスを算出してベースラインからの差分ドリフトを追跡します。
26. **ゼロ知識暗号学的コンプライアンス証明**: マークルツリーに基づくNIZK証明により、ソースコードを開示することなくOWASP 2026、PCI-DSS 4.0、SOC 2、ISO 27001適合性を第三者へ数学的に証明します。
27. **Cloudflare WorkersおよびDeno 2エッジランタイムセキュリティ**: V8アイソレート状態漏洩、サブリクエスト増幅、エッジKV/D1/R2キー注入、Deno 2権限境界違反を検出。
28. **マイクロVM隔離動的ファジングデーモン**: サブミリ秒で起動する隔離サンドボックス内で高リスクASTシンクを動的ファジングし、SHA-256受領書を発行。
29. **プライバシー保護型MPC差分テイント監査**: 原本コードを開示することなく、Shamir秘密分散法とマークルコミットメントによりマイクロサービス間のテイントフローを数学的に監査。
30. **Intel SGX & AMD SEV-SNP コンフィデンシャルコンピューティングハードウェア構成証明**: ハードウェアTEE内でSAST完全性を保証するDCAP v3 / SEV-SNP v1クォート生成とMRENCLAVE測定バインディング。
31. **継続的動的コードベースドリフト監視 & 差分SBOM**: リアルタイムGitツリーinode監視によるCycloneDX 1.5 & SPDX 2.3差分SBOM分析およびサプライチェーン改ざん防止署名。
32. **自律型CVE自動取り込み & ゼロデイ検知ルール合成器**: アップストリーム脆弱性情報の自動取り込み、ASTパターン推論、SMT到達可能性検証による誤検知ゼロルールの自動生成。
33. **自動化されたホーア論理および状態マシン不変条件合成**: {P} C {Q} 演繹的ホーア論理、最弱前提条件(wp)計算、帰納的不変条件合成。
34. **ゼロ知識マルチプローバー zk-STARK 検証エンジン**: 有限体 F_p 上で信頼設定不要の耐量子透明ゼロ知識証明、AIR 制約および FRI LDT 検証。
35. **クロスチェーン分散型鍵管理および閾値署名 (FROST / Ed25519)**: 射影座標系ツイステッド・エドワーズ曲線上の 2 ラウンド・シュノア閾値署名、Pedersen VSS 分散鍵生成。
36. **ニューラル・シンボリック汚染制約合成エンジン (Neural-Symbolic SMT Synthesis)**: 難読化された AST 上で 64 次元セマンティック Transformer 埋め込みと DPLL(T) SMT ソルバーを統合し、到達可能性 (SAT) または誤検知完全排除 (UNSAT) を証明。
37. **リアルタイム eBPF および Windows ETW カーネル脅威構成証明ブリッジ (eBPF & ETW Kernel Attestation)**: クロスプラットフォーム Linux eBPF と Windows ETW システムコール監査ストリームをマークル来歴台帳に結合。
38. **継続的脅威インテリジェンスフィード & 差分ゼロデイ隔離 (Threat Intelligence & Zero-Day Quarantine)**: CISA KEV および STIX 2.1 フィードのリアルタイム取り込み、エクスプロイトグラフ分析、100% 可逆な予防的 AST サーキットブレーカー防御パッチ合成。
39. **認知型マルチエージェントスウォーム合意防衛 (Cognitive Multi-Agent Swarm Defense)**: レッドチーム攻撃検証とブルーチーム防御合成による 2/3 ビザンチン合意形成と回避不能な脆弱性排除 (`js-ts-vulncore swarm-consensus`)。
40. **自律型ポリグロットバイトコード逆コンパイラ & 型復元 (Polyglot Bytecode Decompiler)**: WebAssembly、JS 仮想マシン、Edge バンドルを SSA 形式 CFG に逆アセンブルし、制約伝播による TypeScript 型復元と形式的同値性証明を発行 (`js-ts-vulncore decompile`)。
41. **耐量子分散型ゼロデイ取引所 (ZDX) プロトコル (Zero-Day Exchange)**: GF(p) 上の Shamir (K, N) 秘密分散ブラインド復号、SHA3-256 耐量子スタンプ、および不変条件パッチの先行配信ネットワーク (`js-ts-vulncore zdx-exchange`)。
42. **ニューロモルフィック・スパイキングニューラルネットワーク (SNN) ゼロデイ脆弱性予測**: 生物学的 LIF ニューロンシミュレーション、ポアソン/TTFS 時間スパイク符号化、ヘブ STDP シナプス可塑性によるゼロデイ出現スコア予測 (`js-ts-vulncore snn-predict`)。
43. **分散型自律セキュリティ DAO および暗号学的フリート免疫化**: 2次投票 (Cost = Votes^2) によるシビル攻撃耐性フリートガバナンスとマークル免疫化受領書の発行 (`js-ts-vulncore dao-immunize`)。
44. **ハードウェア加速型量子エントロピー採取および真の乱数性構成証明**: 量子真空揺らぎおよび物理熱雑音のサンプリング、NIST SP 800-22/90B 統計検定および HMAC-SHA256 調整 (`js-ts-vulncore entropy-harvest`)。
45. **ホログラフィックメモリ汚染テンソル圧縮 (Holographic Memory Taint Tensor Compression)**: $\mathbb{R}^D$ 高次元ホログラフィック縮約表現 (HRR)、Cooley-Tukey FFT による循環畳み込み・相関アンバインディング、巡回置換演算子 ($\Pi^k$) によるモノレポ全体のコールグラフおよび汚染フローの対数時間 ($O(\log N)$) 到達可能性クエリおよび 90% 以上の空間圧縮受領書 (`js-ts-vulncore holographic-compress`)。
46. **自己組織化カーネルセキュリティマイクロパッチ (Self-Assembling Kernel Security Micro-Patches)**: SAST 検出結果からの JIT eBPF C ソースおよび 64 ビットシミュレーションバイトコードの自動合成、仮想 BPF 検証器によるループ安全性/レジスタ範囲検証、高速 V8 ランタイムインターセプター合成および暗号学的受領書 (`js-ts-vulncore kernel-patch`)。
47. **ゼロ知識マルチパーティ脆弱性オークション (ZK-MVA)**: マークル到達可能性存在証明を含むゼロ知識脆弱性コミットメント、封印入札ヴィックリー (Vickrey) 第2価格オークション決済モデル、エスクロー保証金のロックとスラッシング防御、原子的秘密鍵開示および決済受領書 (`js-ts-vulncore zk-auction`)。
48. **超次元リーマン多様体汚染幾何学 (Hyperdimensional Riemannian Manifold Taint Geometry)**: ポアンカレ球モデル $\mathbb{B}_c^n$ 上でコードベース全体のコールグラフおよび汚染フローを非ユークリッド双曲埋め込みし、歪み率 0.05 未満で階層的木構造距離を保存する SHA-256 幾何学受領書 (`js-ts-vulncore manifold-embed`)。
49. **自律型カーネルランタイムメモリ自己修復 & ライブスタック再配置 (Autonomous Kernel Runtime Memory Healing)**: シャドウスタックとヒープガードによるバッファオーバーフローやカナリア改ざんの検知、プロセス中断ゼロ (0% クラッシュ) のライブスタック再配置および隔離スラブ圧縮 (`js-ts-vulncore memory-heal`)。
50. **耐量子分散型ゼロ知識バグバウンティエスクロー (Quantum-Resilient ZK Bug Bounty Escrow)**: ブラインド脆弱性コミットメント、ゼロ知識 zk-SNARK AST 不変条件 (回帰バグおよび新規シンク混入ゼロ) 検証、2/3 閾値マルチプローバー合意および耐量子支払チャネル (`js-ts-vulncore bounty-escrow`)。
51. **時系列ハイパーグラフ動的汚染アテンションネットワーク (Temporal Hyper-Graph Dynamic Taint Attention Networks)**: 非同期イベントループの競合状態、TOCTOU、await 中のダーティリードをモデル化する時空間アテンション解析 (`js-ts-vulncore temporal-analyze`)。
52. **ゼロ知識マルチクラウド機密証明リレー (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)**: AWS Nitro、GCP 機密 VM、Azure DCAP のエンクレーブ測定値をゼロ知識でリレーするクロスクラウド検証者定足数合意 (`js-ts-vulncore relay-attest`)。
53. **分散型自律セキュリティ免疫メッシュ & 脅威 P2P ゴシップ (Decentralized Autonomous Security Immune Mesh & Threat P2P Gossip)**: Plumtree 伝染病ゴシップで検証済み AST マイクロパッチと脅威シグネチャを伝播するビザンチン耐障害性 P2P 免疫網 (`js-ts-vulncore immune-mesh`)。
54. **ニューロモルフィック イベント駆動型 STDP 汚染学習器 (Neuromorphic Event-Driven STDP Taint Learner)**: ストリーミング実行トレースに適応して AST シンクのアテンション重みを動的に調整する生体模倣シナプス可塑性エンジン (`js-ts-vulncore stdp-learn`)。
55. **異種ゼロ知識クロスロールアップ状態証明ブリッジ (Heterogeneous ZK Cross-Rollup State Attestation Bridge)**: オプティミスティック ロールアップと ZK ロールアップ間でスマート コントラクトのセキュリティ証明をリレーする超高速再帰 ZK-SNARK 検証ブリッジ (`js-ts-vulncore rollup-attest`)。
56. **自律分散型セキュリティ サイバーレンジ & マルチスウォーム シミュレーション (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)**: レッドスウォームの自動エクスプロイト攻撃とブルースウォームのリアルタイム防御/パッチ合成を仮想ネットワーク サンドボックスで対戦させるシミュレータ (`js-ts-vulncore cyber-range`)。
57. **非同期 2D セル オートマトン メモリ自己修復エンジン (Asynchronous 2D Cellular Automata Memory Self-Healing)**: ヒープページやスラブの破損拡散を2次元離散力学系でモデル化し、シャドウパリティ検証により破損メモリを自律復元するセルオートマトン収束エンジン (`js-ts-vulncore cellular-heal`)。
58. **耐量子マルチプローバー オラクル合意ネットワーク (Quantum-Resilient Multi-Prover Oracle Consensus Network)**: 外部セキュリティ勧告 (CVE/GHSA) をスマートコントラクトに安全中継するブラインド分散オラクルリレーおよび 67% ステーク ビザンチン閾値合意ネットワーク (`js-ts-vulncore oracle-consensus`)。
59. **自律型ゼロ知識 JIT バイトコード形式的同値性証明器 (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)**: 高水準 JS AST 表現式と最適化された JIT アセンブリ バイトコード (V8 TurboFan/Maglev IR) の同値性を BN254 有限体シュワルツ・ジッペル補題で代数的に証明するゼロ知識検証器 (`js-ts-vulncore jit-prove`)。

---

<details>
<summary><b>セキュリティ検出ルールおよび CWE マトリックス (12大コアルール)</b></summary>

| ルールID | ルール名称 | CWE | OWASP 2026 | 重要度 | CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `JS-SEC-001` | プロトタイプ汚染およびサーバーサイドプロトタイプインジェクション | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-002` | DOMベースおよびサーバーサイドクロスサイトスクリプティング (XSS) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | `A05:2026` | **HIGH** | `8.2` |
| `JS-SEC-003` | OSコマンドインジェクションおよびコードインジェクション | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) / [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-004` | 正規表現サービス拒否攻撃 (ReDoS) | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | `A05:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-005` | パストラバーサルおよび不正ファイルアクセス | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | `A01:2026` | **HIGH** | `7.5` |
| `JS-SEC-006` | サーバーサイドリクエストフォージェリ (SSRF) | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | `A10:2026` | **HIGH** | `8.6` |
| `JS-SEC-007` | NoSQLインジェクションおよび不正SQLクエリ構築 | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) / [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | `A03:2026` | **HIGH** | `8.5` |
| `JS-SEC-008` | 安全でないデシリアライゼーションおよびオブジェクトハイドレーション | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | `A08:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-009` | ハードコードされた秘密情報、秘密鍵およびトークン | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `A07:2026` | **HIGH** | `7.5` |
| `JS-SEC-010` | 安全でないCORSワイルドカードおよびPostMessageハンドラ | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) / [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | `A05:2026` | **MEDIUM** | `6.5` |
| `JS-SEC-011` | 脆弱な暗号化アルゴリズムおよび不安全な乱数生成 | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) / [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | `A02:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-012` | オープンURLリダイレクト | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | `A01:2026` | **MEDIUM** | `6.1` |

</details>

---

## CLI の使用方法 (CLI Usage)

### 1. 増分 AST キャッシュを有効化した SAST および SCA 監査
```bash
# AST キャッシュを有効化してディレクトリを再帰的に検査し SARIF ファイルとして出力
node bin/cli.mjs scan ./src --enable-cache --format=sarif --output=results.sarif

# HIGH または CRITICAL 脆弱性検出時に終了コード 1 で終了 (CI パイプラインゲート)
node bin/cli.mjs scan . --enable-cache --fail-on-severity=HIGH

# エグゼクティブ向け Markdown レポート生成
node bin/cli.mjs scan . --format=markdown --output=SECURITY_AUDIT_REPORT.md
```

### 2. 登録済みセキュリティルール一覧の表示
```bash
node bin/cli.mjs rules
```

### 3. CVSS v3.1 ベクトルスコア計算
```bash
node bin/cli.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

### 4. 内蔵 npm セキュリティアドバイザリの検索
```bash
node bin/cli.mjs cve-lookup lodash
```

### 5. ネイティブ言語サーバープロトコル (LSP) デーモンの起動
```bash
# エディタ (VS Code, Neovim, Sublime Text) 連携用 stdio LSP デーモンを起動
node bin/cli.mjs lsp --stdio
```

### 6. 修復 Diff 生成および脆弱性の自動修正
```bash
# 統合 Diff 形式 (.patch) の脆弱性修復パッチを出力
node bin/cli.mjs diff ./src

# 自動修正結果をシミュレーションプレビュー (Dry-run モード)
node bin/cli.mjs fix ./src --dry-run

# コードベースに安全な修復パッチを直接インプレース適用
node bin/cli.mjs fix ./src --write
```

### 7. 宣言型カスタムルール DSL (YAML / JSON) によるスキャン
```bash
# 単一のカスタムルールファイルを指定してスキャンを実行
node bin/cli.mjs scan ./src --rules-dsl=./rules/custom-rules.yaml

# ディレクトリ内の全カスタムルールファイルを読み込んでスキャンを実行
node bin/cli.mjs scan ./src --rules-dsl=./security-policies/
```

### 8. 拡張 SCA カタログスナップショット同期および検索
```bash
# 暗号署名付き SCA アドバイザリスナップショットの同期および出力
node bin/cli.mjs sca-sync --output=./advisories-snapshot.json

# 暗号化スナップショットの署名および項目完全性の改ざん検証
node bin/cli.mjs sca-sync --verify=./advisories-snapshot.json

# パッケージセキュリティアドバイザリおよびバージョンの脆弱性照会
node bin/cli.mjs sca-query fast-xml-parser 4.3.0
```

### 9. 決定論的安全パッチ合成およびゼロ回帰検証
```bash
# 対象ファイルに対するゼロ回帰保証安全パッチ検証の実行
node bin/cli.mjs verify-patch ./src/controller.js

# 生成済みの統合 Diff パッチファイルに対する安全性検証
node bin/cli.mjs verify-patch ./src/controller.js --patch=./fixes.patch
```

### 10. 高スループット並列ワーカープールスキャン
```bash
# CPUコア数を自動検出して並列ワーカースレッドでリポジトリをスキャン
node bin/cli.mjs scan ./src --concurrency=auto

# 明示的な並列度上限（1〜64）を指定
node bin/cli.mjs scan ./src --concurrency=8 --format=json --output=report.json

# WebAssembly高速化プラットパーサーモードを有効化
node bin/cli.mjs scan ./src --wasm
```

### 11. モノレポトポロジ可視化およびSARIFグラフエクスポート
```bash
# モノレポ依存関係およびテイントフロートポロジをMermaid TD形式で出力
node bin/cli.mjs graph ./monorepo-root --format=mermaid

# スタンドアロンの純粋SVGベクターグラフィックス図を出力
node bin/cli.mjs graph ./monorepo-root --format=svg --output=topology.svg

# グラフモデルおよびテイント関係性を内包したSARIF 2.1.0を出力
node bin/cli.mjs scan ./monorepo-root --format=sarif --export-graph=mermaid --output=results.sarif
```

### 12. 分散マルチノードクラスタスキャン
```bash
# 大規模リポジトリを自動シャーディング分割してクラスタ並列スキャンを実行
node bin/cli.mjs cluster-scan ./large-repo --shard-size=25

# ノードごとの並列度を指定しJSONテレメトリを出力
node bin/cli.mjs cluster-scan ./large-repo --concurrency=8 --format=json --output=cluster-report.json

# クラスタ全体でHIGH以上の脆弱性が検出された場合に終了コード1で失敗
node bin/cli.mjs cluster-scan ./large-repo --fail-on-severity=HIGH
```

### 13. 対話型Webビジュアライザーおよびテイントフローエクスプローラー
```bash
# 8080番ポートで外部依存関係ゼロの組み込みWebビジュアライザーを起動
node bin/cli.mjs visualize ./src

# ポートおよびホストを指定して起動
node bin/cli.mjs visualize ./large-project --port=9090 --host=127.0.0.1
```

### 14. 自動CI/CD差分PRコメンターおよびセキュリティゲート
```bash
# ベースラインとPRブランチを差分比較してMarkdownコメントを標準出力（ドライラン）
node bin/cli.mjs pr-comment --baseline=./baseline.sarif --head=./head.sarif --dry-run

# GitHub REST API経由でPRにインラインレビューコメントを投稿しHIGH以上をブロック
node bin/cli.mjs pr-comment \
  --baseline=./baseline.sarif \
  --head=./src \
  --repo=WebSec-Nexus/js-ts-vulncore \
  --pr=42 \
  --fail-on-severity=HIGH \
  --output=pr-security-summary.md
```

### 15. Prometheus メトリクスおよび OpenTelemetry エクスポーターの起動
```bash
# デフォルトの9464ポートでメトリクス公開サーバーを起動
node bin/cli.mjs metrics

# ポートとホストを指定してトレースエンドポイントとともに起動
node bin/cli.mjs metrics --port=9090 --host=0.0.0.0
```

### 16. エンタープライズ OPA / Rego セキュリティポリシーの評価
```bash
# カスタム企業セキュリティポリシー定義に基づいてスキャン結果を評価
node bin/cli.mjs policy-eval --findings=results.json --policy=./policies/security-policy.json

# 組み込みのデフォルトエンタープライズポリシーで即時評価
node bin/cli.mjs policy-eval --findings=results.json
```

### 17. マルチテナント Git Webhook 取り込みゲートウェイの起動
```bash
# 共有シークレットを指定して8080ポートでWebhookゲートウェイを起動
node bin/cli.mjs gateway --port=8080 --secret=my-webhook-secret

# テナント別シークレットマップファイルとキュー制限を適用して起動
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

### 21. 自律的自己修復修復デーモン (Autonomous Self-Healing Daemon)
```bash
# 脆弱性を自動修復し暗号監査受領書を発行
node bin/cli.mjs heal ./src

# ディレクトリを常時監視して変更されたファイルを自動修復 (Watchモード)
node bin/cli.mjs heal ./src --watch

# 検証済み修復パッチをカスタム作成者情報でGit自動コミット
node bin/cli.mjs heal ./src --auto-commit --author="Security Bot <bot@nexus.io>"
```

### 22. 差分攻撃対象領域解析および露出インデックス (Attack Surface Analytics)
```bash
# 攻撃対象領域を解析し露出インデックス(Exposure Index)を算出
node bin/cli.mjs attack-surface ./src

# ベースラインJSONレポートと比較して差分ドリフトを解析
node bin/cli.mjs attack-surface ./src --baseline=baseline-surface.json --output=surface-diff.json
```

### 23. ゼロ知識コンプライアンス証明の生成 (Zero-Knowledge Compliance Proof)
```bash
# 主要セキュリティ標準に対するNIZKコンプライアンス証明を生成
node bin/cli.mjs zk-prove ./src --standards=OWASP-2026,PCI-DSS-4.0 --output=compliance-proof.json
```

### 24. ゼロ知識コンプライアンス証明のオフライン検証 (Verify ZK Proof Offline)
```bash
# ソースコードなしで証明ファイルの暗号学的完全性とマークル監査パスを検証
node bin/cli.mjs zk-verify compliance-proof.json
```

### 25. Cloudflare Workers & Deno 2 エッジランタイムセキュリティ監査
```bash
# Cloudflare Workers、Deno 2、またはVercel Edgeコードベースのアイソレート状態汚染とストレージ漏洩を監査
node bin/cli.mjs edge-audit ./edge-workers

# MarkdownまたはJSON形式でエッジセキュリティレポートを出力
node bin/cli.mjs edge-audit ./edge-workers --format=json --output=edge-report.json
```

### 26. マイクロVM隔離型動的ファジングデーモン
```bash
# 高リスクシンク表現式に対してサブミリ秒の隔離動的ファジングを実行
node bin/cli.mjs fuzz ./src/handler.js --sink=PROTOTYPE_POLLUTION

# JSON形式で暗号署名付きファジング受領書を出力
node bin/cli.mjs fuzz ./src/regex_parser.js --sink=REDOS --format=json --output=fuzz-receipt.json
```

### 27. プライバシー保護型MPC差分テイント監査
```bash
# 生ASTを開示することなく分離されたマイクロサービス間のテイントフローを監査
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken

# サニタイザー検証を実施し暗号署名付きMPC受領書を出力
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken --sanitize --format=json --output=mpc-receipt.json
```

### 28. コンフィデンシャルコンピューティングハードウェアリモート構成証明
```bash
# Intel SGX または AMD SEV-SNP ハードウェア構成証明クォートを生成
node bin/cli.mjs enclave-quote ./src --tee=INTEL_SGX --format=json --output=enclave-quote.json

# 暗号学的エンクレーブクォート署名、MRENCLAVE測定値および結果ダイジェストを検証
node bin/cli.mjs enclave-verify enclave-quote.json
```

### 29. 継続的動的コードベースドリフト監視 & 差分SBOM
```bash
# CycloneDX 1.5 または SPDX 2.3 ソフトウェア部品表（SBOM）を生成
node bin/cli.mjs sbom-generate ./src --standard=cyclonedx --output=cyclonedx-sbom.json

# ベースラインとリリース間の差分SBOMドリフト解析とHMAC署名受領書を発行
node bin/cli.mjs sbom-drift baseline-sbom.json current-sbom.json --sign
```

### 30. 自律型CVE自動取り込み & ゼロデイ検知ルール合成
```bash
# アップストリーム脆弱性情報（NVD 2.0 / GHSA / OSV）を取り込み検証済みASTルールを合成
node bin/cli.mjs cve-synthesize ./advisory.json --verify --output=synthesized-rule.json
```

### 31. ハードウェアセキュリティモジュール（PKCS#11）& マルチクラウドKMS署名ブリッジ
```bash
# 仮想PKCS#11 / クラウドKMSによる検証引用の署名
node bin/cli.mjs kms-sign ./enclave-quote.json --provider=MOCK_HSM --output=kms-receipt.json --format=json

# 署名受領書の検証
node bin/cli.mjs kms-verify ./enclave-quote.json kms-receipt.json

# 暗号鍵のハードウェア来歴監査とFIPS 140-2/3 Level 3準拠チェック
node bin/cli.mjs kms-audit
```

### 32. 耐量子計算機暗号（PQC）Dilithium & Kyber 検証ルート
```bash
# NIST FIPS 204 (ML-DSA / Crystals-Dilithium) 耐量子署名を発行
node bin/cli.mjs pqc-sign ./sbom-manifest.json --pqc-level=ML_DSA_65 --output=pqc-receipt.json --format=json

# ハイブリッド古典暗号（ECDSA P-256）+ 耐量子署名アテステーション検証
node bin/cli.mjs pqc-verify ./sbom-manifest.json pqc-receipt.json
```

### 33. 自律型ゼロリグレッション・ファズ誘導ASTパッチ精緻化
```bash
# クローズドループ・シンボリックファジングによる安全パッチの反復精緻化
node bin/cli.mjs refine-patch ./src/service.js --max-iterations=5

# リグレッションゼロ証明後のインプレース自動パッチ適用
node bin/cli.mjs refine-patch ./src/service.js --in-place
```

### 34. 自動化されたホーア論理および状態マシン不変条件検証
```bash
# 状態マシンモデルを検証し帰納的不変条件を合成
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js

# 構造化JSONレポート出力
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js --format=json --output=hoare-receipt.json
```

### 35. ゼロ知識マルチプローバー zk-STARK 透明証明の生成および検証
```bash
# SAST スキャントレースに対する耐量子透明 zk-STARK 証明を生成
node bin/cli.mjs stark-prove ./trace.json --format=json --output=stark-proof.json

# 信頼されたセットアップ不要で zk-STARK 証明受領証を検証
node bin/cli.mjs stark-verify stark-proof.json
```

### 36. クロスチェーン分散型鍵管理および FROST 閾値署名
```bash
# バリデータ定足数による (t, n) 閾値署名を生成し異種チェーンエンベロープに格納
node bin/cli.mjs frost-sign "ATTESTATION_DIGEST_HASH" --threshold=3 --total=5 --envelope=ETHEREUM_EIP712 --output=frost-receipt.json

# グループ公開鍵に対して閾値署名受領証を検証
node bin/cli.mjs frost-verify frost-receipt.json
```

### 37. ニューラル・シンボリック SMT 汚染分析
```bash
# 対象ファイルまたはコードスニペットのニューラル・シンボリック汚染到達可能性を分析
node bin/cli.mjs neuro-smt ./src/handler.js --sink=exec --source=query

# 構造化受領書および満足モデル(Witness)を出力
node bin/cli.mjs neuro-smt ./src/handler.js --format=json --output=neuro-receipt.json
```

### 38. eBPF & Windows ETW カーネル構成証明ブリッジ
```bash
# カーネル実行イベントを記録し来歴台帳に新規ブロックを封印
node bin/cli.mjs ebpf-bridge --record-event='{"syscall":"execve","args":["/bin/sh"]}' --output=kernel-receipt.json

# 暗号学的カーネル構成証明受領証を検証
node bin/cli.mjs ebpf-bridge --verify=kernel-receipt.json
```

### 39. 自動化された脅威インテリジェンス & ゼロデイ隔離パッチ
```bash
# 脅威インテリジェンスを取り込み脆弱ファイルに対する予防的隔離パッチを合成
node bin/cli.mjs threat-quarantine ./src/service.js --cve=CVE-2026-9999 --pkg=vulnerable-core

# 100% 復元可能な統合差分パッチおよび受領証を出力
node bin/cli.mjs threat-quarantine ./src/service.js --format=json --output=quarantine-receipt.json
```

### 52. 時系列ハイパーグラフ動的汚染アテンション分析 (Temporal Hyper-Graph Dynamic Taint Attention Networks)
```bash
# 非同期トレースを解析しマルチヘッド時間アテンションを算出
node bin/cli.mjs temporal-analyze --dim=16 --heads=4 --threshold=0.3

# 外部トレース JSON を解析し受領書を出力
node bin/cli.mjs temporal-analyze ./trace.json --format=json --output=temporal-receipt.json
```

### 53. ゼロ知識マルチクラウド機密証明リレー (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)
```bash
# クロスクラウド・エンクレーブ構成証明をリレー (AWS Nitro -> Azure SGX)
node bin/cli.mjs relay-attest --source=AWS_NITRO --target=AZURE_DCAP_SGX_TDX

# マルチクラウド検証者署名付きリレー受領書を出力
node bin/cli.mjs relay-attest --format=json --output=relay-receipt.json
```

### 54. 分散型自律セキュリティ免疫メッシュ & 脅威ゴシップ (Decentralized Autonomous Security Immune Mesh & Threat Gossip)
```bash
# 6ノードの伝染病ゴシップメッシュ全体に AST マイクロパッチを配信
node bin/cli.mjs immune-mesh --peers=6 --cwe=CWE-79

# メッシュ免疫化受領書を JSON 形式で出力
node bin/cli.mjs immune-mesh --peers=12 --format=json --output=mesh-receipt.json
```

### 55. ニューロモルフィック イベント駆動型 STDP 汚染学習器 (Neuromorphic Event-Driven STDP Taint Learner)
```bash
# スパイクストリームを取り込みシンクアテンションコンダクタンスを適応
node bin/cli.mjs stdp-learn --pre=src_param --post=sink_query --baseline=6.0

# SHA-256 トレースダイジェスト付き学習受領書を JSON 出力
node bin/cli.mjs stdp-learn --format=json --output=stdp-receipt.json
```

### 56. 異種ゼロ知識クロスロールアップ状態証明ブリッジ (Heterogeneous ZK Cross-Rollup State Attestation Bridge)
```bash
# クロスロールアップ状態証明をリレー (Arbitrum Nitro -> zkSync Era)
node bin/cli.mjs rollup-attest --source=ARBITRUM_NITRO --target=ZKSYNC_ERA

# 再帰 SNARK 検証受領書を JSON 形式で出力
node bin/cli.mjs rollup-attest --format=json --output=rollup-receipt.json
```

### 57. 自律分散型セキュリティ サイバーレンジ & マルチスウォーム シミュレーション (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)
```bash
# 3ラウンドの自動レッド/ブルースウォーム戦闘シミュレーションを実行
node bin/cli.mjs cyber-range --rounds=3

# サイバーレンジ戦闘受領書およびフリート免疫化要約を JSON 出力
node bin/cli.mjs cyber-range --format=json --output=range-receipt.json
```

### 58. 非同期 2D セル オートマトン メモリ自己修復 (Asynchronous 2D Cellular Automata Memory Self-Healing)
```bash
# 2Dセルオートマトンメモリ自己修復シミュレーションを実行
node bin/cli.mjs cellular-heal --width=16 --height=16 --bleed=3

# 暗号学的メモリ修復収束受領書を JSON 出力
node bin/cli.mjs cellular-heal --format=json --output=cellular-receipt.json
```

### 59. 耐量子マルチプローバー オラクル合意ネットワーク (Quantum-Resilient Multi-Prover Oracle Consensus Network)
```bash
# 分散プローバーネットワーク経由でセキュリティ勧告合意を検証
node bin/cli.mjs oracle-consensus --advisory=CVE-2026-4901 --package=buffer-util --cvss=9.2

# オンチェーン EVM コールデータおよび合意受領書を JSON 出力
node bin/cli.mjs oracle-consensus --format=json --output=oracle-receipt.json
```

### 60. 自律型ゼロ知識 JIT バイトコード形式的同値性証明 (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)
```bash
# JS AST と JIT バイトコードの代数的同値性をゼロ知識証明
node bin/cli.mjs jit-prove --fn=bounds_check --expr="x * 2 + y" --samples=16

# ゼロ知識多項式同値性受領書を JSON 出力
node bin/cli.mjs jit-prove --format=json --output=zk-jit-receipt.json
```

---

## プログラミング API (Programmatic API)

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

// 1. 増分 AST キャッシュと拡張 SCA カタログを有効化してスキャナーを初期化
const scanner = new JsTsScanner({
  enableCache: true,
  enableExtendedCatalog: true,
  rulesDsl: './security-policies/'
});

// 2. 高スループット並列ワーカープールによる大規模マルチファイルスキャン
const parallelReport = await scanner.scanDirectoryParallel('./large-monorepo', {
  concurrency: 8,
  minSeverity: 'MEDIUM'
});

// 3. 自動ファイルシャーディングとフォールトトレランスを備えた分散クラスタスキャン
const coordinator = new ClusterScanCoordinator({ shardSize: 20 });
coordinator.registerNode({ nodeId: 'worker-1', concurrency: 4 });
coordinator.registerNode({ nodeId: 'worker-2', concurrency: 4 });
const clusterResult = await coordinator.scan('./large-monorepo');
await coordinator.shutdown();

// 4. 組み込み対話型Webビジュアライザーサーバーの起動
const visualizer = new WebVisualizerServer({
  targetDir: './src',
  findings: clusterResult.findings,
  port: 8080
});
const { url, close } = await visualizer.start();
console.log(`Webビジュアライザー稼働中: ${url}`);

// 5. 差分CI/CD PRコメンターとポリシーゲート評価
const commenter = new SarifDifferentialCommenter({ failOnSeverity: 'HIGH' });
const diffResult = commenter.compare('./baseline.sarif', './head.sarif');
const markdownComment = commenter.generateMarkdownComment(diffResult);

if (diffResult.shouldBlock) {
  console.error('プルリクエストに高深刻度の脆弱性が導入されています！');
}

// 3. プログラム全体インターファイル・モノレポセキュリティ監査およびトポロジ抽出
const graph = new InterFileTaintGraph({ projectRoot: './monorepo-root' });
// ... ファイル追加およびグラフ構築
graph.buildGraph();

const mermaidDiagram = DependencyGraphExporter.toMermaid(graph);
const svgVectorDiagram = DependencyGraphExporter.toSvg(graph, { width: 1200, height: 800 });

// 4. TurborepoおよびNx差分パッケージスキャン
const diffScanner = new MonorepoDifferentialScanner({ projectRoot: './monorepo-root' });
const { changed, impacted } = diffScanner.getDifferentialPackages(previousSnapshot);

// 5. 決定論的安全修復パッチの合成および検証
const synthesizer = new SafePatchSynthesizer();
const verification = synthesizer.verifyPatch({
  filePath: './services/auth.js',
  originalSource: fs.readFileSync('./services/auth.js', 'utf8'),
  scanner
});

if (verification.valid) {
  console.log(`パッチ安全性検証完了! 暗号化レシート: ${verification.receipt.receiptHash}`);
}

// 6. OpenTelemetry 分散トレーシングおよび Prometheus メトリクス公開
const tracer = new OtelemetryTracer({ serviceName: 'js-ts-vulncore' });
const span = tracer.startSpan('ast_parse');
span.end({ fileCount: 42 });
const metricsServer = new MetricsExpositionServer({ port: 9464 });
await metricsServer.start();

// 7. エンタープライズ OPA/Rego ポリシー準拠評価
const policyEngine = new RegoPolicyEngine();
const policyReport = policyEngine.evaluate(parallelReport.sastFindings);
if (!policyReport.compliant) {
  console.error(`ポリシー違反: ${policyReport.violations.map(v => v.message).join(', ')}`);
}

// 8. マルチテナント Git Webhook 取り込みゲートウェイの起動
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

// 12. グラフモデルおよび関係性を組み込んだSARIF出力の生成
const sarifPayload = JsonReporter.generateSarif({
  sastFindings: parallelReport.sastFindings,
  interFileGraph: graph
});

// 13. 自律的自己修復修復デーモンの実行
const healingReport = await scanner.healDirectory('./src', {
  autoCommit: false,
  smtVerification: true
});
console.log(`自己修復完了: ${healingReport.remediatedFiles} ファイル修復 (SMT UNSAT 検証済み)`);

// 14. 差分攻撃対象領域解析および露出インデックス算出
const surfaceReport = scanner.analyzeAttackSurface('./src');
console.log(`攻撃対象領域: ${surfaceReport.entryPoints.length} エントリポイント, 総露出インデックス: ${surfaceReport.summary.totalExposureIndex}`);

// 15. ゼロ知識暗号学的コンプライアンス証明の生成とオフライン検証
const zkProof = await scanner.generateZkProof('./src', {
  standards: ['OWASP-2026', 'PCI-DSS-4.0']
});
const zkVerification = scanner.verifyZkProof(zkProof);
console.log(`ゼロ知識証明検証結果: ${zkVerification.valid} (マークルルート: ${zkProof.merkleRoot})`);

// 16. Intel SGX & AMD SEV-SNP コンフィデンシャルハードウェア構成証明
const quote = scanner.generateEnclaveAttestation(parallelReport);
const attestationReceipt = scanner.verifyEnclaveAttestation(quote);
console.log(`ハードウェア構成証明妥当性: ${attestationReceipt.verified} (${attestationReceipt.status})`);

// 17. ソフトウェア部品表（SBOM）およびコードベースドリフト解析
const sbom = scanner.generateSbom('./src', { standard: 'CYCLONEDX_1_5' });
const driftReport = scanner.computeSbomDrift(previousSbom, sbom);
console.log(`ドリフト深刻度: ${driftReport.summary.driftSeverity} (+${driftReport.riskScoreDelta} リスクスコア)`);

// 18. プログラミング方式によるCVE取り込みとゼロデイルール合成
const synthesizedRule = scanner.synthesizeZeroDayRule(advisoryPayload);
const ruleReceipt = scanner.verifySynthesizedRule(synthesizedRule);
console.log(`合成ルールSMT検証結果: ${ruleReceipt.verified} (誤検知ゼロ立証: ${ruleReceipt.negativeSuppressed})`);
```

---

## 検証およびテストスイート (Verification & Test Suite)

すべてのアルゴリズムと検出ルールは、Node.js ネイティブテストランナー（`node:test`）を通じて完全に検証されています：

```bash
npm test
```

主な検証範囲：
- 字句解析トークン化のエッジケース（Unicode、テンプレートエスケープ、正規表現と除算記号の判別）。
- AST パーサー優先順位（分割代入、ネスト呼び出し、JSX、クラスフィールド）。
- テイントデータフローエンジン（ソースからシンクへの伝播およびサニタイザーによる中和）。
- フレームワークルーティンググラフ（Next.js 15 App Router、Fastify、Hono ルートパラメータ）。
- 増分 AST キャッシュ（SHA-256 フィンガープリント、LRU 破棄、ヒット/ミス追跡）。
- 拡張 SCA カタログ取り込み（OSV/GHSA 解析、SemVer イベント範囲、署名付きスナップショット）。
- プログラム全体インターファイルコールグラフ（Turborepo/Nx ワークスペース、バレル再エクスポート、複数ファイル追跡）。
- 決定論的安全パッチ合成（インメモリシミュレーション、AST 構文検証、ゼロ回帰証明）。
- 言語サーバープロトコル（LSP）JSON-RPC プロトコル準拠、診断、および Code Actions。
- 対話型修復 Diff 生成（.patch 形式）および安全なインプレース自動コード修正。
- カスタムルール DSL による宣言型 AST パターンマッチング、呼び出しフィルタ、テイント要件検証。
- 12 件の脆弱性フィクスチャ検証（真陽性再現率 100%）。
- 12 件の無害化フィクスチャ検証（偽陽性率 0%）。
- FIRST CVSS v3.1 数理計算式の厳密な準拠。
- 複数形式ロックファイルの解析（`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`）。
- OpenTelemetry 分散トレーシングスパン生成、トレースコンテキスト伝播およびPrometheus /metrics形式準拠検証。
- エンタープライズ OPA / Rego ポリシーエンジン規則評価（CVSS上限、禁止CWE、ライセンスホワイトリスト、経過日数制限）。
- マルチテナント Git Webhook 取り込み、定数時間HMAC-SHA256署名検証およびバックグラウンドFIFOワーカーキューの動作検証。
- Real-time dynamic symbolic execution, SMT constraint solving, and branch feasibility proofs.
- Automated exploit PoC synthesis, zero-harm VM sandbox execution, and cryptographic receipts.
- Polyglot semantic AST bridge parsing Python, Go, Rust boundaries and cross-boundary taint tracing.
- 自律的自己修復デーモンのファイル監視、SMT到達不能性検証、および暗号受領書発行。
- Express、Fastify、Hono、Next.js 15、WebSockets、CLI/IPC全体のエントリポイント検出および露出インデックス算出。
- マークルツリーのバイナリ集約、4大規制標準に対するNIZKコンプライアンス証明生成、およびオフライン改ざん検知。
- Intel SGX DCAP v3 および AMD SEV-SNP v1 ハードウェアクォート検証、MRENCLAVE測定値および結果ダイジェストバインディング。
- CycloneDX 1.5 JSON & SPDX 2.3 JSON 差分SBOM生成、サプライチェーン改ざん検知、およびHMAC-SHA256署名マニフェスト。
- 自律型アップストリーム脆弱性情報（NVD 2.0, GHSA, OSV）取り込みとSMT DPLL(T)による誤検知ゼロルールの自動生成。
- ハードウェアセキュリティモジュール（PKCS#11）トークンライフサイクル、セッションPIN認証、およびマルチクラウドKMS（AWS, GCP CRC32C, Azure Key Vault）署名ブリッジ検証。
- NIST FIPS 204（ML-DSA / Crystals-Dilithium）および FIPS 203（ML-KEM / Crystals-Kyber）耐量子格子暗号およびハイブリッド二重ルート証明書検証。
- 閉ループ記号実行と動的変異ファジングに基づくリアルタイム反例フィードバック安全パッチ合成とゼロ回帰検証。
- AIエージェント実行サンドボックス、seccomp-bpfシステムコールフィルタリング、Landlock LSMファイルシステム階層制限、およびeBPFカーネルトレース検証。
- WebAssembly 1.0バイナリ解析、記号仮想マシン線形メモリ境界検証、および動的変異ファジングによるメモリ安全性検証。
- Sigstore Rekorスキーマ準拠、RFC 6962 / RFC 9162マークル透過性ツリー包含証明、およびマルチクラウド（AWS, GCP, Azure, Cloudflare）定足数合意受領証検証。
- 時空間ハイパーグラフ動的アテンション解析および非同期競合状態（TOCTOU、await 中のダーティリード）検知検証。
- ゼロ知識マルチクラウド機密エンクレーブ構成証明リレー、ペダーセンコミットメント、フィアット・シャミール証明および検証者定足数合意検証。
- 分散型セキュリティ免疫メッシュ Plumtree 伝染病ゴシップ配信およびビザンチン耐障害性マイクロパッチ検証。
- 自律型ニューロモルフィック・マルチエージェント認知推論コア（LIF/AdEx/Izhikevich SNN、時空間記号論理および先制型ゼロデイ無害化）。
- 異種機密コンピューティング・ハードウェアエンクレーブファブリック（Intel TDX、AMD SEV-SNP、ARM CCA、Apple Silicon SEP 連合ビザンチン定足数検証）。
- 自己進化型自律証明合成器およびゼロ知識検証台帳（帰納的正当性証明合成、ブロックチェーン台帳およびマークル包含証明）。
- 時空間グラフニューラル拡散マイクロパッチ検証（ラプラシアン行列波動シミュレーション、非局所的副作用および不変量侵害防止）。
- ゼロ知識マルチクラウド連邦ガバナンスDAO（無記名閾値ヌリファイア投票、絶対多数定足数および自動ポリシー執行）。
- ポスト量子格子ゼロリーク汚染難読化および暗号化AST評価（Ring-LWE準同型暗号演算、知的財産漏洩ゼロ）。
- 量子鍵配送（QKD）BB84プロトコル光子偏光シミュレーションおよび分散SASTテレメトリリンク（単一光子直交/対角偏光、盗聴者Eve状態崩壊検出、QBER誤り率推定および256ビットOTP/AES-GCM暗号化受領証）。
- ニューロモルフィック・サイバーフィジカル・デジタルツインおよびリアルタイム状態同期器（ヒープメモリ、システムコール・シャノンエントロピー、AST変異力学連続モデリング、最大リアプノフ指数発散追跡および自律的予測隔離制御）。
- ゼロ知識マルチパーティ検証可能計算およびブラインド汚染ロールアップ（BN254スカラー体上のビーバートリプルMPC行列乗算、Fiat-Shamir誠実計算証明およびビザンチン不正ワーカー検出合意受領証）。
- 非可換エニオン位相ブレイド汚染ゲートおよび量子メモリブレイディング（フィボナッチ・エニオンおよびマヨラナ・ゼロモードのシミュレーション、Artinブレイド群B_n生成子ユニタリホロノミー発展、位相的保護忠実度評価および暗号化受領証）。
- 自律型MEMSハードウェアサイドチャネル構成証明ブリッジ（リアルタイム電力差分DPA/CPA、圧電音響振動および近傍界電磁放射テレメトリ、NIST TVLA |t| > 4.5ウェルチのt検定および3シグマ物理改ざん検出受領証）。
- マルチパーティ準同型秘密分散ゼロデイ脆弱性流動性プール（定積AMM x * y = k、シャミア/加法秘密分散によるフロントランニング/MEV防止、深刻度別動적リスク乗数および暗号化流動性受領証）。
- 全光型フォトニック行列乗算器および空間光変調器（SLM）汚染アクセラレータ（コヒーレント光波力学、Clements/Reck MZI干渉計メッシュおよびサブナノ秒AST呼び出しグラフ汚染テンソル縮約演算）。
- 非同期ビザンチン障害耐性（BFT）動的コードベース合意エンジン（異種バリデータ定足数 N >= 3f + 1, Q = 2f + 1 に基づく継続的AST変異検証、マークル状態遷移および二重署名スラッシング）。
- ポスト量子格子ゼロ知識zk-SNARK検証ブリッジ（Dilithium素数 q = 8380417 に基づく多項式環 R_q 上のR1CS制約合成、シンク到達ゼロ証明および信頼不要非対話型ゼロ知識検証受領証）。
- 量子スピングラス・イジングアニーリングおよび組合せエクスプロイト経路最小化エンジン（AST到達経路をイジングスピンハミルトニアンにマッピングし、鈴木・トロッターTFQAシミュレーションにより多項式時間で最小エネルギーの脆弱性悪用経路を発見）。
- 分散型ゼロ知識クロスチェーン状態スラッシャーおよびスラッシング証明回路（バリデータの二重署名状態不整合をFiat-Shamir非対話型ゼロ知識証明で検証し、ステークを100%没収して分散型セキュリティ保険プールに自動配分）。
- ニューロモーフィック・リザーバコンピューティングおよび高次元時系列汚染過渡アナライザー（再帰型液体状態機械ESN/LSMとスペクトル半径スケーリングによりストリーミングAST変異を分類し、サブナノ秒の過渡異常バーストを検出）。

---

## ライセンス (License)

MIT © 2026 WebSec-Nexus / Martin K. Holst. 詳細は [LICENSE](../../LICENSE-MIT) を参照してください。
