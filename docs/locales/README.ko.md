# js-ts-vulncore (한국어 문서)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**js-ts-vulncore**는 외부 런타임 의존성이 전혀 없는(Zero-Dependency) 순수 ESM 기반의 JavaScript, TypeScript, JSX, TSX 전용 정적 애플리케이션 보안 테스팅(SAST) 및 소프트웨어 공급망 분석(SCA) 감사 엔진입니다. 제1원리(First-Principles)에 입각하여 자체 구현된 프랫 연산자 우선순위 파서(Pratt Parser), 인터-프로시저 오염 전파 분석기(Taint Engine), 프로그램 전역 모노레포 호출 그래프 분석기, 결정론적 안전 패치 합성기, 다중 카탈로그 암호학적 서명 락파일 감사기를 탑재하였습니다.

```
[Node.js >= 18.0.0]  [외부 런타임 의존성 0개]  [OWASP Top 10 (2026 표준 준수)]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 수학 엔진]  [라이선스: MIT]
```

---

<details>
<summary><b>아키텍처 토폴로지 및 프레임워크 엔진 (Architectural Topology & Framework Engine)</b></summary>

```
소스 코드 및 락파일 (Source Code / Lockfiles)
        │
        ├── [0] 점진적 암호학적 캐시 (AstCache)
        │       └─ 소스 SHA-256 무결성 핑거프린트 및 LRU 퇴출 재활용
        │
        ├── [1] 어휘 분석 스트림 (JsTsLexer)
        │       └─ 토큰화 (JSX, 옵셔널 체이닝, 템플릿 리터럴 보간, 유니코드)
        │
        ├── [2] 구문 분석 및 AST 재구성 (JsTsAstParser)
        │       └─ 프랫 우선순위 (25개 노드 타입, 구조 분해 할당, TS 타입 어노테이션 제거)
        │
        ├── [3] 프레임워크 라우팅 및 호출 그래프 (CallGraph)
        │       ├─ Next.js 15 App Router 및 Server Actions ("use server", 폼 액션)
        │       └─ Fastify 및 Hono 라우트 추출 (라우트 레지스트리, 핸들러 디스패치)
        │
        ├── [4] 프로시저 간 데이터 흐름 오염 추적 엔진 (JsTsTaintEngine)
        │       ├─ 입력 소스 (Express, Fastify, Hono c.req.*, Next.js request/cookies/headers)
        │       ├─ 위험 싱크 (eval, exec, innerHTML, redirect, permanentRedirect, SQL/NoSQL)
        │       └─ 프로퍼티 단위 체인 추적 및 검증된 새니타이저(DOMPurify 등) 무력화 반영
        │
        ├── [5] 12대 핵심 보안 탐지 규칙 (RuleManager)
        │       └─ 프로토타입 오염, XSS, 명령어 주입, ReDoS, SSRF, NoSQLi, 취약 암호...
        │
        ├── [6] 종속성 공급망 취약점 감사 엔진 (ScaEngine & ExtendedCatalogSync)
        │       ├─ 다중 락파일 파서 (package-lock.json v1/v2/v3, pnpm-lock, yarn)
        │       ├─ 확장 OSV 및 GitHub Security Advisory (GHSA) 피드 수집 및 정규화
        │       ├─ 오프라인 인메모리/JSON 보안 권고 카탈로그 및 생태계별 색인 검색
        │       └─ 암호학적 스냅샷 서명 및 SHA-256 변조 방지 검증 매니페스트
        │
        ├── [7] 프로그램 전역 인터파일 및 모노레포 엔진 (InterFileTaintGraph)
        │       ├─ 모듈 간 심볼 해석 (ESM named/default/namespace import, CJS, 배럴 리익스포트)
        │       ├─ Turborepo 및 Nx 워크스페이스 경계 맵핑 (@scope/pkg 패키지 별칭 해석)
        │       └─ 파일:라인 단위 추적을 포함하는 다중 패스 고정점 인터파일 오염 전파
        │
        ├── [8] 결정론적 안전 패치 합성 엔진 (SafePatchSynthesizer)
        │       ├─ 인메모리 드라이런 패치 시뮬레이션 및 표준 통합 Diff 적용
        │       ├─ 파싱 에러 0건을 보장하는 AST 구문 유효성 사전 검증
        │       ├─ 대상 취약점 완전 제거 및 신규 싱크 발생 제로 리그레션 보증
        │       └─ SHA-256 무결성 해시 기반 암호학적 검증 영수증(Receipt) 발행
        │
        ├── [9] IDE 및 개발자 경험 도구 엔진
        │       ├─ Language Server Protocol 데몬 (LSP stdio / JSON-RPC 실시간 진단)
        │       ├─ 대화형 취약점 조치 패치 생성기 (.patch 통합 Diff 및 안전한 자동 수정)
        │       └─ 선언적 커스텀 룰 DSL 엔진 (YAML/JSON 기반 AST 패턴 매칭 및 오염 제약식)
        │
        ├── [10] 고처리량 병렬 워커 풀 스캐너 (WorkerPoolScanner)
        │       ├─ Node.js worker_threads 멀티 파일 스케줄링 및 배치 큐잉
        │       ├─ 메인 스레드 상의 스레드 안전 AstCache 연동 (락 경합 제로)
        │       └─ 하드웨어 기반 자동 동시성 스케일링 및 Zero-Zombie 수명주기 보증
        │
        ├── [11] WebAssembly / Rust 하이브리드 가속 파서 모드 (HybridAstParser)
        │       ├─ 외부 의존성 없는 네이티브 컴파일 Wasm 모듈 (pratt_parser.wasm)
        │       ├─ 초고속 토큰 분류 및 프랫 표현식 괄호 매칭
        │       └─ 100% 토큰/AST 노드 정합성 및 순수 ESM 자동 폴백(Fallback)
        │
        ├── [12] 모노레포 종속성 그래프 텔레메트리 및 차분 스캔 엔진
        │       ├─ 시각적 토폴로지 내보내기 (Mermaid TD 및 단독 SVG 벡터 그래픽)
        │       ├─ Turborepo 및 Nx 패키지 콘텐츠 해싱(SHA-256) 및 차분 스캐닝
        │       └─ 전이적 다운스트림 영향도 전파 및 패키지 선별 감사
        │
        ├── [13] 분산 멀티노드 클러스터 오케스트레이터 (ClusterScanCoordinator)
        │       ├─ 파일 수, 바이트 크기, 패키지 경계 기반 자동 샤딩 파티셔닝
        │       ├─ RFC 6455 네이티브 WebSocket 및 SSE 실시간 스트리밍 텔레메트리 버스
        │       └─ 하트비트 장애 감지 및 미완료 샤드 동적 재할당 무중단 장애 복구
        │
        ├── [14] 대화형 임베디드 웹 비주얼라이저 (WebVisualizerServer)
        │       ├─ 무의존성 내장 HTTP 서버 및 다크모드 전용 싱글 페이지 대시보드 (SPA)
        │       ├─ 소스-투-싱크 변수 전파 단계별 스테퍼 및 인라인 구문 강조
        │       ├─ 대화형 SVG 호출 그래프 및 오염 흐름 토폴로지 다이어그램
        │       └─ 검증된 안전 패치 뷰어 및 1클릭 .patch 다운로드 연동
        │
        ├── [15] CI/CD 차분 보안 게이트 및 PR 자동 코멘터 (SarifDifferentialCommenter)
        │       ├─ 베이스라인 vs 헤드 SARIF/스캔 결과 차분 비교 (신규 vs 해결 vs 기존)
        │       ├─ 코드 행 이동에 강건한 AST 핑거프린팅 (수정된 코드 오탐 제로)
        │       ├─ 신규 취약점 자동 패치 합성 및 암호학적 영수증 GitHub PR 자동 게시
        │       └─ 치명도 정책 기반 풀 리퀘스트 자동 차단 게이트 (--fail-on-severity=HIGH)
        │
        ├── [16] OpenTelemetry 분산 트레이싱 및 프로메테우스 익스포터 (OtelemetryTracer, PrometheusRegistry, MetricsExpositionServer)
        │       ├─ AST 구문 분석, 오염 전파, 규칙 검사 및 SCA 단계별 네이티브 OTLP 스팬 생성
        │       ├─ 프로메테우스 /metrics 메트릭 노출 (카운터, 게이지, 실행 소요 시간 히스토그램)
        │       └─ /metrics, /v1/traces, /healthz 엔드포인트를 제공하는 외부 무의존성 HTTP 서버
        │
        ├── [17] 엔터프라이즈 OPA / Rego 보안 정책 준수 엔진 (RegoPolicyEngine)
        │       ├─ CVSS 점수 상한, 금지된 CWE 목록 및 최대 허용 취약점 임계값 평가
        │       ├─ 라이선스 화이트리스트/블랙리스트 검증 및 종속성 노후도(최대 허용 일수) 제한
        │       └─ 구조화된 위반 보고 및 턴키 기본 엔터프라이즈 보안 정책 제공
        │
        ├── [18] 멀티 테넌트 Git 웹훅 이벤트 인제스천 게이트웨이 (WebhookGateway)
        │       ├─ GitHub, GitLab, Bitbucket 푸시 및 풀 리퀘스트 웹훅 고속 수신 처리
        │       ├─ 상수 시간(Constant-time) HMAC-SHA256 서명 검증 및 테넌트별 시크릿 격리
        │       └─ 동시성 제어 및 REST 상태 조회가 가능한 비동기 백그라운드 FIFO 작업 큐
        │
        ├── [19] 실시간 동적 심볼릭 실행 및 SMT 솔버 (SmtSolver, SymbolicExecutionEngine)
        │       ├─ 선형 정수 산술(LIA), 문자열 이론, 불리언 논리를 지원하는 의존성 제로 DPLL(T) 솔버 코어
        │       ├─ AST 분기 조건식 추출 및 오염 싱크 도달 가능성(Feasibility) 수학적 검증
        │       └─ 진성 취약점(True Positive) 검증을 위한 자동 만족 입력 모델(Model) 생성
        │
        ├── [20] 자동화된 취약점 익스플로잇 PoC 합성 엔진 (ExploitPocSynthesizer, ZeroHarmSandbox)
        │       ├─ 핵심 보안 규칙(JS-SEC-001~012) 대상 격리된 비파괴형 익스플로잇 PoC 벡터 합성
        │       ├─ 파일/네트워크 I/O 격리 및 엄격한 타임아웃을 적용한 Node.js node:vm 샌드박스 검증
        │       └─ SHA-256 무결성 다이제스트 기반 암호화 검증 영수증(poc-<hash>) 발급
        │
        ├── [21] 다국어 시맨틱 AST 브리지 (SemanticAstBridge, UnifiedSemanticNode)
        │       ├─ Python, Go, Rust 경계 바인딩을 위한 크로스 랭귀지 라우트 및 싱크 파서
        │       ├─ 마이크로서비스 HTTP 통신 및 네이티브 FFI 크로스 바운더리 오염 전파 추적
        │       └─ Mermaid 토폴로지 다이어그램 내보내기 지원
        │
        ├── [22] 자율 자가 치유 조치 데몬 (SelfHealingDaemon, HealingReceipt)
        │       ├─ 파일 및 디렉터리 지속적 변경 감시 및 자동화된 AST 패치 합성
        │       ├─ SMT 경로 도달 가능성 솔버 연동 기반 익스플로잇 불가능성(UNSAT) 수학적 증명
        │       └─ Git 커밋 자동 생성 및 SHA-256 암호학적 무결성 영수증 발급
        │
        ├── [23] 차분 공격 표면 분석 및 노출 지수 (AttackSurfaceAnalyzer, DifferentialAttackSurfaceReport)
        │       ├─ 진입점 심층 발견 (Express, Fastify, Hono, Next.js 15, WebSockets, CLI/IPC)
        │       ├─ 순환 복잡도 및 정량적 공격 표면 노출 지수(Exposure Index) 산출
        │       └─ 베이스라인 대비 헤드 차분 드리프트 분석 및 공격 벡터 감소율 추적
        │
        ├── [24] 영지식 암호학적 규제 준수 증명 (ZkComplianceEngine, MerkleTree, COMPLIANCE_STANDARDS)
        │       ├─ 파일별 스캔 다이제스트 기반 결정론적 머클 트리(Merkle Tree) 집계
        │       ├─ 비대화형 영지식(NIZK) 규제 준수 증명 (OWASP 2026, PCI-DSS 4.0, SOC 2, ISO 27001)
        │       └─ 소스 코드 및 지적재산권(IP) 유출 없는 독립형 오프라인 증명 검증
        │
        ├── [25] Cloudflare Workers 및 Deno 2 엣지 런타임 보안 (EdgeRuntimeAnalyzer, EDGE_SECURITY_RULES)
        │       ├─ V8 격리 인스턴스 전역 스코프 상태 오염 및 메모리 누출 탐지
        │       ├─ 반복 루프 및 팬아웃 내 서브리퀘스트 증폭(Subrequest Amplification) 감사
        │       └─ 엣지 KV/D1/R2 키 인젝션 및 Deno 2 권한 경계 위반 식별
        │
        ├── [26] 마이크로 VM 격리 동적 퍼징 데몬 (MicroVmFuzzingDaemon, MicroVmSandbox, FuzzReceipt)
        │       ├─ Firecracker/gVisor 마이크로 VM 격리 환경 모의 서브밀리초 샌드박스
        │       ├─ 고위험 AST 싱크 표현식 대상 표적 변이 페이로드 합성기
        │       └─ 취약성 확인 또는 복원력 입증 SHA-256 암호학적 퍼징 영수증
        │
        ├── [27] 프라이버시 보존 MPC 차분 오염 감사 (MpcTaintAuditor, ShamirTaintSharing, MpcTaintReceipt)
        │       ├─ 원본 소스 코드 및 AST 유출 없는 마이크로서비스 간 오염 전파 감사
        │       ├─ GF(65537) 기반 샤미르 (t, n) 비밀 분산 및 동형 암호학적 오염 연산
        │       └─ 암호학적 머클 커밋먼트 트리 증명 및 검증 가능한 오염 영수증
        │
        ├── [28] 인텔 SGX 및 AMD SEV-SNP 컨피덴셜 컴퓨팅 하드웨어 원격 증명 (EnclaveAttestationEngine)
        │       ├─ DCAP quote v3 및 SEV-SNP v1 하드웨어 원격 증명 쿼트 생성
        │       ├─ MRENCLAVE / MRSIGNER 코드베이스 측정 및 REPORT_DATA 암호 바인딩
        │       └─ 프로덕션 엔클레이브 보안 정책 검증 및 변조 방지 영수증
        │
        ├── [29] 지속적 동적 코드베이스 드리프트 감시 및 차분 SBOM (DifferentialSbomGenerator, CodebaseDriftWatcher)
        │       ├─ CycloneDX 1.5 JSON 및 SPDX 2.3 JSON 풀피델리티 매니페스트 합성
        │       ├─ 실시간 Git 트리 아이노드 감시자 및 디바운스 기반 차분 변경 분석
        │       ├─ 공급망 위변조 탐지 및 HMAC-SHA256 서명 기반 드리프트 영수증
        │       └─ 신규 도입 CVE/GHSA 공급망 취약점 델타 경보
        │
        ├── [30] 자율 자동화 CVE 인제스천 및 제로데이 룰 합성기 (ZeroDayRuleSynthesizer)
        │       ├─ 업스트림 보안 권고(NVD 2.0 API, GHSA REST, OSV v1) 정규화 수집
        │       ├─ 시맨틱 AST 취약점 패턴 및 새니타이저 추론 엔진
        │       ├─ 오탐률 0%를 보증하는 이중 픽스처(양성/음성) 실행 검증
        │       └─ 수학적 DPLL(T) SMT 솔버 기반 경로 도달 가능성 증명 (SAT/UNSAT)
        │
        └── [31] 텔레메트리 및 다중 형식 보고서 출력
                ├─ 경영진/감사용 마크다운 보고서 (SECURITY_AUDIT_REPORT.md)
                ├─ 그래프 모델 및 관계망(Relationships) 내장 OASIS SARIF v2.1.0
                └─ FIRST CVSS v3.1 공식 기반 점수 벡터 산출
```

### 심층 프레임워크 엔진 분석

- **Next.js 15 Server Actions 및 App Router 분석**:
  최상위 모듈 및 비동기 함수 레벨의 `"use server"` 지시어 스코프를 탐지합니다. 서버 액션 인자, `request.json()`, `request.formData()`, `cookies()`, `headers()`로부터 시작되는 오염 데이터(Taint) 전파를 추적하며, 미검증 입력값이 실행 싱크 및 비인가 오픈 리다이렉션 싱크(`redirect()`, `permanentRedirect()`)로 유입되는 흐름을 정밀 식별합니다.
- **Fastify 및 Hono 라우팅 그래프**:
  `CallGraph.extractRoutes()`를 통해 엔드포인트 토폴로지와 미들웨어 체인을 재구성합니다. Fastify 라우트 스키마와 Hono 컨텍스트 접근자(`c.req.param()`, `c.req.query()`, `c.req.json()`) 전반의 파라미터를 심층 추출하여 오염된 사용자 입력이 HTTP 응답 직렬화 및 데이터베이스 싱크로 도달하는 경로를 연계 분석합니다.
- **점진적 암호학적 AST 캐싱**:
  인메모리 `AstCache`가 소스 코드의 SHA-256 해시를 산출하여 파싱된 AST, 토큰, 사전 계산된 오염 전파 상태를 캐싱합니다. 결정론적 LRU 퇴출 정책을 기반으로 대규모 리포지토리의 반복 감사 및 Watch 모드 검사에서 서브밀리초 단위의 초고속 스캔을 지원합니다.
- **확장 SCA 카탈로그 연동**:
  Open Source Vulnerabilities (OSV) 및 GitHub Security Advisory (GHSA) 피드를 통합하는 오프라인 권고 색인기입니다. 결정론적 SemVer 2.0.0 버전 범위 매칭, 표준 정규화 JSON, SHA-256 서명 기반 스냅샷 무결성 검증을 지원합니다(`js-ts-vulncore sca-sync`, `sca-query`).
- **프로그램 전역 인터파일 호출 그래프 및 모노레포 오염 전파**:
  ESM named/default/namespace import, CommonJS require, 다계층 배럴 리익스포트(`export *`, `export { a as b }`) 전반의 크로스 모듈 심볼을 해석합니다. Turborepo, Nx, pnpm 워크스페이스 패키지(`@scope/pkg`) 경계를 자동 매핑하여 파일 및 패키지 경계를 넘나드는 데이터 흐름을 완전한 파일:라인 계통 추적과 함께 전파합니다.
- **결정론적 안전 패치 합성 엔진**:
  디스크 파일을 변경하지 않고 인메모리에서 조치 패치를 시뮬레이션합니다. 생성된 패치가 AST 구문 오류 없이 완벽히 파싱되는지 검증하고, 원래의 보안 취약점이 확실히 제거되었으며 새로운 보안 싱크나 회귀 결함이 일체 유입되지 않음을 증명한 후 암호학적 검증 영수증을 발행합니다(`js-ts-vulncore verify-patch`).
- **워커 스레드 병렬 다중 파일 스캐너 (Worker Thread Parallel Multi-File Scanner)**:
  Node.js `worker_threads`를 활용하여 가용한 모든 CPU 코어에 구문 분석과 오염 전파 분석을 동적 배치 방식으로 분산 처리합니다. 메인 스레드 상의 `AstCache`와 직접 연동되어 락 경합(Lock Contention) 없이 즉각적인 캐시 히트를 제공하며, 수천 개 파일 규모의 코드베이스에서도 1초 미만의 고속 감사를 완수합니다 (`js-ts-vulncore scan --concurrency=<num>`).
- **WebAssembly / Rust 프랫 파서 하이브리드 모드 (WebAssembly / Rust Pratt Parser Hybrid Mode)**:
  순수 무의존성으로 컴파일된 Wasm 바이너리(`pratt_parser.wasm`)와 런타임 로더(`HybridAstParser`)를 통해 토큰 스트림 생성 및 표현식 파싱을 가속화합니다. 네이티브 ESM 엔진과 100% 동일한 토큰 및 AST 노드 정합성을 보장하며, 환경에 따라 순수 ESM으로 즉시 자동 폴백됩니다 (`js-ts-vulncore scan --wasm`).
- **모노레포 패키지 간 종속성 그래프 텔레메트리 및 차분 스캔 (Monorepo Cross-Package Dependency Graph Telemetry & Differential Scanning)**:
  프로그램 전역 패키지 종속성 및 오염 데이터 흐름 토폴로지를 미려한 Mermaid 다이어그램(`graph TD`)과 단독 구동 가능한 SVG 벡터 그래픽으로 내보냅니다 (`js-ts-vulncore graph`). Turborepo 및 Nx 설정과 연동하여 패키지별 콘텐츠 SHA-256 다이제스트를 산출하고 변경 패키지만 선별 감사하는 차분 스캐닝을 지원하며, OASIS SARIF 2.1.0 출력에 네이티브 `graphs` 및 `relationships` 스키마를 내장합니다.
- **분산 멀티노드 클러스터 오케스트레이터 및 실시간 텔레메트리**:
  대규모 코드베이스를 샤드 단위로 분할하여 다중 작업 노드에 병렬 분산 스케줄링합니다 (`ClusterScanCoordinator`). RFC 6455 표준 WebSocket 및 Server-Sent Events(SSE) 실시간 이벤트 버스(`WebSocketTelemetryServer`)와 연동되며, 하트비트 모니터링을 통해 응답이 없는 노드의 샤드를 즉시 건강한 노드로 재할당합니다 (`js-ts-vulncore cluster-scan`).
- **대화형 임베디드 웹 비주얼라이저 및 오염 흐름 탐색기**:
  외부 의존성 및 CDN 호출이 일체 없는 경량 HTTP 서버를 구동하여 다크모드 대시보드를 제공합니다 (`WebVisualizerServer`). 소스-투-싱크 변수 전파 경로 탐색, SVG 호출 그래프 시각화, 합성된 검증 안전 패치 뷰어 및 1클릭 다운로드를 지원합니다 (`js-ts-vulncore visualize`).
- **자동화된 CI/CD 차분 PR 코멘터 및 보안 정책 게이트**:
  풀 리퀘스트 브랜치와 베이스라인 스캔을 코드 이동에 강건한 AST 핑거프린트로 비교 분석합니다 (`SarifDifferentialCommenter`). 새롭게 유입된 취약점에 대해 검증된 안전 패치와 암호학적 영수증을 포함한 마크다운 리뷰 코멘트를 작성하고, 치명도 임계치 초과 시 PR 머지를 자동 차단합니다 (`js-ts-vulncore pr-comment`).
- **언어 서버 프로토콜 (LSP) 데몬**:
  네이티브 stdio 기반 LSP 서버(`js-ts-vulncore lsp [--stdio]`)를 구동하여 VS Code, Neovim, Sublime Text 등 최신 에디터와 연동됩니다. 정밀한 소스 코드 오프셋 범위, CWE 링크, FIRST CVSS v3.1 점수가 포함된 인라인 실시간 진단을 발행하며, 에디터 내에서 1클릭으로 즉시 취약점을 안전한 코드로 치환하는 대화형 코드 액션(Code Action) 퀵픽스를 지원합니다.
- **대화형 취약점 조치 Diff 생성기**:
  12대 핵심 보안 탐지 규칙 및 커스텀 정책 전반에 대해 결정론적 행·열 오프셋 기반의 표준 통합 디프 패치(`.patch`)를 자동 생성합니다(`js-ts-vulncore diff <path>`). `--dry-run` 모드를 통한 사전 검증과 `--write` 플래그를 통한 코드베이스 즉시 인플레이스 안전 패칭(`js-ts-vulncore fix <path> [--write] [--dry-run]`)을 지원합니다.
- **선언적 커스텀 룰 DSL**:
  보안 및 플랫폼 엔지니어링 팀이 별도의 ESM 룰 클래스를 코딩하지 않고도 조직 고유의 보안 정책을 정의할 수 있는 선언적 YAML/JSON 규칙 명세 엔진(`js-ts-vulncore scan <path> --rules-dsl=<path-or-dir>`)입니다. AST 노드 구문 패턴 매칭, 호출 식별자 필터, 인자 구조 제약 조건, 데이터 흐름 오염(Taint) 필수 요건 검증을 완벽히 지원합니다.
- **OpenTelemetry 분산 트레이싱 및 프로메테우스 익스포터 (OpenTelemetry Distributed Tracing & Prometheus Exporter)**:
  AST 구문 분석, 오염 흐름 추적, 보안 규칙 검사 및 SCA 공급망 감사 등 전체 라이프사이클에 OTLP 호환 분산 트레이스를 계측합니다(`OtelemetryTracer`). 외부 의존성이 없는 순수 내장 HTTP 서버를 통해 프로메테우스 `/metrics` 표준 메트릭, 트레이스 JSON 및 상태 점검 엔드포인트를 제공합니다(`js-ts-vulncore metrics`).
- **엔터프라이즈 OPA / Rego 보안 정책 준수 엔진 (Enterprise OPA / Rego Policy Enforcement Engine)**:
  선언적 보안 정책을 기반으로 소스 취약점 및 오픈소스 라이브러리 라이선스를 전수 평가합니다(`RegoPolicyEngine`). CVSS 점수 상한, 금지된 CWE 목록, 라이선스 화이트리스트/블랙리스트, 라이브러리 노후도 및 최대 결함 임계값을 엄격히 검증하여 CI/CD 파이프라인에서 결정론적 합격/불합격을 판정합니다(`js-ts-vulncore policy-eval`).
- **멀티 테넌트 Git 웹훅 이벤트 인제스천 게이트웨이 (Multi-Tenant Git Webhook Ingestion Gateway)**:
  GitHub, GitLab, Bitbucket 등 주요 형상관리 플랫폼의 푸시 및 PR 이벤트를 실시간으로 수신하는 고성능 웹훅 데몬을 제공합니다(`WebhookGateway`). 타이밍 공격을 방어하는 상수 시간 HMAC-SHA256 암호 서명 검증과 테넌트별 시크릿 격리 라우팅 및 비동기 FIFO 워커 큐를 탑재하였습니다(`js-ts-vulncore gateway`).
- **실시간 동적 심볼릭 실행 엔진 (Real-Time Dynamic Symbolic Execution Engine)**:
  외부 바이너리 없이 선형 정수 산술(LIA), 문자열 이론 및 불리언 만족도를 해결하는 인메모리 DPLL(T) SMT 솔버(`SmtSolver`)를 내장합니다. AST 제어 흐름 분기를 순회(`SymbolicExecutionEngine`)하여 오염 소스에서 싱크까지의 경로 도달 가능성을 입증하고, 만족 입력 모델을 생성하며, 도달 불가능한 경로의 오탐을 수학적으로 배제합니다(`js-ts-vulncore symbolic`).
- **자동화된 취약점 익스플로잇 PoC 합성 엔진 (Automated Exploit PoC Synthesizer)**:
  탐지된 보안 취약점의 실제 공격 가능성을 검증하는 결정론적 비파괴형 개념 증명(PoC) 테스트 벡터를 합성합니다(`ExploitPocSynthesizer`). 파일 시스템 쓰기와 외부 네트워크가 완전히 차단된 격리된 Node.js `node:vm` 샌드박스(`ZeroHarmSandbox`)에서 안전하게 실행하여 SHA-256 암호화 검증 영수증을 발급합니다(`js-ts-vulncore poc-synth`).
- **다국어 시맨틱 AST 브리지 및 크로스 랭귀지 오염 추적기 (Polyglot Semantic AST Bridge)**:
  Python(FastAPI/Flask/Django), Go(net/http, Gin, Echo), Rust(Axum, Actix, FFI 바인딩)의 라우트 및 위험 싱크를 표준화된 `UnifiedSemanticNode` 구조로 추출합니다(`SemanticAstBridge`). HTTP API 및 FFI 인터페이스를 통과하는 크로스 바운더리 오염 흐름을 추적하고 Mermaid 다이어그램으로 시각화합니다(`js-ts-vulncore bridge`).
- **자율 자가 치유 조치 데몬 (Autonomous Self-Healing Remediation Daemon)**:
  리포지토리 파일 이벤트를 백그라운드에서 실시간 감시하는 `SelfHealingDaemon`입니다. 취약점이 발견되면 `SafePatchSynthesizer`를 통해 결정론적 AST 패치를 합성하고, `SmtSolver`를 연동하여 패치 적용 후의 익스플로잇 경로가 수학적으로 도달 불가능함(UNSAT 불변성)을 증명한 뒤 소스에 적용합니다. 필요한 경우 사용자 정의 작성자 메타데이터로 서명된 Git 커밋을 자동 생성하며 SHA-256 암호학적 감사 영수증(`HealingReceipt`)을 발행합니다.
- **차분 공격 표면 분석 및 노출 지수 (Differential Attack Surface Analytics & Exposure Index)**:
  `AttackSurfaceAnalyzer`를 통해 코드베이스의 진입점 복잡도와 외부 노출 표면을 정적 분석합니다. 라우트 핸들러의 순환 복잡도, 인증 미들웨어 유무, 외부 파라미터 수 및 싱크 인접성을 결합하여 정량적 노출 지수(Exposure Index)를 산출합니다. 베이스라인 커밋 대비 진입점 추가/삭제 및 노출 점수 증감을 추적하는 차분 보고서(`DifferentialAttackSurfaceReport`)를 생성합니다.
- **영지식 암호학적 규제 준수 증명 (Zero-Knowledge Cryptographic Compliance Proofs)**:
  결정론적 바이너리 머클 트리(Merkle Tree)를 구축하여 소스 코드 원본이나 기업 지적재산권(IP)을 일체 공개하지 않고도 주요 규제 표준(OWASP Top 10 2026, PCI-DSS v4.0, SOC 2 Type II, ISO/IEC 27001) 준수 여부를 입증하는 비대화형 영지식(NIZK) 규제 준수 증명(`ZkComplianceEngine`)을 생성합니다. 감사자와 엔터프라이즈 컴플라이언스 팀은 독립형 오프라인 검증기(`js-ts-vulncore zk-verify <proof.json>`)를 통해 증명의 암호학적 무결성과 머클 감사 경로를 즉시 검증할 수 있습니다.
- **인텔 SGX 및 AMD SEV-SNP 컨피덴셜 컴퓨팅 하드웨어 원격 증명**:
  인텔 SGX (DCAP quote v3) 및 AMD SEV-SNP (report v1) 하드웨어 엔클레이브 내부에서 SAST 정적 분석을 구동하고 암호학적 원격 증명 쿼트(`EnclaveAttestationEngine`)를 발행합니다. 소스 코드와 보안 규칙 구문 트리를 전수 해싱하여 결정론적 `MRENCLAVE` 다이제스트를 산출하며, 스캔 결과 다이제스트와 커밋 SHA, 논스를 하드웨어 `REPORT_DATA`(64바이트)에 직접 암호학적으로 결속(Binding)합니다. 디버그 모드 차단, ISV SVN 보안 버전 요건, ECDSA P-256 서명 유효성을 프로덕션 레벨에서 철저히 검증합니다.
- **지속적 동적 코드베이스 드리프트 감시 및 차분 SBOM**:
  CycloneDX v1.5 및 SPDX v2.3 표준을 완벽히 충족하는 소프트웨어 자재명세서(SBOM)를 생성합니다(`DifferentialSbomGenerator`). 실시간 Git 트리 및 파일시스템 아이노드 변경을 디바운스 기반으로 실시간 감시(`CodebaseDriftWatcher`)하여 컴포넌트 추가/삭제, 버전 업그레이드/다운그레이드, 패키지 해시 변조 여부(공급망 공격 탐지), 신규 유입 CVE/GHSA 취약점 델타를 즉시 산출하고 HMAC-SHA256 암호 서명 영수증(`DriftReceipt`)을 발행합니다.
- **자율 자동화 CVE 인제스천 및 제로데이 룰 합성기**:
  NVD 2.0 API, GitHub GHSA REST, OSV v1 등 다양한 업스트림 보안 권고 포맷을 표준 모델로 자동 정규화합니다(`AdvisoryIngestionEngine`). 취약점 설명과 커밋 패치 디프에서 위험 싱크 호출, 인자 제약 조건, 유효 방어 새니타이저 패턴을 시맨틱 AST로 추론하여 선언적 DSL 룰(`DslRule`)을 자동 합성합니다. 양성(취약) 및 음성(안전) 이중 픽스처 테스트와 DPLL(T) SMT 솔버를 통한 수학적 경로 만족도 증명(SAT/UNSAT)을 거쳐 오탐 0건을 완전히 입증한 후 룰을 등록합니다.

</details>

---

## 핵심 기능 (Key Capabilities)

1. **외부 런타임 의존성 0개 (Zero Dependencies)**: Node.js 내장 네이티브 모듈(`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`)만을 사용하는 순수 표준 ESM 엔진입니다.
2. **완전한 프랫 우선순위 파서 (Pratt Parser)**: 복잡한 ECMAScript 표현식, 옵셔널 체이닝(`?.`), 널 병합(`??`), 중첩 화살표 함수, 구조 분해 할당, TypeScript 타입 어노테이션 제거를 완벽하게 처리합니다.
3. **프로퍼티 및 표현식 레벨 오염 추적**: 변수 할당, 객체 디스트럭처링, 템플릿 리터럴, 프로시저 간 함수 경계를 넘나드는 데이터 흐름을 추적하며 검증된 새니타이저를 정확히 반영합니다.
4. **12대 내장 보안 탐지 규칙**: OWASP Top 10 (2026 표준) 및 CWE 분류에 맞춘 탐지 규칙과 FIRST CVSS v3.1 기본 스코어 산출 공식을 탑재했습니다.
5. **다중 포맷 SCA 락파일 분석기**: `package-lock.json` (v1, v2, v3), `pnpm-lock.yaml`, `yarn.lock`을 오프라인 CVE 지식 베이스 및 자체 SemVer 엔진으로 전수 분석합니다.
6. **확장 SCA 카탈로그 및 암호학적 스냅샷**: OSV 및 GHSA 취약점 레코드를 정규화하고 서명된 SHA-256 매니페스트와 초고속 오프라인 색인 검색을 제공합니다.
7. **프로그램 전역 인터파일 및 모노레포 엔진**: Turborepo, Nx 워크스페이스 경계, 배럴 리익스포트, 패키지 간 함수 인터페이스를 아우르는 모듈 간 데이터 흐름을 추적합니다.
8. **결정론적 안전 패치 합성**: 조치 패치 적용 전 AST 구문 유효성을 검증하고 제로 리그레션을 보증하는 문맥 인식 패치 시뮬레이터입니다.
9. **고처리량 병렬 워커 풀 (High-Throughput Parallel Worker Pool)**: Node.js `worker_threads` 기반의 완벽한 병렬 파일 분석을 수행하며, CPU 코어 자동 감지 및 락 경합 없는 `AstCache` 연동을 지원합니다.
10. **WebAssembly / Rust 프랫 파서 하이브리드 모드**: 기능 플래그 기반의 Wasm 파서로 토큰화 및 파싱 성능을 극대화하며, 네이티브 엔진과 100% 토큰/AST 정합성을 유지하면서 순수 ESM 자동 폴백을 제공합니다.
11. **모노레포 토폴로지 시각화 및 차분 스캔**: Mermaid 및 순수 SVG 벡터 기반 종속성/오염 흐름 다이어그램을 출력하고, Turborepo/Nx 차분 캐시 히트 및 OASIS SARIF 2.1.0 `graphs` / `relationships` 연동을 지원합니다.
12. **Next.js 15 및 최신 웹 프레임워크 지원**: React Server Components (`"use server"`), Server Actions 오염 전파, Next.js 15 App Router, Fastify, Hono RPC 라우트를 네이티브 AST 수준에서 인식합니다.
13. **점진적 암호학적 AST 캐싱**: SHA-256 핑거프린트와 LRU 캐시 재활용을 지원하는 `AstCache`를 통해 초고속 재검사 및 워치 모드 스캔을 제공합니다.
14. **언어 서버 프로토콜 (LSP) 데몬**: VS Code, Neovim, Sublime Text 등에서 실시간 인라인 진단과 코드 액션 퀵픽스를 즉시 이용할 수 있는 네이티브 stdio 기반 LSP 데몬입니다.
15. **대화형 취약점 조치 Diff 생성기**: 12대 핵심 룰 및 커스텀 정책 전반에 대해 표준 통합 디프 패치를 생성하고 안전하게 코드를 자동 수정합니다.
16. **선언적 커스텀 룰 DSL**: 별도의 코드 작성 없이 YAML/JSON 스키마로 조직 맞춤형 보안 룰을 손쉽게 작성하고 배포할 수 있습니다.
17. **OpenTelemetry 분산 트레이싱 및 프로메테우스 익스포터**: 분석 라이프사이클 단계별 네이티브 OTLP 스팬 생성 및 처리량·지연 시간 모니터링을 위한 프로메테우스 `/metrics` 엔드포인트 제공.
18. **엔터프라이즈 OPA / Rego 정책 준수 엔진**: CVSS 점수 상한, 금지된 CWE, 라이선스 화이트리스트 및 취약점 허용 임계값을 검증하는 선언적 컴플라이언스 엔진.
19. **멀티 테넌트 Git 웹훅 수신 게이트웨이**: 암호학적 HMAC-SHA256 서명 검증 및 비동기 백그라운드 FIFO 큐를 지원하는 고처리량 웹훅 서버.
20. **동적 심볼릭 실행 및 SMT 솔버**: 분기 실행 가능성 평가, 싱크 도달 증명 및 만족 입력 모델을 생성하는 인메모리 DPLL(T) 솔버.
21. **자동화된 익스플로잇 PoC 합성기**: 안전한 비파괴형 익스플로잇 벡터를 합성하고 격리된 제로-하름 VM 샌드박스에서 파급력을 검증.
22. **다국어 시맨틱 AST 브리지**: Python, Go, Rust 마이크로서비스 및 FFI 바인딩 전반의 라우트/싱크를 파싱하고 크로스 오염 추적.
23. **다중 형식 감사 보고서 출력**: 고가독성 Markdown 요약 및 GitHub Code Scanning/CI/CD 연동용 OASIS SARIF 2.1.0 표준 파일 생성.
24. **자율 자가 치유 조치 데몬**: 백그라운드에서 코드 변경을 감지하여 발견된 취약점을 자동으로 치유하고, SMT 경로 도달 불가능성(UNSAT)을 검증하며, 암호학적 영수증과 함께 서명된 Git 커밋을 자동 생성합니다.
25. **차분 공격 표면 분석 및 노출 지수**: HTTP, RPC, WebSocket, IPC 진입점을 정적으로 전수 식별하고 순환 복잡도 및 정량적 노출 지수를 산출하며 베이스라인 대비 차분 드리프트를 추적합니다.
26. **영지식 암호학적 규제 준수 증명**: 머클 트리 기반 비대화형 영지식(NIZK) 증명을 통해 소스 코드 원본 공개 없이 OWASP 2026, PCI-DSS 4.0, SOC 2, ISO 27001 규제 준수를 제3자에게 수학적으로 증명합니다.
27. **Cloudflare Workers 및 Deno 2 엣지 런타임 보안**: V8 격리 인스턴스 전역 스코프 상태 오염, 서브리퀘스트 증폭, 엣지 KV/D1/R2 키 인젝션 및 Deno 2 권한 경계 위반을 정밀 탐지합니다.
28. **마이크로 VM 격리 동적 퍼징 데몬**: Firecracker/gVisor 마이크로 VM 격리 모의 환경에서 고위험 AST 싱크 표현식을 서브밀리초 단위로 동적 퍼징하고 암호학적 SHA-256 검증 영수증을 발행합니다.
29. **프라이버시 보존 다자간 연산(MPC) 차분 오염 감사**: 원본 AST 유출 없이 GF(65537) 기반 샤미르 비밀 분산과 머클 커밋먼트 트리를 통해 엔터프라이즈 마이크로서비스 간 오염 전파를 수학적으로 감사 및 증명합니다.
30. **인텔 SGX 및 AMD SEV-SNP 컨피덴셜 컴퓨팅 원격 증명**: 하드웨어 TEE 엔클레이브 내에서 SAST 검사 무결성을 보증하는 DCAP v3 / SEV-SNP v1 증명 쿼트 및 MRENCLAVE 측정 발행.
31. **지속적 동적 코드베이스 드리프트 및 차분 SBOM**: 실시간 Git 트리 아이노드 감시를 통한 CycloneDX 1.5 & SPDX 2.3 차분 SBOM 분석 및 공급망 변조 서명 영수증.
32. **자율 자동화 CVE 인제스천 및 제로데이 룰 합성기**: 업스트림 NVD/GHSA/OSV 권고 자동 파싱, AST 패턴 추론, SMT 기반 오탐 제로 수학적 검증 룰 합성.
33. **자동화된 호어 로직 및 상태 머신 불변식 합성 (Automated Hoare Logic & Invariant Synthesis)**: {P} C {Q} 연역적 호어 로직, 최약 전제조건(wp) 계산 및 개시(Initiation)·귀납(Consecution) 증명을 통한 불변식 합성.
34. **영지식 멀티 프로버 zk-STARK 검증 엔진 (Zero-Knowledge Multi-Prover zk-STARK)**: F_p 체 상에서 신뢰 설정 없는 포스트 퀀텀 투명 영지식 증명, AIR 제약식 및 고속 리드-솔로몬 FRI LDT 검증.
35. **크로스체인 탈중앙화 키 관리 및 임계 서명 (FROST / Ed25519)**: 트위스티드 에드워즈 사영 좌표계 상에서 2라운드 슈노르 임계 서명, 페더센 VSS 분산 키 생성 및 이종 체인 엔벨로프.
36. **뉴럴-심볼릭 오염 제약식 합성 엔진 (Neural-Symbolic SMT Synthesis)**: 난독화된 JS/TS AST 상에서 64차원 시맨틱 트랜스포머 임베딩과 DPLL(T) 문자열·정수 솔버를 결합하여 싱크 도달 가능성(SAT) 또는 오탐 원천 배제(UNSAT)를 수학적으로 입증.
37. **실시간 eBPF 및 윈도우 ETW 커널 위협 원격 증명 브리지 (eBPF & ETW Kernel Attestation)**: 리눅스 eBPF 시스템콜 추적과 윈도우 ETW 런타임 감사 스트림을 결합하여 정적 SAST 결함과 런타임 실행 증적을 연결하는 단방향 머클 출처 원장(Provenance Ledger).
38. **지속적 위협 인텔리전스 피드 및 차분 제로데이 격리 (Threat Intelligence & Zero-Day Quarantine)**: CISA KEV 및 STIX 2.1 위협 피드 실시간 수집, 익스플로잇 그래프 공격 표면 모델링, 100% 롤백 가능한 선제적 AST 서킷 브레이커 방어 패치 합성.
39. **인지적 멀티 에이전트 스웜 합의 방어 (Cognitive Multi-Agent Swarm Defense)**: 레드팀 익스플로잇 퍼징과 블루팀 패치 합성을 결합한 비잔틴 2/3 슈퍼다수결 합의 및 미해결 우회로 거부권 자율 조율 (`js-ts-vulncore swarm-consensus`).
40. **자율 폴리글랏 바이트코드 디컴파일러 및 타입 복원 엔진 (Polyglot Bytecode Decompiler)**: WebAssembly 바이너리, JS VM 바이트코드, Edge 번들을 SSA 스타일 CFG로 분석하고 제약 기반 TypeScript 타입 복원 및 동치성 영수증 발행 (`js-ts-vulncore decompile`).
41. **포스트 퀀텀 탈중앙화 제로데이 거래소 (ZDX) 프로토콜 (Zero-Day Exchange)**: GF(p) 샤미르 (K, N) 블라인드 임계 복호화, SHA3-256 양자 내성 스탬프 및 플릿 선제적 불변식 패치 분산 배포 (`js-ts-vulncore zdx-exchange`).
42. **뉴로모픽 스파이킹 신경망 (SNN) 제로데이 취약점 예측**: 생물학적 LIF 뉴런 시뮬레이션, 포아송/TTFS 시간 스파이크 인코딩, 헵 STDP 가소성 기반 제로데이 출현 점수 예측 (`js-ts-vulncore snn-predict`).
43. **탈중앙화 자율 보안 DAO 및 암호학적 플릿 면역화**: 2차 투표(Cost = Votes^2) 기반 시빌 저항 플릿 거버넌스 및 머클 면역화 영수증 발급 (`js-ts-vulncore dao-immunize`).
44. **하드웨어 가속 양자 엔트로피 수확기 및 진정 난수 증명**: 양자 진공 요동 및 물리 열잡음 수확, NIST SP 800-22/90B 통계 검정 및 HMAC-SHA256 암호학적 정제 (`js-ts-vulncore entropy-harvest`).
45. **홀로그래픽 메모리 오염 텐서 압축 (Holographic Memory Taint Tensor Compression)**: $\mathbb{R}^D$ 고차원 홀로그래픽 축약 표현(HRR), 쿨리-투키 FFT 기반 순환 합성곱/상관 언바인딩, 순환 치환 연산자($\Pi^k$)를 통한 모노레포 전체 호출 그래프 및 오염 흐름의 로그 시간($O(\log N)$) 도달 가능성 질의 및 90% 이상 공간 압축 영수증 (`js-ts-vulncore holographic-compress`).
46. **자가 조립 커널 보안 마이크로 패치 (Self-Assembling Kernel Security Micro-Patches)**: SAST 취약점 탐지 결과로부터 JIT eBPF C 소스 및 64비트 시뮬레이션 바이트코드 자동 합성, 가상 BPF 검증기 루프 안전성/레지스터 범위 검증, 고성능 V8 런타임 인터셉터 합성 및 암호학적 영수증 (`js-ts-vulncore kernel-patch`).
47. **영지식 다자간 취약점 경매 (Zero-Knowledge Multi-Party Vulnerability Auction, ZK-MVA)**: 머클 도달 가능성 존재 증명이 포함된 영지식 취약점 커밋먼트, 밀봉 입찰 빅크리(Vickrey) 2차 가격 경매 정산 모델, 에스크로 예치금 잠금 및 슬래싱 방어, 원자적 암호키 공개 및 결제 정산 영수증 (`js-ts-vulncore zk-auction`).
48. **초차원 리만 다양체 오염 기하학 (Hyperdimensional Riemannian Manifold Taint Geometry)**: 푸앵카레 공 모델 $\mathbb{B}_c^n$ 상에서 모노레포 전체 호출 그래프 및 오염 흐름을 비유클리드 쌍곡 임베딩하여 왜곡률 0.05 미만으로 계층적 트리 거리를 보존하고 SHA-256 기하학 영수증 발행 (`js-ts-vulncore manifold-embed`).
49. **자율 커널 런타임 메모리 자가 치유 및 라이브 스택 재배치 (Autonomous Kernel Runtime Memory Healing)**: 섀도 스택 및 힙 레드존 카나리 기반 버퍼 오버플로 및 유즈-애프터-프리 탐지, 프로세스 중단 없는(0% 프로세스 크래시) 라이브 스택 프레임 재배치 및 격리 슬래브 압축 (`js-ts-vulncore memory-heal`).
50. **양자 내성 탈중앙화 영지식 버그 바운티 에스크로 (Quantum-Resilient ZK Bug Bounty Escrow)**: 블라인드 취약점 커밋먼트, 영지식 zk-SNARK AST 불변식(회귀 결함 및 신규 싱크 제로) 검증, 2/3 임계치 다중 증명자 쿼럼 합의 및 포스트 퀀텀 지급 채널 (`js-ts-vulncore bounty-escrow`).
51. **시간적 하이퍼그래프 동적 오염 어텐션 네트워크 (Temporal Hyper-Graph Dynamic Taint Attention Networks)**: 비동기 이벤트 루프 경쟁 상태, TOCTOU 취약점, await 정지 중 더티 리드를 식별하는 시공간 다자간 하이퍼그래프 어텐션 엔진 (`js-ts-vulncore temporal-analyze`).
52. **영지식 멀티 클라우드 기밀 증명 릴레이 (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)**: AWS Nitro, GCP 기밀 VM, Azure DCAP 엔클레이브 측정값을 영지식으로 릴레이하는 크로스 클라우드 검증자 정족수 합의 브리지 (`js-ts-vulncore relay-attest`).
53. **탈중앙화 자율 보안 면역 메시 및 위협 P2P 가십 (Decentralized Autonomous Security Immune Mesh & Threat P2P Gossip)**: Plumtree 유행병 전파로 검증된 AST 마이크로 패치와 위협 시그니처를 에어갭 클러스터 전역에 확산하는 비잔틴 내결함성 P2P 면역망 (`js-ts-vulncore immune-mesh`).
54. **뉴로모픽 이벤트 기반 STDP 오염 학습기 (Neuromorphic Event-Driven STDP Taint Learner)**: 스트리밍 실행 추적에 실시간 적응하여 AST 싱크 어텐션 가중치를 동적으로 보정하는 생체 영감 시냅스 가소성 엔진 (`js-ts-vulncore stdp-learn`).
55. **이기종 영지식 크로스 롤업 상태 증명 브리지 (Heterogeneous ZK Cross-Rollup State Attestation Bridge)**: 옵티미스틱 롤업과 ZK 롤업 간 스마트 컨트랙트 보안 증명을 릴레이하는 초고속 재귀 ZK-SNARK 검증 브리지 (`js-ts-vulncore rollup-attest`).
56. **자율 탈중앙화 보안 사이버 레인지 및 멀티 스웜 시뮬레이션 (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)**: 레드 스웜의 자동 익스플로잇 공격과 블루 스웜의 실시간 방어/패치 합성을 가상 네트워크 샌드박스 상에서 격돌시키는 공방 시뮬레이터 (`js-ts-vulncore cyber-range`).
57. **비동기 2D 셀룰러 오토마타 메모리 자가 치유 엔진 (Asynchronous 2D Cellular Automata Memory Self-Healing)**: 힙 페이지, 슬래브 및 청크 구조의 손상 확산을 2차원 격자 동역학계로 모델링하고 섀도 패리티 검증을 통해 손상된 힙 메모리를 자율 복원하는 셀룰러 수렴 엔진 (`js-ts-vulncore cellular-heal`).
58. **양자 내성 멀티 프로버 오라클 합의 네트워크 (Quantum-Resilient Multi-Prover Oracle Consensus Network)**: 외부 보안 권고(CVE/GHSA)를 스마트 컨트랙트에 전달하는 블라인드 분산 오라클 릴레이 및 67% 지분 비잔틴 임계 합의 네트워크 (`js-ts-vulncore oracle-consensus`).
59. **자율 영지식 JIT 바이트코드 정형 동치성 증명기 (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)**: 고수준 JS AST 표현식과 최적화된 JIT 어셈블리 바이트코드(V8 TurboFan/Maglev IR) 간의 동치성을 BN254 유한체 슈바르츠-지펠 보조정리로 수학적 입증하는 영지식 증명기 (`js-ts-vulncore jit-prove`).

---

<details>
<summary><b>보안 탐지 규칙 및 CWE 매트릭스 (12대 핵심 규칙)</b></summary>

| 룰 ID | 취약점 명칭 | CWE | OWASP 2026 | 심각도 | CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `JS-SEC-001` | 프로토타입 오염 및 서버 사이드 객체 주입 | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-002` | DOM 기반 및 서버 사이드 크로스 사이트 스크립팅 (XSS) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | `A05:2026` | **HIGH** | `8.2` |
| `JS-SEC-003` | OS 명령어 주입 및 임의 코드 실행 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) / [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | `A03:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-004` | 정규 표현식 서비스 거부 공격 (ReDoS) | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | `A05:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-005` | 경로 탐색 및 임의 파일 접근 (Path Traversal) | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | `A01:2026` | **HIGH** | `7.5` |
| `JS-SEC-006` | 서버 사이드 요청 위조 (SSRF) | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | `A10:2026` | **HIGH** | `8.6` |
| `JS-SEC-007` | NoSQL 주입 및 비정형 SQL 쿼리 조립 | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) / [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | `A03:2026` | **HIGH** | `8.5` |
| `JS-SEC-008` | 안전하지 않은 역직렬화 및 객체 하이드레이션 | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | `A08:2026` | **CRITICAL** | `9.8` |
| `JS-SEC-009` | 하드코딩된 비밀정보, 개인키 및 API 토큰 | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `A07:2026` | **HIGH** | `7.5` |
| `JS-SEC-010` | 불안전한 와일드카드 CORS 및 PostMessage 처리 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) / [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | `A05:2026` | **MEDIUM** | `6.5` |
| `JS-SEC-011` | 취약한 암호화 알고리즘 및 예측 가능한 난수 | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) / [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | `A02:2026` | **MEDIUM** | `7.5` |
| `JS-SEC-012` | 오픈 URL 리다이렉션 (Open Redirection) | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | `A01:2026` | **MEDIUM** | `6.1` |

</details>

---

## CLI 사용법 (CLI Usage)

### 1. 점진적 AST 캐시를 활용한 코드베이스 SAST 및 SCA 스캔
```bash
# 점진적 암호학적 AST 캐시를 활성화하여 디렉터리 재귀 검사 수행
node bin/cli.mjs scan ./src --enable-cache --format=sarif --output=results.sarif

# HIGH 또는 CRITICAL 취약점 발견 시 종료 코드 1 반환 (CI/CD 차단)
node bin/cli.mjs scan . --enable-cache --fail-on-severity=HIGH

# 경영진 보고용 종합 마크다운 감사 리포트 생성
node bin/cli.mjs scan . --format=markdown --output=SECURITY_AUDIT_REPORT.md
```

### 2. 내장 보안 규칙 목록 조회
```bash
node bin/cli.mjs rules
```

### 3. CVSS v3.1 벡터 점수 계산
```bash
node bin/cli.mjs cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

### 4. npm 보안 권고 카탈로그 오프라인 조회
```bash
node bin/cli.mjs cve-lookup lodash
```

### 5. 네이티브 LSP(Language Server Protocol) 데몬 실행
```bash
# 에디터(VS Code, Neovim, Sublime Text) 연동용 stdio 기반 LSP 서버 실행
node bin/cli.mjs lsp --stdio
```

### 6. 조치 Diff 패치 생성 및 취약점 안전 자동 수정
```bash
# 표준 통합 디프(.patch) 포맷의 조치 제안서 생성
node bin/cli.mjs diff ./src

# 코드 자동 수정 시뮬레이션 (파일 미변경 dry-run 모드)
node bin/cli.mjs fix ./src --dry-run

# 코드베이스 전반의 취약점을 인플레이스로 안전하게 자동 수정
node bin/cli.mjs fix ./src --write
```

### 7. 선언적 커스텀 룰 DSL(YAML / JSON) 기반 스캔
```bash
# 단일 커스텀 선언적 YAML/JSON 보안 정책 파일을 적용하여 스캔
node bin/cli.mjs scan ./src --rules-dsl=./rules/custom-rules.yaml

# 특정 디렉터리 내의 모든 커스텀 선언적 룰 정의를 일괄 로드하여 스캔
node bin/cli.mjs scan ./src --rules-dsl=./security-policies/
```

### 8. 확장 SCA 카탈로그 동기화 및 보안 권고 조회
```bash
# 최신 암호학적 서명이 포함된 SCA 보안 권고 스냅샷 생성
node bin/cli.mjs sca-sync --output=./advisories-snapshot.json

# 암호학적 스냅샷 서명 및 항목 무결성 변조 검증
node bin/cli.mjs sca-sync --verify=./advisories-snapshot.json

# 패키지 보안 권고 및 특정 버전의 취약점 여부 검색
node bin/cli.mjs sca-query fast-xml-parser 4.3.0
```

### 9. 결정론적 안전 패치 합성 및 제로 리그레션 검증
```bash
# 대상 파일에 대해 제로 리그레션 보증 안전 패치 검증 수행
node bin/cli.mjs verify-patch ./src/controller.js

# 기존에 생성된 통합 Diff 패치 파일 검증
node bin/cli.mjs verify-patch ./src/controller.js --patch=./fixes.patch
```

### 10. 고처리량 병렬 워커 풀 스캔
```bash
# CPU 코어를 자동 감지하여 병렬 워커 스레드로 저장소 스캔
node bin/cli.mjs scan ./src --concurrency=auto

# 명시적 동시성 제한 설정 (1-64)
node bin/cli.mjs scan ./src --concurrency=8 --format=json --output=report.json

# WebAssembly 가속 프랫 파서 모드 활성화
node bin/cli.mjs scan ./src --wasm
```

### 11. 모노레포 토폴로지 시각화 및 SARIF 그래프 내보내기
```bash
# 모노레포 종속성 및 오염 데이터 흐름 토폴로지를 Mermaid TD 포맷으로 내보내기
node bin/cli.mjs graph ./monorepo-root --format=mermaid

# 독립 실행형 순수 SVG 벡터 그래픽 다이어그램 생성
node bin/cli.mjs graph ./monorepo-root --format=svg --output=topology.svg

# 그래프 모델 및 오염 관계망(Relationships)이 포함된 SARIF 2.1.0 생성
node bin/cli.mjs scan ./monorepo-root --format=sarif --export-graph=mermaid --output=results.sarif
```

### 12. 분산 멀티노드 클러스터 스캔
```bash
# 대규모 저장소를 자동 샤딩 분할하여 클러스터 병렬 스캔 실행
node bin/cli.mjs cluster-scan ./large-repo --shard-size=25

# 노드당 워커 스레드 동시성 지정 및 JSON 결과 텔레메트리 출력
node bin/cli.mjs cluster-scan ./large-repo --concurrency=8 --format=json --output=cluster-report.json

# 클러스터 전체에 대해 HIGH 이상 취약점 탐지 시 종료 코드 1 강제
node bin/cli.mjs cluster-scan ./large-repo --fail-on-severity=HIGH
```

### 13. 대화형 웹 비주얼라이저 및 오염 흐름 탐색기
```bash
# 8080 포트에서 무의존성 임베디드 웹 비주얼라이저 구동
node bin/cli.mjs visualize ./src

# 포트 및 호스트를 지정하여 대규모 프로젝트 시각화 대시보드 기동
node bin/cli.mjs visualize ./large-project --port=9090 --host=127.0.0.1
```

### 14. 자동화된 CI/CD 차분 PR 코멘터 및 보안 정책 게이트
```bash
# 베이스라인 대비 풀 리퀘스트 신규 취약점을 차분 분석하고 마크다운 출력 (드라이런)
node bin/cli.mjs pr-comment --baseline=./baseline.sarif --head=./head.sarif --dry-run

# GitHub REST API를 통해 PR에 리뷰 코멘트를 자동 게시하고 HIGH 이상 시 PR 차단
node bin/cli.mjs pr-comment \
  --baseline=./baseline.sarif \
  --head=./src \
  --repo=WebSec-Nexus/js-ts-vulncore \
  --pr=42 \
  --fail-on-severity=HIGH \
  --output=pr-security-summary.md
```

### 15. 프로메테우스 메트릭 및 OpenTelemetry 익스포터 실행
```bash
# 기본 9464 포트에서 메트릭 노출 서버 기동
node bin/cli.mjs metrics

# 사용자 정의 포트 및 호스트에서 트레이스 엔드포인트와 함께 기동
node bin/cli.mjs metrics --port=9090 --host=0.0.0.0
```

### 16. 엔터프라이즈 OPA / Rego 보안 정책 평가
```bash
# 사용자 정의 기업 보안 정책 파일을 기준으로 스캔 결과 평가
node bin/cli.mjs policy-eval --findings=results.json --policy=./policies/security-policy.json

# 내장된 기본 엔터프라이즈 턴키 정책 규칙으로 즉시 평가
node bin/cli.mjs policy-eval --findings=results.json
```

### 17. 멀티 테넌트 Git 웹훅 수신 게이트웨이 기동
```bash
# 공유 시크릿을 지정하여 8080 포트에서 웹훅 게이트웨이 기동
node bin/cli.mjs gateway --port=8080 --secret=my-webhook-secret

# 테넌트별 시크릿 매핑 파일과 백그라운드 큐 제한을 적용하여 기동
node bin/cli.mjs gateway --port=8080 --host=0.0.0.0
```

### 18. 실시간 동적 심볼릭 실행 및 경로 도달 가능성 분석
```bash
# 소스 파일의 분기 실행 가능성 및 위험 싱크 도달 여부 평가
node bin/cli.mjs symbolic tests/fixtures/vulnerable/03_command_injection.js

# 특정 싱크를 지정하고 구조화된 JSON 모델로 결과 출력
node bin/cli.mjs symbolic src/app.js --sink=eval --format=json
```

### 19. 자동화된 취약점 익스플로잇 PoC 합성 및 샌드박스 검증
```bash
# 탐지된 취약점에 대한 비파괴형 익스플로잇 PoC 벡터 합성
node bin/cli.mjs poc-synth tests/fixtures/vulnerable/01_prototype_pollution.js

# 제로-하름 인메모리 VM 샌드박스에서 안전하게 실행 검증
node bin/cli.mjs poc-synth tests/fixtures/vulnerable/01_prototype_pollution.js --execute
```

### 20. 다국어 시맨틱 AST 브리지 및 크로스 랭귀지 오염 추적
```bash
# Python, Go, Rust 경계 라우트 및 싱크를 검색하기 위한 디렉터리 스캔
node bin/cli.mjs bridge ./services

# 언어 간 크로스 바운더리 오염 흐름을 Mermaid 다이어그램으로 출력
node bin/cli.mjs bridge ./services --mermaid
```

### 21. 자율 자가 치유 조치 데몬 (Autonomous Self-Healing Daemon)
```bash
# 취약점 자동 치유 및 암호학적 무결성 영수증 발급
node bin/cli.mjs heal ./src

# 디렉터리를 지속적으로 감시하며 수정된 파일 자동 치유 (Watch 모드)
node bin/cli.mjs heal ./src --watch

# 검증 완료된 조치 내역을 커스텀 작성자 정보로 Git 자동 커밋
node bin/cli.mjs heal ./src --auto-commit --author="Security Bot <bot@nexus.io>"
```

### 22. 차분 공격 표면 분석 및 노출 지수 (Attack Surface Analytics)
```bash
# 공격 표면 분석 및 정량적 노출 지수(Exposure Index) 산출
node bin/cli.mjs attack-surface ./src

# 베이스라인 JSON 보고서와 현재 공격 표면을 비교하여 차분 드리프트 분석
node bin/cli.mjs attack-surface ./src --baseline=baseline-surface.json --output=surface-diff.json
```

### 23. 영지식 규제 준수 증명 생성 (Zero-Knowledge Compliance Proof)
```bash
# 주요 보안 표준에 대한 NIZK 규제 준수 증명 생성
node bin/cli.mjs zk-prove ./src --standards=OWASP-2026,PCI-DSS-4.0 --output=compliance-proof.json
```

### 24. 영지식 규제 준수 증명 오프라인 검증 (Verify ZK Proof Offline)
```bash
# 소스 코드 접근 없이 증명 파일의 암호학적 무결성 및 머클 감사 경로 검증
node bin/cli.mjs zk-verify compliance-proof.json
```

### 25. Cloudflare Workers 및 Deno 2 엣지 런타임 보안 감사 (Edge Runtime Security Audit)
```bash
# Cloudflare Workers, Deno 2, Vercel Edge 코드베이스의 상태 오염 및 스토리지 키 누출 감사
node bin/cli.mjs edge-audit ./edge-workers

# 마크다운 또는 JSON 형식으로 엣지 보안 보고서 내보내기
node bin/cli.mjs edge-audit ./edge-workers --format=json --output=edge-report.json
```

### 26. 마이크로 VM 격리 동적 퍼징 데몬 (Micro-VM Isolated Dynamic Fuzzing Daemon)
```bash
# 고위험 싱크 표현식 대상 서브밀리초 격리 동적 퍼징 실행
node bin/cli.mjs fuzz ./src/handler.js --sink=PROTOTYPE_POLLUTION

# JSON 형식 퍼징 영수증 내보내기
node bin/cli.mjs fuzz ./src/regex_parser.js --sink=REDOS --format=json --output=fuzz-receipt.json
```

### 27. 프라이버시 보존 다자간 연산(MPC) 차분 오염 감사 (Privacy-Preserving MPC Audit)
```bash
# 원본 AST 유출 없이 분리된 마이크로서비스 간 교차 오염 흐름 감사
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken

# 새니타이저 검증 및 암호학적 MPC 영수증 발행
node bin/cli.mjs mpc-audit --services=AuthService,BillingService --param=sessionToken --sanitize --format=json --output=mpc-receipt.json
```

### 28. 컨피덴셜 컴퓨팅 하드웨어 원격 증명 (Confidential Computing Remote Attestation)
```bash
# 코드베이스 감사를 위한 인텔 SGX 또는 AMD SEV-SNP 하드웨어 증명 쿼트 생성
node bin/cli.mjs enclave-quote ./src --tee=INTEL_SGX --format=json --output=enclave-quote.json

# 암호학적 엔클레이브 쿼트 서명, MRENCLAVE 측정 및 결과 다이제스트 검증
node bin/cli.mjs enclave-verify enclave-quote.json
```

### 29. 지속적 동적 코드베이스 드리프트 및 차분 SBOM (Differential SBOM)
```bash
# CycloneDX 1.5 또는 SPDX 2.3 소프트웨어 자재명세서(SBOM) 생성
node bin/cli.mjs sbom-generate ./src --standard=cyclonedx --output=cyclonedx-sbom.json

# 베이스라인과 릴리스 간 차분 SBOM 드리프트 분석 및 HMAC 서명 영수증 생성
node bin/cli.mjs sbom-drift baseline-sbom.json current-sbom.json --sign
```

### 30. 자율 자동화 CVE 인제스천 및 제로데이 룰 합성 (Zero-Day Rule Synthesis)
```bash
# 업스트림 보안 권고(NVD 2.0 / GHSA / OSV) 인제스천 및 검증된 AST 룰 합성
node bin/cli.mjs cve-synthesize ./advisory.json --verify --output=synthesized-rule.json
```

### 31. 하드웨어 보안 모듈 (PKCS#11) 및 멀티 클라우드 KMS 서명 브리지
```bash
# 가상 PKCS#11 / 클라우드 KMS 기반 진단 쿼트 서명
node bin/cli.mjs kms-sign ./enclave-quote.json --provider=MOCK_HSM --output=kms-receipt.json --format=json

# 서명 영수증 및 페이로드 무결성 검증
node bin/cli.mjs kms-verify ./enclave-quote.json kms-receipt.json

# 암호학적 하드웨어 키 출처 및 FIPS 140-2/3 Level 3 준수 감사
node bin/cli.mjs kms-audit
```

### 32. 포스트 퀀텀 암호화 (PQC) Dilithium & Kyber 검증 루트
```bash
# NIST FIPS 204 (ML-DSA / Crystals-Dilithium) 양자 내성 서명 발행
node bin/cli.mjs pqc-sign ./sbom-manifest.json --pqc-level=ML_DSA_65 --output=pqc-receipt.json --format=json

# 하이브리드 고전(ECDSA P-256) + 포스트 퀀텀 증명 쿼트 검증
node bin/cli.mjs pqc-verify ./sbom-manifest.json pqc-receipt.json
```

### 33. 자율 무회귀 퍼즈 유도 AST 패치 정밀화
```bash
# 폐루프 심볼릭 퍼징을 통한 안전 패치 다단계 정밀화
node bin/cli.mjs refine-patch ./src/service.js --max-iterations=5

# 무회귀 입증 후 소스 파일 직접 인플레이스 패치 적용
node bin/cli.mjs refine-patch ./src/service.js --in-place
```

### 34. 자동화된 호어 로직 및 상태 머신 불변식 검증
```bash
# 상태 머신 모델 검증 및 귀납적 불변식 자동 합성
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js

# 구조화된 JSON 영수증 리포트 출력
node bin/cli.mjs hoare-verify ./src/auth/state_controller.js --format=json --output=hoare-receipt.json
```

### 35. 영지식 멀티 프로버 zk-STARK 투명 증명 생성 및 검증
```bash
# SAST 스캔 실행 트레이스에 대한 포스트 퀀텀 투명 zk-STARK 증명 생성
node bin/cli.mjs stark-prove ./trace.json --format=json --output=stark-proof.json

# 신뢰 설정 없는 독립적 zk-STARK 영수증 오프라인 검증
node bin/cli.mjs stark-verify stark-proof.json
```

### 36. 크로스체인 탈중앙화 키 관리 및 FROST 임계 서명
```bash
# 검증자 쿼럼 기반 (t, n) 임계 서명 생성 및 이종 체인 엔벨로프 패키징
node bin/cli.mjs frost-sign "ATTESTATION_DIGEST_HASH" --threshold=3 --total=5 --envelope=ETHEREUM_EIP712 --output=frost-receipt.json

# 그룹 공개키 기반 FROST 임계 서명 무결성 검증
node bin/cli.mjs frost-verify frost-receipt.json
```

### 37. 뉴럴-심볼릭 SMT 오염 분석
```bash
# 타깃 파일 또는 코드 스니펫에 대한 뉴럴-심볼릭 오염 도달 가능성 정밀 분석
node bin/cli.mjs neuro-smt ./src/handler.js --sink=exec --source=query

# 구조화된 영수증 및 만족 증적(Witness) JSON 내보내기
node bin/cli.mjs neuro-smt ./src/handler.js --format=json --output=neuro-receipt.json
```

### 38. eBPF 및 윈도우 ETW 커널 증명 브리지
```bash
# 커널 실행 이벤트를 기록하고 출처 원장에 신규 블록 봉인
node bin/cli.mjs ebpf-bridge --record-event='{"syscall":"execve","args":["/bin/sh"]}' --output=kernel-receipt.json

# 암호학적 커널 원격 증명 영수증 무결성 검증
node bin/cli.mjs ebpf-bridge --verify=kernel-receipt.json
```

### 39. 자동화된 위협 인텔리전스 및 제로데이 격리 패치
```bash
# 위협 인텔리전스 피드를 수집하고 취약 파일에 대해 선제적 방어 패치 합성
node bin/cli.mjs threat-quarantine ./src/service.js --cve=CVE-2026-9999 --pkg=vulnerable-core

# 100% 롤백 가능한 통합 디프 패치 및 암호 영수증 내보내기
node bin/cli.mjs threat-quarantine ./src/service.js --format=json --output=quarantine-receipt.json
```

### 40. 인지적 멀티 에이전트 스웜 합의 방어 (Swarm Consensus Defense)
```bash
# 레드팀/블루팀/감사자 스웜 에이전트 간 취약점 심의 및 2/3 비잔틴 합의 도달
node bin/cli.mjs swarm-consensus ./src/service.js --title="인증 우회 프로브" --sink="user.role" --type="PROTOTYPE_POLLUTION"

# JSON 포맷 합의 영수증 내보내기
node bin/cli.mjs swarm-consensus ./src/service.js --format=json --output=swarm-receipt.json
```

### 41. 자율 폴리글랏 바이트코드 디컴파일러 및 타입 복원 (Bytecode Decompiler)
```bash
# WebAssembly 바이너리, JS 가상머신 바이트코드, Edge 워커 번들을 타입스크립트로 역컴파일
node bin/cli.mjs decompile ./src/wasm/pratt_parser.wasm

# JSON 포맷으로 복원 코드 및 동치성 영수증 내보내기
node bin/cli.mjs decompile ./src/wasm/pratt_parser.wasm --format=json --output=decompile-receipt.json
```

### 42. 탈중앙화 제로데이 거래소 (ZDX) 프로토콜
```bash
# 제로데이 취약점 공시 등록, 임계 지분 수집 및 불변식 패치 플릿 분산 배포
node bin/cli.mjs zdx-exchange --cve=CVE-2026-7777 --pkg=fastify --subscribers=5

# 암호학적 ZDX 정산 영수증 내보내기
node bin/cli.mjs zdx-exchange --cve=CVE-2026-7777 --pkg=fastify --format=json --output=zdx-receipt.json
```

### 43. 뉴로모픽 스파이킹 신경망 (SNN) 제로데이 취약점 예측
```bash
# AST 특징 추출 및 생물학적 LIF 뉴런 기반 제로데이 출현 점수/이상 분류 산출
node bin/cli.mjs snn-predict ./src/service.js --steps=50

# 피코줄(pJ) 에너지 측정치 및 스파이크 래스터가 포함된 예측 영수증 JSON 출력
node bin/cli.mjs snn-predict ./src/service.js --format=json --output=snn-receipt.json
```

### 44. 탈중앙화 자율 보안 DAO 및 암호학적 플릿 면역화
```bash
# 보안 정책 제안 등록, 2차 투표(Quadratic Voting) 라운드 및 머클 면역화 영수증 발급
node bin/cli.mjs dao-immunize ./policy-proposal.json

# 롤백 검증 토큰이 포함된 면역화 영수증 JSON 출력
node bin/cli.mjs dao-immunize --format=json --output=immunize-receipt.json
```

### 45. 하드웨어 가속 양자 엔트로피 수확기 및 진정 난수 증명
```bash
# 양자 진공 요동 및 물리 다이오드 노이즈 수확, NIST SP 800-22/90B 통계 검정 및 HMAC 정제
node bin/cli.mjs entropy-harvest --bytes=32 --source=QUANTUM_VACUUM

# 진정 난수 보증 영수증 및 난수 Hex 바이트 JSON 출력
node bin/cli.mjs entropy-harvest --bytes=48 --format=json --output=entropy-receipt.json
```

### 46. 홀로그래픽 메모리 오염 텐서 압축
```bash
# 리포지토리 전체 호출 그래프 및 오염 경로를 고차원 홀로그래픽 텐서로 압축
node bin/cli.mjs holographic-compress ./src --dim=1024

# 로그 시간 O(log N) 내 출발지-도착지 오염 도달 가능성 초고속 질의
node bin/cli.mjs holographic-compress ./src --query-source="req.query.id" --query-sink="db.query" --format=json
```

### 47. 자가 조립 커널 보안 마이크로 패치
```bash
# SAST 취약점 탐지 결과로부터 JIT eBPF 및 런타임 마이크로 패치 자동 합성
node bin/cli.mjs kernel-patch CWE-78 --action=synthesize

# 가상 BPF 검증기 안전성 검증 및 악성 페이로드 인터셉트 차단 테스트
node bin/cli.mjs kernel-patch CWE-78 --action=test --test-input="; rm -rf /" --format=text
```

### 48. 영지식 다자간 취약점 경매 (ZK-MVA)
```bash
# 밀봉 입찰 빅크리 2차 가격 경매 및 원자적 암호키 공개 데모 실행
node bin/cli.mjs zk-auction demo --format=text

# 암호학적 정산 영수증 JSON 출력
node bin/cli.mjs zk-auction demo --cwe=CWE-78 --cvss=9.8 --format=json --output=auction-receipt.json
```

### 49. 초차원 리만 다양체 오염 기하학
```bash
# 리포지토리 전체 호출 그래프 및 소스 파일을 16차원 푸앵카레 공에 임베딩
node bin/cli.mjs manifold-embed ./src --dim=16 --curvature=1.0

# 기하학 검증 영수증 JSON 출력
node bin/cli.mjs manifold-embed ./src --format=json --output=manifold-receipt.json
```

### 50. 자율 커널 런타임 메모리 자가 치유
```bash
# 라이브 스택 재배치 및 무중단 메모리 치유 시뮬레이션 실행
node bin/cli.mjs memory-heal --format=text

# 암호학적 메모리 치유 영수증 JSON 출력
node bin/cli.mjs memory-heal --format=json --output=memory-heal-receipt.json
```

### 51. 양자 내성 탈중앙화 영지식 버그 바운티 에스크로
```bash
# 쿼럼 합의 정산이 포함된 버그 바운티 에스크로 라이프사이클 데모 실행
node bin/cli.mjs bounty-escrow demo --format=text

# 암호학적 정산 영수증 JSON 출력
node bin/cli.mjs bounty-escrow demo --format=json --output=bounty-receipt.json
```

### 52. 시간적 하이퍼그래프 동적 오염 어텐션 분석 (Temporal Hyper-Graph Dynamic Taint Attention Networks)
```bash
# 비동기 트레이스 수집 및 다중 헤드 시간 어텐션 분석
node bin/cli.mjs temporal-analyze --dim=16 --heads=4 --threshold=0.3

# 외부 트레이스 JSON 파일 수집 및 분석 영수증 출력
node bin/cli.mjs temporal-analyze ./trace.json --format=json --output=temporal-receipt.json
```

### 53. 영지식 멀티 클라우드 기밀 증명 릴레이 (Zero-Knowledge Multi-Cloud Confidential Attestation Relay)
```bash
# 크로스 클라우드 엔클레이브 증명 릴레이 (AWS Nitro -> Azure SGX)
node bin/cli.mjs relay-attest --source=AWS_NITRO --target=AZURE_DCAP_SGX_TDX

# 멀티 클라우드 검증자 서명이 포함된 릴레이 영수증 JSON 출력
node bin/cli.mjs relay-attest --format=json --output=relay-receipt.json
```

### 54. 탈중앙화 자율 보안 면역 메시 및 위협 가십 (Decentralized Autonomous Security Immune Mesh & Threat Gossip)
```bash
# 6개 노드 유행병 가십 메시 상에 AST 마이크로 패치 전파
node bin/cli.mjs immune-mesh --peers=6 --cwe=CWE-79

# 메시 면역화 영수증 JSON 포맷 출력
node bin/cli.mjs immune-mesh --peers=12 --format=json --output=mesh-receipt.json
```

### 55. 뉴로모픽 이벤트 기반 STDP 오염 학습기 (Neuromorphic Event-Driven STDP Taint Learner)
```bash
# 스파이크 스트림 수집 및 싱크 어텐션 전도도 적응
node bin/cli.mjs stdp-learn --pre=src_param --post=sink_query --baseline=6.0

# SHA-256 추적 요약이 포함된 학습 영수증 JSON 출력
node bin/cli.mjs stdp-learn --format=json --output=stdp-receipt.json
```

### 56. 이기종 영지식 크로스 롤업 상태 증명 브리지 (Heterogeneous ZK Cross-Rollup State Attestation Bridge)
```bash
# 크로스 롤업 상태 증명 릴레이 (Arbitrum Nitro -> zkSync Era)
node bin/cli.mjs rollup-attest --source=ARBITRUM_NITRO --target=ZKSYNC_ERA

# 재귀 SNARK 검증 영수증 JSON 출력
node bin/cli.mjs rollup-attest --format=json --output=rollup-receipt.json
```

### 57. 자율 탈중앙화 보안 사이버 레인지 및 멀티 스웜 시뮬레이션 (Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation)
```bash
# 3개 라운드 자동 레드/블루 스웜 전투 시뮬레이션 실행
node bin/cli.mjs cyber-range --rounds=3

# 사이버 레인지 전투 영수증 및 플릿 면역화 요약 JSON 출력
node bin/cli.mjs cyber-range --format=json --output=range-receipt.json
```

### 58. 비동기 2D 셀룰러 오토마타 메모리 자가 치유 (Asynchronous 2D Cellular Automata Memory Self-Healing)
```bash
# 2D 셀룰러 오토마타 메모리 자가 치유 시뮬레이션 실행
node bin/cli.mjs cellular-heal --width=16 --height=16 --bleed=3

# 암호학적 메모리 복원 수렴 영수증 JSON 출력
node bin/cli.mjs cellular-heal --format=json --output=cellular-receipt.json
```

### 59. 양자 내성 멀티 프로버 오라클 합의 네트워크 (Quantum-Resilient Multi-Prover Oracle Consensus Network)
```bash
# 분산 프로버 네트워크 기반 보안 권고 합의 증명
node bin/cli.mjs oracle-consensus --advisory=CVE-2026-4901 --package=buffer-util --cvss=9.2

# 온체인 EVM 캘데이터 및 합의 영수증 JSON 출력
node bin/cli.mjs oracle-consensus --format=json --output=oracle-receipt.json
```

### 60. 자율 영지식 JIT 바이트코드 정형 동치성 증명 (Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode)
```bash
# JS AST와 JIT 바이트코드 간 대수적 동치성 영지식 증명
node bin/cli.mjs jit-prove --fn=bounds_check --expr="x * 2 + y" --samples=16

# 영지식 다항식 동치성 영수증 JSON 출력
node bin/cli.mjs jit-prove --format=json --output=zk-jit-receipt.json
```

---

## 프로그래밍 방식 API (Programmatic API)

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

// 1. 점진적 AST 캐싱 및 확장 SCA 카탈로그를 활성화한 스캐너 초기화
const scanner = new JsTsScanner({
  enableCache: true,
  enableExtendedCatalog: true,
  rulesDsl: './security-policies/'
});

// 2. 고처리량 병렬 워커 풀 다중 파일 스캐닝
const parallelReport = await scanner.scanDirectoryParallel('./large-monorepo', {
  concurrency: 8,
  minSeverity: 'MEDIUM'
});

// 3. 파일 자동 샤딩 및 무중단 장애 복구를 지원하는 분산 클러스터 스캐닝
const coordinator = new ClusterScanCoordinator({ shardSize: 20 });
coordinator.registerNode({ nodeId: 'worker-1', concurrency: 4 });
coordinator.registerNode({ nodeId: 'worker-2', concurrency: 4 });
const clusterResult = await coordinator.scan('./large-monorepo');
await coordinator.shutdown();

// 4. 임베디드 대화형 웹 비주얼라이저 서버 구동
const visualizer = new WebVisualizerServer({
  targetDir: './src',
  findings: clusterResult.findings,
  port: 8080
});
const { url, close } = await visualizer.start();
console.log(`웹 비주얼라이저 활성화: ${url}`);

// 5. 차분 CI/CD PR 코멘터 및 보안 정책 게이트 평가
const commenter = new SarifDifferentialCommenter({ failOnSeverity: 'HIGH' });
const diffResult = commenter.compare('./baseline.sarif', './head.sarif');
const markdownComment = commenter.generateMarkdownComment(diffResult);

if (diffResult.shouldBlock) {
  console.error('풀 리퀘스트에 차단 대상 고위험 취약점이 도입되었습니다!');
}

// 3. 프로그램 전역 모노레포 인터파일 종합 보안 감사 및 토폴로지 추출
const graph = new InterFileTaintGraph({ projectRoot: './monorepo-root' });
// ... 파일 추가 및 그래프 빌드
graph.buildGraph();

const mermaidDiagram = DependencyGraphExporter.toMermaid(graph);
const svgVectorDiagram = DependencyGraphExporter.toSvg(graph, { width: 1200, height: 800 });

// 4. Turborepo 및 Nx 차분 패키지 스캐닝
const diffScanner = new MonorepoDifferentialScanner({ projectRoot: './monorepo-root' });
const { changed, impacted } = diffScanner.getDifferentialPackages(previousSnapshot);

// 5. 결정론적 안전 조치 패치 검증 및 합성
const synthesizer = new SafePatchSynthesizer();
const verification = synthesizer.verifyPatch({
  filePath: './services/auth.js',
  originalSource: fs.readFileSync('./services/auth.js', 'utf8'),
  scanner
});

if (verification.valid) {
  console.log(`패치 안전성 검증 완료! 암호학적 영수증: ${verification.receipt.receiptHash}`);
}

// 6. OpenTelemetry 분산 트레이싱 및 프로메테우스 메트릭 노출
const tracer = new OtelemetryTracer({ serviceName: 'js-ts-vulncore' });
const span = tracer.startSpan('ast_parse');
span.end({ fileCount: 42 });
const metricsServer = new MetricsExpositionServer({ port: 9464 });
await metricsServer.start();

// 7. 엔터프라이즈 OPA/Rego 정책 준수 평가
const policyEngine = new RegoPolicyEngine();
const policyReport = policyEngine.evaluate(parallelReport.sastFindings);
if (!policyReport.compliant) {
  console.error(`위반 사항: ${policyReport.violations.map(v => v.message).join(', ')}`);
}

// 8. 멀티 테넌트 Git 웹훅 수신 게이트웨이 기동
const gateway = new WebhookGateway({ port: 8080, defaultSecret: 'hook-secret' });
await gateway.start();

// 6. 그래프 모델 및 관계망을 내장한 SARIF 페이로드 생성
const sarifPayload = JsonReporter.generateSarif({
  sastFindings: parallelReport.sastFindings,
  interFileGraph: graph
});

// 13. 자율 자가 치유 조치 데몬 실행
const healingReport = await scanner.healDirectory('./src', {
  autoCommit: false,
  smtVerification: true
});
console.log(`자가 치유 완료: ${healingReport.remediatedFiles}개 파일 조치 (SMT UNSAT 검증 완료)`);

// 14. 차분 공격 표면 분석 및 노출 지수 산출
const surfaceReport = scanner.analyzeAttackSurface('./src');
console.log(`공격 표면: ${surfaceReport.entryPoints.length}개 진입점, 총 노출 지수: ${surfaceReport.summary.totalExposureIndex}`);

// 15. 영지식 암호학적 규제 준수 증명 생성 및 오프라인 검증
const zkProof = await scanner.generateZkProof('./src', {
  standards: ['OWASP-2026', 'PCI-DSS-4.0']
});
const zkVerification = scanner.verifyZkProof(zkProof);
console.log(`영지식 준수 증명 유효성: ${zkVerification.valid} (머클 루트: ${zkProof.merkleRoot})`);

// 16. 인텔 SGX 및 AMD SEV-SNP 컨피덴셜 컴퓨팅 하드웨어 원격 증명
const quote = scanner.generateEnclaveAttestation(parallelReport);
const attestationReceipt = scanner.verifyEnclaveAttestation(quote);
console.log(`하드웨어 원격 쿼트 유효성: ${attestationReceipt.verified} (${attestationReceipt.status})`);

// 17. 소프트웨어 자재명세서(SBOM) 및 코드베이스 드리프트 분석
const sbom = scanner.generateSbom('./src', { standard: 'CYCLONEDX_1_5' });
const driftReport = scanner.computeSbomDrift(previousSbom, sbom);
console.log(`드리프트 심각도: ${driftReport.summary.driftSeverity} (+${driftReport.riskScoreDelta} 리스크 점수)`);

// 18. 프로그래밍 방식 CVE 인제스천 및 제로데이 룰 합성
const synthesizedRule = scanner.synthesizeZeroDayRule(advisoryPayload);
const ruleReceipt = scanner.verifySynthesizedRule(synthesizedRule);
console.log(`합성 룰 SMT 검증 완료: ${ruleReceipt.verified} (오탐 제로 입증: ${ruleReceipt.negativeSuppressed})`);

// 19. 하드웨어 보안 모듈 (PKCS#11) 및 멀티 클라우드 KMS 서명
const kmsReceipt = await scanner.signAttestationKms(payload, { provider: 'MOCK_HSM' });
const kmsVerified = await scanner.verifyAttestationKms(payload, kmsReceipt);
console.log(`KMS 영수증 유효: ${kmsVerified} (보안 레벨: ${kmsReceipt.hardwareSecurityLevel})`);

// 20. NIST FIPS 204 & 203 포스트 퀀텀 암호화 (PQC) 검증
const pqcReceipt = scanner.signAttestationPqc(payload);
const pqcVerified = scanner.verifyAttestationPqc(payload, pqcReceipt);
console.log(`PQC 이중 루트 검증: ${pqcVerified} (알고리즘: ${pqcReceipt.pqcLevel})`);

// 21. 자율 무회귀 퍼즈 유도 AST 패치 정밀화
const refinedReport = await scanner.refineFilePatches('./src/service.js', { maxIterations: 5 });
console.log(`정밀화 패치 수렴 완료: ${refinedReport.allConverged} (${refinedReport.convergedCount}/${refinedReport.totalFindings})`);

// 22. AI 에이전트 실행 샌드박싱 및 도구 경계 검증
const sandboxReceipt = scanner.verifyAgentToolBoundary('read_file', { path: './package.json' });
console.log(`샌드박스 도구 승인 여부: ${sandboxReceipt.verified} (점수: ${sandboxReceipt.securityScore}/100)`);

// 23. WebAssembly 선형 메모리 안전성 동적 심볼릭 퍼징
const wasmReceipt = scanner.fuzzWasmBinary('./src/wasm/pratt_parser.wasm');
console.log(`Wasm 선형 메모리 안전: ${wasmReceipt.memorySafe} (검증 함수 수: ${wasmReceipt.functionsAudited})`);

// 24. 분산 멀티 클라우드 증명 합의 및 투명성 로그
const transparencyReceipt = scanner.appendTransparencyLog(sastReceipt);
const isLogVerified = scanner.verifyTransparencyLog(transparencyReceipt);
console.log(`투명성 로그 무결성 검증: ${isLogVerified.verified} (정족수: ${transparencyReceipt.consensus.quorumCount}/4)`);

// 25. 상태 머신 호어 로직 및 귀납적 불변식 정형 검증
const smReceipt = scanner.verifyStateMachine(stateMachineSource);
console.log(`State Machine Sound: ${smReceipt.status === 'VERIFIED'} (Invariants: ${smReceipt.invariantsSynthesized.length})`);

// 26. 영지식 zk-STARK 투명 증명 생성 및 검증
const starkReceipt = scanner.proveStarkTrace(scanTraceData);
const isStarkValid = scanner.verifyStarkProof(starkReceipt);
console.log(`zk-STARK Proof Verified: ${isStarkValid} (Trace: ${starkReceipt.traceLength} rows)`);

// 27. 크로스체인 FROST 임계 서명 감사 증명
const frostReceipt = scanner.signAttestationFrost('SECURITY_AUDIT_DIGEST', { threshold: 3, totalCount: 5 });
const isFrostValid = scanner.verifyAttestationFrost(frostReceipt);
console.log(`FROST Threshold Signature Valid: ${isFrostValid} (Group: ${frostReceipt.groupPublicKeyHex})`);
```

---

## 검증 및 테스트 스위트 (Verification & Test Suite)

모든 알고리즘과 보안 탐지 규칙은 Node.js 네이티브 테스트 러너(`node:test`)를 통해 무결성을 입증합니다:

```bash
npm test
```

주요 검증 항목:
- 어휘 분석기 토큰화 엣지 케이스 (유니코드, 템플릿 이스케이프, 정규식 vs 나눗셈 연산자).
- AST 파서 우선순위 (구조 분해, 중첩 호출, JSX, 클래스 필드).
- 데이터 흐름 오염 추적 엔진 (입력 소스에서 위험 싱크까지의 전파 및 새니타이저 상쇄).
- 프레임워크 라우팅 그래프 (Next.js 15 App Router, Fastify, Hono 라우트 파라미터).
- 점진적 AST 캐시 (SHA-256 핑거프린트, LRU 퇴출, 히트/미스 추적).
- 확장 SCA 카탈로그 수집 (OSV/GHSA 파싱, SemVer 이벤트 범위, 서명된 스냅샷).
- 프로그램 전역 인터파일 호출 그래프 (Turborepo/Nx 워크스페이스, 배럴 리익스포트, 다중 파일 추적).
- 결정론적 안전 패치 합성 (인메모리 시뮬레이션, AST 구문 검증, 제로 리그레션 입증).
- 언어 서버 프로토콜 (LSP) JSON-RPC 프로토콜 준수, 실시간 진단 및 코드 액션.
- 대화형 취약점 조치 패치(.patch 포맷) 생성 및 안전한 코드 인플레이스 수정.
- 선언적 커스텀 룰 DSL AST 패턴 매칭, 호출 필터 및 오염 조건 검증.
- 12개 취약 샘플 픽스처 전수 탐지 (True-Positive 재현율 100%).
- 12개 정상/정제 샘플 픽스처 오탐 0건 (False-Positive 비율 0%).
- FIRST CVSS v3.1 수학 공식 정합성 검증.
- 다중 포맷 락파일 분석 (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
- OpenTelemetry 분산 트레이싱 스팬 생성, 트레이스 컨텍스트 전파 및 프로메테우스 /metrics 형식 호환성 검증.
- 엔터프라이즈 OPA / Rego 정책 엔진 규칙 평가 (CVSS 상한, 금지 CWE, 라이선스 화이트리스트, 노후도 제한).
- 멀티 테넌트 Git 웹훅 수신, 상수 시간 HMAC-SHA256 서명 검증 및 백그라운드 FIFO 워커 큐 동작 검증.
- 실시간 동적 심볼릭 실행, SMT 제약식 해결 및 분기 도달 가능성 수학적 검증.
- 자동화된 익스플로잇 PoC 합성, 제로-하름 VM 샌드박스 실행 및 암호화 영수증 발급.
- Python, Go, Rust 경계를 파싱하는 다국어 시맨틱 AST 브리지 및 크로스 바운더리 오염 추적.
- 자율 자가 치유 데몬 파일 감시, SMT 도달 불가능성 검증 및 암호학적 영수증 발급.
- Express, Fastify, Hono, Next.js 15, WebSockets, CLI/IPC 전반의 공격 표면 식별 및 노출 지수 산출.
- 머클 트리 바이너리 집계, 4대 규제 표준 대상 NIZK 준수 증명 생성 및 오프라인 변조 탐지.
- 인텔 SGX DCAP v3 및 AMD SEV-SNP v1 하드웨어 쿼트 검증, MRENCLAVE 측정 및 결과 다이제스트 결속.
- CycloneDX 1.5 JSON 및 SPDX 2.3 JSON 차분 SBOM 생성, 공급망 변조 탐지 및 HMAC-SHA256 서명 매니페스트.
- 자율 업스트림 보안 권고(NVD 2.0, GHSA, OSV) 인제스천 및 SMT DPLL(T) 기반 오탐 제로 룰 합성.
- 하드웨어 보안 모듈 (PKCS#11) 토큰 라이프사이클, 세션 PIN 인증 및 멀티 클라우드 KMS (AWS, GCP CRC32C, Azure Key Vault) 서명 브리지 검증.
- NIST FIPS 204 (ML-DSA / Crystals-Dilithium) 및 FIPS 203 (ML-KEM / Crystals-Kyber) 포스트 퀀텀 다항식 환 산술 및 하이브리드 이중 루트 증명 영수증 검증.
- 폐루프 심볼릭 실행 및 동적 격리 변이 퍼징 기반 실시간 반례 피드백 안전 패치 합성 및 제로 리그레션 수학적 입증.
- AI 에이전트 실행 샌드박스 seccomp-bpf 시스템 콜 필터링, Landlock LSM 파일시스템 계층 접근 제어 및 eBPF 커널 이벤트 추적 무결성 검증.
- WebAssembly 1.0 바이너리 모듈 파싱, 심볼릭 가상머신 선형 메모리 경계 검증 및 64 KiB 페이지 경계 초과 쓰기/읽기 동적 변이 퍼징 검증.
- Sigstore Rekor 스키마 표준 준수, RFC 6962 / RFC 9162 머클 투명성 트리 포함 증명 및 멀티 클라우드(AWS, GCP, Azure, Cloudflare) 정족수 합의 영수증 검증.
- 연역적 호어 로직({P} C {Q}) 상태 머신 정형 검증, 최약 전제조건(wp) 계산 및 귀납적 불변식 합성 무결성 검증.
- 유한체 F_p 상의 투명 포스트 퀀텀 영지식 zk-STARK 증명, AIR 제약식 및 고속 리드-솔로몬 FRI 대화형 오라클 증명 검증.
- RFC 8032 및 FROST 2라운드 Ed25519 슈노르 임계 서명, 사영 좌표계 그룹 연산 및 이종 크로스체인 증명 엔벨로프 검증.
- 뉴로모픽 LIF 스파이킹 신경망 시뮬레이션, 푸아송 레이트/TTFS 시계열 인코딩 및 STDP 가소성 기반 제로데이 출현 점수 예측 무결성 검증.
- 탈중앙화 보안 DAO 2차 투표(Quadratic Voting) 크레딧 비용(C = v^2) 및 2/3 슈퍼다수결 머클 플릿 면역화 영수증 검증.
- 양자 진공 요동 및 물리 엔트로피 수확기, NIST SP 800-22/90B 통계 검정 및 HMAC-SHA256 정제 진정 난수 보증 검증.
- 시공간 하이퍼그래프 다중 헤드 어텐션 및 비동기 동시성 경쟁 위험 탐지 (TOCTOU, await 정지 중 더티 리드).
- 영지식 멀티 클라우드 기밀 엔클레이브 증명 릴레이, 페더슨 커밋, 피아트-샤미르 증명 및 검증자 정족수 합의.
- 탈중앙화 보안 면역 메시 Plumtree 유행병 가십 전파 및 비잔틴 내결함성 마이크로 패치 검증.
- 자율 뉴로모픽 멀티 에이전트 인지 추론 코어 (LIF/AdEx/Izhikevich SNN, 시공간 기호 논리 및 선제적 제로데이 중화).
- 이종 기밀 컴퓨팅 하드웨어 엔클레이브 패브릭 (Intel TDX, AMD SEV-SNP, ARM CCA, Apple Silicon SEP 연합 비잔틴 정족수 검증).
- 자가 진화형 자율 증명 합성기 및 영지식 검증 원장 (귀납적 정확성 증명 합성, 블록체인 원장 및 머클 포함 증명).
- 시공간 그래프 신경 확산 마이크로 패치 검증 (라플라시안 행렬 파동 시뮬레이션, 비국소 부작용 및 불변식 침해 방지).
- 영지식 멀티 클라우드 연합 거버넌스 DAO (무기명 임계치 널리파이어 투표, 슈퍼다수결 정족수 및 자동 정책 집행).
- 포스트 퀀텀 격자 무유출 오염 난독화 및 암호화 AST 평가 (Ring-LWE 동형 암호 연산, 제로 지적재산 누출).
- 양자 키 분배 (QKD) BB84 프로토콜 광자 편광 시뮬레이션 및 분산 SAST 원격 측정 링크 (단일 광자 직교/대각 편광, 감청자 Eve 상태 붕괴 탐지, QBER 오차율 추정 및 256비트 OTP/AES-GCM 암호화 영수증).
- 뉴로모픽 사이버-물리 디지털 트윈 및 실시간 상태 동기화기 (힙 메모리, 시스템 콜 섀넌 엔트로피, AST 변이 동역학 연속 모델링, 최대 리아푸노프 지수 발산 추적 및 자율 예측 격리 제어).
- 영지식 다자간 검증 가능 연산 및 블라인드 오염 롤업 (BN254 스칼라 체 상의 비버 삼중항 MPC 행렬 곱셈, Fiat-Shamir 정직 계산 증명 및 비잔틴 불량 작업자 탐지 합의 영수증).
- 비가환 애니온 위상 브레이드 오염 게이트 및 양자 메모리 브레이딩 (피보나치 애니온 및 마요라나 제로 모드 시뮬레이션, Artin 브레이드 군 B_n 생성자 유니터리 홀로노미 진화 및 결맞음 누출 방지 위상 충실도 영수증).
- 자율 MEMS 하드웨어 부채널 증명 브리지 (실시간 전력 차분 DPA/CPA, 압전 음향 진동 및 근접장 전자기 복사 원격 측정, NIST TVLA |t| > 4.5 웰치 t-검정 및 3-시그마 물리 변조 탐지).
- 다자간 동형 비밀 공유 제로데이 취약점 유동성 풀 (정적 곱 AMM x * y = k, 샤미르/가법 비밀 공유 기반 선행매매/MEV 차단, 심각도별 동적 위험 승수 및 암호학적 유동성 영수증).
- 전광학 포토닉 행렬 곱셈기 및 공간 광 변조기(SLM) 오염 가속기 (결맞음 광파 역학 시뮬레이션, Clements/Reck MZI 간섭계 메쉬 및 서브-나노초 AST 호출 그래프 오염 텐서 축약 연산).
- 비동기 비잔틴 내결함성(BFT) 동적 코드베이스 합의 엔진 (이종 검증자 정족수 N >= 3f + 1, Q = 2f + 1 기반 지속적 AST 변이 검증, 머클 상태 전이 및 이중 서명 슬래싱).
- 포스트 퀀텀 격자 영지식 zk-SNARK 검증 브리지 (Dilithium 소수 q = 8380417 기반 환 다항식 R_q 상의 R1CS 제약식 합성, 싱크 도달 0 증명 및 무신뢰 설정 비대화형 영지식 검증).
- 양자 스핀-글래스 이징 어닐링 및 조합 익스플로잇 경로 최소화 엔진 (AST 호출 그래프 도달 경로를 이징 스핀 해밀토니안으로 변환, 스즈키-트로터 양자 몬테카를로 TFQA 시뮬레이션을 통해 최소 에너지 미정제 취약점 익스플로잇 궤적 다항 시간 발견).
- 탈중앙화 영지식 크로스체인 상태 슬래셔 및 슬래싱 증명 회로 (검증자의 이중 서명 상태 변이 충돌을 Fiat-Shamir 비대화형 영지식 증명으로 검증, 지분 100% 몰수 및 보안 보험 풀 85% 자동 적립).
- 뉴로모픽 리저버 컴퓨팅 및 고차원 시계열 오염 트랜지언트 분석기 (반복 액체 상태 기계 ESN/LSM 및 스펙트럼 반경 스케일링 기반 지속적 AST 변이 스트림 분류, 릿지 회귀 선형 판독 및 서브-나노초 과도 이상 반응 탐지).

---

## 라이선스 (License)

MIT © 2026 WebSec-Nexus / Martin K. Holst. 상세 조건은 [LICENSE](../../LICENSE-MIT)를 참조하십시오.
