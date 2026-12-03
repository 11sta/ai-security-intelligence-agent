# A 首轮联调接口

本版使用 `/api/v1`，与现有 jobs API 一致。OpenAPI：`http://127.0.0.1:8000/docs`，Schema：`/openapi.json`。**交付路径已定案为方案甲（2026-10-09）：A 按 C 契约在同一 PostgreSQL 库直写 `sources/documents/cves/cve_documents`，C 直读消费**，故本版 API 定位为 A 内部读取、审计与可选消费通道，**不是 C 的交付前置**。尚未验证真实 C 的索引/问答；B 深富化尚不可用，不为 B 另建向量索引。

## 启动与鉴权

**人工准入期间暂停（2026-10-09 最新要求）**：新采集数据须用户人工校验确认后才能入库；A beat/worker 已暂停，数据库/Redis/原文卷/API 保留。下文业务启动、collect/replay/迁移/四表写入命令暂不执行，不以自动检查PASS或此前E2E通过解除该闸门，也不自动恢复调度。

### 待人工校验采集工具（独立文件，不注册运行来源）

`python -m scripts.collect_review_batch --batch <安全批次名> --source <已登记来源键> --live` 只捕获固定公开地址的一次响应与回执；无 DB/游标/Outbox/C 写入/索引入口。键限于工具内固定登记的 ollama_vendor、vllm_vendor、nist_aml_2025、cac_genai_2023，非 sources.yaml 中已支持/启用 adapter。单请求20s，外层调用45s预算；拒绝重定向，限制字节数，不跟 Link 分页，不自动重试，attempt文件防同批再次出网。HTTP错误也保留有界响应证据，失败源暂停。

采集后 `--assemble --batch <批次名>` 离线整理待人审CSV、TXT、原始PDF附件和hash清单；可用 --paper-raw/--paper-sha256 引用已有论文原文（不再请求、不当新增采集）。只作展示摘录，HTML不执行脚本，CSV防公式注入；PDF未解析、技术报告不冒充正式标准、政策原页不自动证明现行效力。人工栏全部空白；原始清单/manifest不覆盖，应另存人工校验结果.csv填写。批次只能组装一次，不覆写用户校验或自动入库。工具/数据有问题先暂停，用户明确审批批次和范围后再单独开展正式处理/入库。

### 单次采集 → 独立审查 → 离线处理（非部署/非 C 写库）

2026-10-09 补充：采集脚本不再以“能解析”直接宣布 sample_validated。它只访问已登记的 arXiv endpoint 一次（HTTPS/逐跳主机校验、20s 请求超时、2MB 响应预算、无自动重试），保存 exact raw 和本地采集回执，不写 DB/游标、不启用来源。以下三步依次执行，上一项异常/REVIEW 时暂停；实际调用还应设有界外层预算。

```powershell
.venv311/Scripts/python.exe -m scripts.collect_document_sample --live
# 用上一项返回的 raw_uri、sha256、receipt_uri 替换占位符
.venv311/Scripts/python.exe -m scripts.audit_document_collection --raw-uri <raw_uri> --sha256 <sha256> --receipt-uri <receipt_uri>
.venv311/Scripts/python.exe -m scripts.collect_document_sample --raw-uri <raw_uri> --sha256 <sha256> --receipt-uri <receipt_uri>
```

审查退出码：0=PASS_COLLECTION，2=REVIEW（旧样本缺回执/空集/重复正文或时间异常），1=FAIL_COLLECTION。处理入口再次核对审查与原文 hash，仅 PASS_COLLECTION 写 data/processed；旧的无回执调用不再生成新产物，旧文件保留，**不补造回执**。`--raw-root` 自由输出路径入口停用；样本和回执限于 data/raw、data/collection，规则/fixture/人工真值不混入正式 C。

PASS_COLLECTION 只表示已登记窄主题单次样本的结构与本地回执一致，回执非上游数字签名/第三方认证；不证明全论文覆盖、相关性准确率、实时监测或 C 可消费。摘要始终标为 abstract，所有关键词候选 review 不当人工标签。

原文兼容补充：RawEvidenceStore 既有 hash 文件须大小/hash 核验后复用；损坏时拒绝，不覆盖、不自动修复。新文件 exclusive create 防竞争截断；写入非崩溃原子，写中断/并发读未完成文件可能失败关闭并保留现场。同一事务门禁/游标顺序不变；该保护不能代替对历史已 processed 原文的独立审计。arXiv CollectedItem 额外 metadata.snapshot_sha256 绑定快照，Fetcher 拒绝发现后换批次的字节；没有更改 HTTP API 或事件/实体版本协议。

### 业务启动（仍需维护停机与目标库核对）

```powershell
$env:DOCKER_BUILDKIT='0' # 本机 Buildx 中文路径错误时使用
docker compose build api
docker compose up -d --no-build
```

共享镜像同时用于 API、Worker、Beat。API 执行迁移并健康后才启动 Worker/Beat；API 挂载 raw 卷只读，以提供原始证据下载。默认宿主机只监听 `127.0.0.1:8000`。

**0010 发布注意**：仅 A 内部表改为 `a_sources/a_documents`，API URL/响应 ID/事件/游标不改。不要对仍在运行旧 A 进程的业务库直接执行上述升级；先停止旧 API/worker/beat，再迁移并一致启动当前镜像。C 名称/结构不变；C 已占用旧名后禁止强行 downgrade。真实库初始化顺序和权限需核对，见 [内部数据契约](../../../docs/A_DATA_CONTRACT.md)。本轮未业务部署。

通过环境/密钥管理注入 `SERVICE_API_KEY`；设置后所有 `/api/v1` 接口要求 `X-API-Key`，健康检查仍公开。默认 `ALLOW_ANONYMOUS_API=false`：没有密钥时受保护接口返回 503，错误/缺失请求密钥返回 401。空白密钥拒绝配置；配置错误不打印输入凭证。

**兼容变化（2026-10-09）**：旧本地环境无密钥不再自动放行；仅本地可信实验可显式设 `ENVIRONMENT=development` 和 `ALLOW_ANONYMOUS_API=true`。生产必须 `ENVIRONMENT=production`、匿名关闭并配置非空密钥，否则配置校验失败。不能在生产冒用 development 绕过部署要求。本轮不改用户 `.env`、不生成/提交凭证。当前仍是共享服务密钥，不提供 B/C 身份级 ACL；C 的网关负责用户权限、消费者身份和写操作预算。`EVENT_CONSUMERS` 默认 `["b","c"]`，未知消费者返回 404。

## 接口清单

| 方法与路径 | 内容 |
|---|---|
| GET `/healthz` | 数据库连通性 |
| GET `/api/v1/vulnerabilities` | 分页列表；`identifier` 精确匹配标识，`ai_relevant` 过滤兼容布尔字段 |
| GET `/api/v1/vulnerabilities/{id}` | 当前身份、版本、AI 判定、受影响产品、指标、各来源声明、证据 ID |
| GET `/api/v1/vulnerabilities/{id}/evidence` | 原始证据元数据，含 hash、来源角色、原始对象位置 |
| GET `/api/v1/vulnerabilities/{id}/history` | 已提交变更事件历史；不是完整时间点数据库快照 |
| GET `/api/v1/evidence/{id}` | 单条证据元数据 |
| GET `/api/v1/evidence/{id}/raw` | 校验 SHA-256 后以附件下载；限 raw 根目录内文件 |
| GET `/api/v1/sources` | 来源角色、实现/验证/启用状态，不输出配置或密钥 |
| GET `/api/v1/sources/health` | disabled/never_checked/healthy/stale/degraded；最近任务状态和隔离计数 |
| GET `/api/v1/documents` | 现有文档元数据；文档来源未接入时列表可能为空 |
| GET `/api/v1/documents/content` | 最新有正文的逻辑文档；默认 include，review/all 显式选择；分页参数兼容 |
| GET `/api/v1/documents/{document_id}/content` | 按逻辑 UUID 或版本行 UUID 查询；可指定 version；旧元数据行缺失正文/版本/证据返回 null |
| POST `/api/v1/jobs/collect` | `{ "source_code": "登记且已启用的来源" }`；返回 job_id |
| GET `/api/v1/jobs/{job_id}` | 任务状态、计数、错误，含 records_quarantined |
| GET `/api/v1/consumers/{consumer}/events` | 未确认事件，默认最多 50，`limit` 最大 200；可用 `entity_id` 限定某实体 |
| POST `/api/v1/consumers/{consumer}/acks` | `{ "event_ids": ["uuid"] }`；每次 1–200 个、重复确认幂等 |

列表参数 `limit` 为 1–200、`offset` ≥0；响应包含 `items/limit/offset/has_more`。普通列表分页是当前视图，不能用作可靠增量游标。未知 ID 返回 404，非法分页/UUID 返回 422；未启用来源提交返回 409。

## 字段语义与缺失值

- `ai_relevant=false` 是既有兼容列，不能推断 non-AI；详情 `ai.relevant=null` 表示尚未确认纳入，复核语义看 `ai.assessments`。
- `metrics` 保存原始分数/向量/版本/来源/证据；不平均不同来源的分数。`claims` 保留来源独立的 CWE、引用等声明。
- `affected` 与 `metrics` 按来源/native ID 选择最近证据版本；历史保留在原始证据。冲突仍展示多个来源，尚未实现完整字段优先级 Resolver。
- `epss=null`：本版尚未实现 EPSS 来源；不能写成 0。
- `kev.listed=true`：有 KEV 正向证据；`null`：没有本版可展示的正向证据，不能写成“未被利用”。完整目录缺席/撤回判定留待后续。
- `check_age_seconds` 是距最近检查的时间，不能称作“上游发布→采集延迟”。
- 证据 `raw_object_uri` 是 A 内部位置；B 应使用 `/evidence/{id}/raw` 下载，不自行访问文件系统。

## B/C 消费协议

### 文档内容的增量兼容（2026-10-09 实施中）

原 `/documents` 字段和历史行列表不变；新接口用于 A 内部审计/可选读取，**不是另定 C 的 HTTP 交付路径**。`logical_id` 标识来源/native ID 的文档，`id` 标识不可变版本行，`version` 是 A 全文档事实版本。创建/更新产生 `document.created/updated`，事件 `entity_id=logical_id`、`entity_version=version`、`payload.document_version_id=id`；业务行/事件/processed 同事务，完整处理后才提交游标。旧上游 article_version/modified_at 不覆盖当前事实。不存在可自动根据目录缺席判定的撤回，G1 撤回子项未完成。

`raw_sha256` 为上游原文字节，`content_hash` 为排序 JSON 的规范化文档（含元数据），`body_sha256` 仅正文文本。arXiv `body_kind=abstract`，不能当作全文；`parser_version` 与 SourceRecord 关联。新列表用一次 JOIN 取得证据，避免逐文档重复查库。fixture 逻辑 ID 的事件、内容与原文继续默认隐藏；显式测试参数不是用户权限。

论文文本关键词只生成 `relevance.decision=review` 与 `candidate_decision`，不得混入已确认 include 视图；风险层/机制是候选，不是人工真值或准确率。默认空 include 列表不等于未采集。下游必须保留该复核语义，不能仅据非 unknown 自动纳入。

未来 G5 映射：C `id←str(logical_id)`、`external_id←native_id`、`doc_type←document_type`、`body_text←body_text`、`content_hash←body_sha256`；A `version` 留在 C `meta.a_entity_version` 作倒序保护，**不直接当 C revision**（C revision/重切分仅在正文变更时提升）。body_kind、raw/source_record/hash/parser/relevance 放入 meta。字段/权限仍待三方确认；仅 A 内部改名已接受、0010 已编写，不依赖 create_all 自动改结构，业务库尚未迁移。

1. 首次可用列表建立当前索引，同时消费所有未确认事件；二者重复时按实体版本幂等更新。
2. 请求 `GET /api/v1/consumers/b/events`，逐条处理事件契约 `event_id/schema_version/entity_id/entity_version/changed_fields/evidence_ids/payload/created_at`。
3. 用 `entity_id` 获取当前详情和证据。详情可能比触发事件更新，B 保存详情的 `entity_version`。
4. 将索引更新和自身 event_id 去重状态持久化成功后，再 POST ACK。失败时保留未确认事件，下次仍可重放。
5. 重复 ACK 返回 200；批次含未知事件返回 404 且本批次不写确认。B 的确认不隐藏 C 的事件。
6. 本版不使用时间水位，避免较早创建但较晚提交的事务被永久跳过。并行消费者可能收到相同事件，必须按 event_id 去重。
7. 所有事件以各自 event_id 确认；同一版本仍可能包含多个不同声明事件，不按相同版本删除证据。旧事件不得覆盖已取得的新详情。

```powershell
Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/vulnerabilities?limit=10'
Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/consumers/b/events?limit=50'
# 仅在 B 已成功持久化后确认对应的 event_id；SERVICE_API_KEY 配置时附带 X-API-Key。
```

`published_at` 保留给后续 push 发布器；HTTP pull 使用 `event_receipts`，不将 B 的确认冒充全体下游已送达。旧 `audit_database.py` 的 unpublished WARN 反映此 legacy 列，不代表 B 的独立确认结果。

## 一次性验收

```powershell
# 先用当前代码构建镜像，再显式启动 pytest 独立验收栈：
$env:RUN_CONTAINER_E2E='1'
.\.venv311\Scripts\python.exe -m pytest -q --basetemp=data/test-tmp/<unique-run>
# 运行结束后恢复 RUN_CONTAINER_E2E 的原值；不可把默认 skipped 当作验收。
# 该 pytest 同时执行交付/双事务/文档/迁移/审计，不额外在业务栈写 fixture。
```

pytest 使用独立 `docker-compose.e2e.yml` 和随机 project/database，隔离 PG、Redis、raw/repo 卷；无宿主 API 端口、无 Beat、无外部数据源采集。密钥仅临时环境注入，不继承业务 `.env`。一次启动等待最多 45 秒；失败/超时保留现场并暂停；成功仅移除容器，保留独立卷。验收后不自动删除历史证据。

迁移验证只在该独立栈运行 `scripts/check_document_migrations_pg.py`，覆盖 fresh、全部逐级升级和 0010 保留/争用/回退保护；旧业务栈迁移脚本已退役。构建先安装 pyproject.toml 的运行/构建依赖，再复制源码并离线安装本项目；依赖层只随 manifest/安装器变化失效，当前并未完成依赖锁定或漏洞审计。

`smoke_delivery_pg.py` 使用合成 CVE 和 `mvp_fixture_*` 来源，验证 HTTP→Redis→Worker→PostgreSQL、结构化字段、hash 下载、独立 B/C ACK、更新与 no-op。每项任务只等待一次 Redis 完成通知，45 秒超时退出；不轮询。它与旧 I6/I7、fixture soak 写入入口均要求 `ENVIRONMENT=test` 及 `intel_e2e_<32位hex>` 独立 PG 库，否则在写入前报错；旧 `smoke_container_e2e.py` 只提示迁移命令、退出 2，不再写业务库。fixture 不计真实来源。

默认列表、详情、证据/原文、历史、文档、来源健康、事件 pull 和 ACK 已排除测试数据；fixture 的详情/原文默认 404，默认事件中也不出现。识别依据为保留的 `cve_fixture`、`mvp_fixture_*`、category=test_fixture 或 config.test_data=true。混合真实/fixture 声明的实体也保守隐藏，不能从真实身份旁路泄露合成断言。数据库不删除历史证据。

测试显式添加 `include_test_data=true`，ACK 同样需显式测试开关。此参数不是身份级 ACL；API 仍只用于可信内部服务，C 的正式用户入口不得透传测试开关。`smoke_delivery_pg.py` 已使用显式测试读取，并断言默认查询/事件为空；不要对正式消费者全局开启测试参数。

## 版本兼容与并发策略

- `kev.updated` / `nvd.updated` 应用新的上游观测证据时提升既有实体版本并更新 last_updated_at；新建从 1 开始。新 KEV 目录观测也可能涉及值未变的条目，版本提升不代表每个字段必然改变。
- Schema 形状仍为 1.0；依赖“KEV 更新永远同一个版本”的消费实现必须升级。B/C 每个 event_id 单独去重/确认，以 entity_version 防倒序覆盖；版本可跳跃，同一版本可有多个事件，不以版本代替 event_id。实际 B/C 未接入，兼容性仅在 A 合成消费者和契约测试验证。
- 四处行锁统一 `FOR UPDATE OF vulnerabilities`，不锁 JOIN 的 identifiers。所有采集事务先获取同一个 PostgreSQL 事务 advisory gate，直到 commit/rollback 释放；MVP 写入串行化，避免多实体逆序和首次插入竞争。
- 闸门采用 try-lock，busy 即明确失败，不阻塞或自旋。Worker 并发固定 2，不等于可并发修改同一实体。长采集会阻挡其他采集，吞吐/周期容量尚未验收；后续扩展应设计固定快照与有序分批调度，而不是移除保护或偷偷增加重试。
- 批量 ACK 先按 event_id 排序插入，避免重叠批次逆序争用唯一键；真实 PG 并发专项覆盖两个独立事务反向 ACK。

并发专项已由 pytest E2E 自动调用 `check_concurrency_pg.py`，根目录 AGENTS.md 将其列为发布必跑门禁。脚本只创建、删除本次随机隔离 PG 库，不修改业务库；覆盖双事务争用、busy run/cursor 保持及反向 ACK；只证明所测场景无死锁。

容量基线：同一 100 CVE 的 CVE/NVD 两个显式串行批次，共 200 次真实 PG 写入，输出耗时和吞吐；另测重叠事务立即 busy。此基线不含采集网络、限流、raw/parse、队列/Beat，因此**不是第二真实来源启用验收**。启用前仍须固定批量/窗口和单次运行预算，实测队列/事务时间、busy 率、内存与中断恢复；暂停后不轮询或擅自扩大等待。

`IngestionBusyError` 保持兼容：Celery FAILURE，IngestRun `failed/error_type=IngestionBusyError`，结束时间存在，`records_failed=0`；表示本次调度争用失败，不表示源坏数据。发生在记录成功检查之前，observed/committed/last_checked_at/连续失败数不改变，不自动重试。统计须单列并发争用，不能混入上游解析失败率。

迁移脚本仅创建随机命名的两个验证库并清理自身创建的库，检查 workspace/container head 一致、fresh、每一级 revision、全部 metadata 表和列。业务库不删除。

## 未完成边界

真实 B/C 地址、B 索引确认方式、C 工具接入和最终权限要求尚未提供；HTTP pull 是 A 首版选择，需要真实联调验收。EPSS、GHSA/OSV、论文/厂商等来源、人工标注冻结、完整版本语义、自动 quarantine 重放与生产监控仍待后续阶段。
