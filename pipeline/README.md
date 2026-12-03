# 情报采集与结构化富化（pipeline）

本目录实现情报的采集、处理与离线结构化富化，以独立进程/容器运行，与 `app/` 侧通过
`shared/` 中的数据契约解耦。契约定义见 `shared/models.py`（14 张表）与 `shared/enums.py`（全局枚举词汇表）。

## 目录职责

| 路径 | 职责 |
|---|---|
| `sources/` | 来源登记、安全采集与适配器；`legacy/` 仍被引用，不是废弃代码 |
| `parsers/`、`neutral/`、`contracts.py` | 解析及中立数据契约 |
| `processing.py`、`review.py`、`storage.py` | 正文处理、采集回执审核与离线证据 |
| `enrich/` | CVSS、CWE、CPE、EPSS、KEV、版本及修复事实解析与协调 |
| `aisec/`、`relevance/` | AI 安全领域分类及产品相关性判定 |
| `persistence/` | 内部模型、不可变原文、去重、两阶段游标、事务与隔离 |
| `cycle.py`、`processing_scheduler.py`、`processing_runtime.py` | 持久处理周期、调度及显式运行入口 |
| `postprocess.py`、`sources/legacy/cna_api.py` | 处理周期后的显式 CVE 提及补采与质量 Job |
| `worker.py`、`runtime.py`、`scheduler.py` | 捕获/离线处理入口及捕获调度 |
| `delivery.py`、`cve_delivery.py`、`ingest.py` | 生成交付任务，按 `documents` / `cves` 等契约表受控写入 |
| `monitoring*`、`alert_log*`、`cycle_review*`、`cycle_recovery*`、`quarantine*` | 监控、审计与显式受控恢复 |
| `contract_verification.py`、`c_delivery_cli.py` | 契约源码版本校验与隔离验收入口 |

为避免导入回归，目前保留原模块名；根目录 CLI 不是第二套业务实现。
`__init__.py` 保留职责契约，导入本包不会自动启动采集或写库。

## 安装与安全检查

在项目根目录安装依赖即可；产品登记配置为 `configs/ai_products.yaml`。

以下检查不访问数据库或采集来源：

```powershell
python -m pipeline.worker --check
python -m pipeline.collect --check
python -m pipeline.processing_runtime --check
```

调度示例默认全部禁用，不得将模板直接当作真实来源准入。Compose 的 `pipeline`
服务属于 `pipeline-manual` profile，默认只执行 `--check`，不随普通 `docker compose up` 自动启动。

## 数据交付边界

本模块通过现有会话与模型交付 `sources/documents/cves/cve_documents` 四表。新文档为
`pending` 状态，正文更新保留版本语义；索引、向量检索、Agent 与 UI 由 `app/` 侧独占。
`c_delivery_cli --execute` 仅允许一次性隔离测试目标，并逐字节验证契约源码。

## 测试

`../tests/unit/` 接收直接使用 pipeline 的单元测试；`../tests/fixtures/` 只含它们需要的合成
fixture。持久集成与容器/PG 并发测试继续保留在原工程全量门禁中。

真实原文、回执、审核包、库 dump、模型与密码不纳入代码交付。
