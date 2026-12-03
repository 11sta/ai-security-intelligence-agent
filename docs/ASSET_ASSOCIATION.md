# 有证据的资产版本评估


`GET /api/cves/{cve_id}/assets/{asset_id}/assessment` 读取现有资产与已接受的
CNA 来源版本状态，不调用模型、不扫描资产、不写入 `affected_assets`。
不存在的 CVE/资产返回 404；有记录但缺少来源、身份、版本或可信映射时返回
`unknown`，不能视作安全。原有详情/列表接口保持不变。

结果 `status` 为 `affected_candidate`（声明范围内的候选）、`not_affected`
（来源明确不受影响）、`different_product`（没有精确产品身份匹配）或 `unknown`；
附带 `reason`、`evidence`（来源 URL、原始 SHA-256、解析器和采集时间）、原始
`declarations` 与限制说明。它不证明部署配置、互联网暴露、可利用性或资产台账新鲜度。
当前仅计算显式 `versionType=semver` 的数字发布版本与上下界、状态变化；预发布、
通配符、git/rpm/custom、无类型展示字符串和矛盾声明保持未知，不从修复版本反推。

离线批次入口（证据 JSON 包含 `source_id/raw_sha256/captured_at/parser_version/locator`，
解析器版本为 `pipeline-cna-asset-v1`；CSV 至少含 `id,vendor,product,version`）：

```powershell
python -m pipeline.asset_assessment_cli --cna-raw <原始CNA文件> --evidence <证据JSON> --assets-csv <已授权CSV> --output <新结果文件>
```

批次入口只读取本地文件、核对原文哈希，并创建新结果文件；不会联网、改库或覆盖已有结果。
厂商/产品别名默认不推断。只有经负责人确认的映射才可通过 `--identity-map` 或服务端
`ASSET_IDENTITY_MAPPINGS_JSON` 配置：JSON 列表中每项含 `asset_vendor`、`asset_product`、
`source_vendor`、`source_product`、`basis`，可用 `asset_id` 将映射限定为单条资产。
依据随结果返回；不得由模型自动生成确认依据。
POC/论文关联和 POC 可用性验证是独立能力，不因资产评估上线而宣称完成。


## 验证与交付边界

测试覆盖合成资产与CNA范围的正例、修复边界、未知版本、厂商歧义、冲突声明、缺失来源及只读API。真实案例的原文、资产身份映射和运行结果仅保留在本地待校验证据目录，不进入Git或正式索引。

新的GET只消费已经交付至C的版本头；离线CLI可以处理本地hash绑定的CNA快照。离线评估成功不等于该CVE已交付或已关联到C的正式资产关系。现有QA与资产列表不会自动把候选升级为确认影响。
