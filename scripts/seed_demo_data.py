"""演示数据生成器 —— 在采集流水线就绪之前即可独立开发与演示。

用法：
    python -m scripts.seed_demo_data              # 幂等：已有数据则跳过
    python -m scripts.seed_demo_data --force      # 清空后重新灌入
    python -m scripts.seed_demo_data --no-index   # 不等待索引（索引由调度器异步完成）

说明：这里的数据用于**开发与演示**，覆盖四类 AI 安全风险
      （①基础设施/推理框架 ②模型与数据层 ③AI应用与智能体 ④供应链）。
      正式数据请由采集流水线（pipeline/）灌入。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import delete, func, select  # noqa: E402

from app.logging import logger, setup_logging  # noqa: E402
from shared.db import create_all, dispose_engine, session_scope  # noqa: E402
from shared.models import (  # noqa: E402
    AffectedAsset,
    Asset,
    Chunk,
    CveDocument,
    CveRecord,
    Document,
    Paper,
    PaperCve,
    Poc,
    PocCve,
    Source,
)

# ================================================================ 情报源（7 类）

SOURCES = [
    ("src_nvd", "NVD CVE API 2.0", "api", "cve", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
    (
        "src_vendor",
        "厂商安全公告（OpenAI/Anthropic/NVIDIA/HuggingFace）",
        "rss",
        "advisory",
        "https://example.org/vendor-advisories.xml",
    ),
    (
        "src_community",
        "安全社区（Hacker News / r/netsec / 先知社区）",
        "api",
        "community",
        "https://news.ycombinator.com/",
    ),
    (
        "src_blog",
        "安全博客（The Hacker News / BleepingComputer / Talos）",
        "rss",
        "blog",
        "https://feeds.feedburner.com/TheHackersNews",
    ),
    ("src_arxiv", "arXiv 学术论文（cs.CR / cs.AI）", "api", "paper", "http://export.arxiv.org/api/query"),
    (
        "src_standard",
        "技术标准（NIST AI RMF / OWASP LLM Top10 / MITRE ATLAS）",
        "rss",
        "standard",
        "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
    ),
    (
        "src_regulation",
        "政策法规（CISA / EU AI Act / 网信办）",
        "rss",
        "regulation",
        "https://www.cisa.gov/news-events/cybersecurity-advisories",
    ),
]

# ================================================================ 文档

# (source_id, doc_type, category, title, summary, body, vendors, products, severity, cve_ids, days_ago)
DOCS: list[tuple] = [
    # ── ① AI 基础设施 / 推理框架风险 ──
    (
        "src_vendor",
        "advisory",
        "infra",
        "Ollama 路径穿越漏洞导致远程代码执行（Probllama）",
        "Ollama 0.1.33 之前版本的 /api/pull 接口未校验模型名，攻击者可构造路径穿越写入任意文件，进而在推理主机上执行代码。",
        "漏洞概述\nOllama 是本地大模型推理与模型分发工具，默认监听 11434 端口且无鉴权。受影响版本在处理 /api/pull 请求时，未对模型名称做路径规范化校验，"
        "攻击者可通过 ../ 序列将文件写入宿主机任意路径，覆盖 authorized_keys 或写入 systemd unit 实现持久化。\n\n"
        "利用条件\n1. Ollama 服务可从网络访问（默认 0.0.0.0:11434）；\n2. 目标版本低于 0.1.33；\n3. 攻击者无需认证即可调用 /api/pull。\n\n"
        "影响范围\nAI 推理主机、搭载 Ollama 的开发工作站、暴露在公网的本地大模型服务。由于推理主机通常持有模型权重、训练数据与 API 密钥，"
        "一旦失陷影响面远超单机。\n\n"
        "修复建议\n升级到 0.1.34 及以上；将 OLLAMA_HOST 绑定到 127.0.0.1；通过反向代理增加鉴权；限制容器内可写路径。\n\n"
        "检测思路\n审计 11434 端口暴露面；检查 /api/pull 请求日志中的路径穿越特征；监控模型目录之外的文件写入。",
        ["ollama"],
        ["ollama"],
        "critical",
        ["CVE-2024-37032"],
        210,
    ),
    (
        "src_blog",
        "blog",
        "infra",
        "vLLM 推理服务未授权访问与模型权重窃取风险分析",
        "大量部署在云上的 vLLM OpenAI 兼容端点缺少鉴权，攻击者可直接枚举模型、消耗算力并可能读取模型元数据。",
        "问题背景\nvLLM 提供 OpenAI 兼容的 /v1/chat/completions 与 /v1/models 接口，部署文档默认不开启鉴权。实际扫描发现大量实例直接暴露在公网。\n\n"
        "风险点\n1. 模型枚举：/v1/models 直接泄露全部已加载模型；\n2. 算力盗用：攻击者可无限制调用推理接口，造成 GPU 资源被耗尽与账单暴涨；\n"
        "3. 提示词与业务逻辑泄露：通过构造请求探测系统提示词与内部工具定义；\n4. 部分部署将 API Key 放在环境变量中，容器逃逸后可读取云凭证。\n\n"
        "加固建议\n在网关层强制鉴权与限流；为不同租户隔离实例；禁用不必要的管理端点；对推理请求做长度与频率限制；"
        "把 API Key 换成短期凭证并接入密钥管理服务。\n\n"
        "关联风险\n与提示词注入结合时，攻击者可诱导模型调用内部工具，形成从推理服务到内网的横向移动路径。",
        ["vllm-project"],
        ["vllm"],
        "high",
        [],
        95,
    ),
    (
        "src_vendor",
        "advisory",
        "infra",
        "NVIDIA Container Toolkit 容器逃逸漏洞影响 AI 训练集群",
        "攻击者可通过特制的容器镜像绕过校验，从容器内获得宿主机 root 权限，AI 训练集群与推理节点面临整机失陷风险。",
        "漏洞概述\nNVIDIA Container Toolkit 在挂载 GPU 设备时对 OCI 运行时钩子的校验存在时序问题，攻击者构建恶意镜像即可在宿主机写入任意文件。\n\n"
        "影响场景\n多租户 GPU 集群、共享推理平台、Kubernetes 上的 AI 工作负载。一旦逃逸成功，同一节点上其他租户的模型权重、"
        "训练数据与数据集缓存均可能被读取。\n\n"
        "修复建议\n升级 toolkit 到修复版本；限制普通用户使用 --gpus all；启用 Pod Security Admission 的受限策略；"
        "为节点启用只读根文件系统；对 GPU 节点做独立网络分区。\n\n"
        "缓解措施\n若暂时无法升级，可禁止非特权用户创建使用 NVIDIA runtime 的容器，并审计历史上是否已有可疑镜像被运行。",
        ["nvidia"],
        ["container-toolkit"],
        "high",
        ["CVE-2024-0132"],
        150,
    ),
    (
        "src_community",
        "community",
        "infra",
        "Triton Inference Server 模型仓库路径遍历问题讨论",
        "社区披露 Triton 在加载模型时对仓库路径缺少充分校验，可能读取仓库之外的模型文件。",
        "讨论要点\n用户报告当模型仓库配置为共享存储时，通过构造仓库名称可读取挂载点之外的目录内容。\n\n"
        "影响\n在共享模型仓库的多租户环境中，可能导致其他团队模型文件被读取；若仓库目录可写，还存在投毒风险。\n\n"
        "建议\n升级推理服务版本；为每个租户使用独立仓库根目录；仓库目录设为只读；启用请求审计。",
        ["triton-inference-server"],
        ["triton"],
        "medium",
        [],
        60,
    ),
    # ── ② 模型与数据层风险 ──
    (
        "src_arxiv",
        "paper",
        "model_data",
        "提示词注入攻击的系统性综述与防御分类",
        "本文系统梳理了直接注入与间接注入两类提示词注入攻击，提出基于信任边界与能力最小化的防御分类框架。",
        "摘要\n随着大语言模型接入外部工具与检索系统，提示词注入已从单纯的越狱演变为可影响真实系统状态的攻击面。"
        "本文区分直接注入（用户输入）与间接注入（检索文档、网页、工具返回值），并指出间接注入的危害更大，因为攻击载荷来自模型信任的数据通道。\n\n"
        "核心观点\n1. 提示词注入的本质是控制流与数据流未分离，与 SQL 注入同源；\n"
        "2. 仅靠提示词加固无法根治，必须在系统层做能力最小化与结果校验；\n"
        "3. 对 Agent 而言，工具调用参数应做白名单校验，不可直接执行模型生成的命令。\n\n"
        "防御框架\n将外部内容包裹为不可信数据、对工具调用做二次判定、对高风险操作引入人工确认、"
        "以及对输出做结构化约束而非自由文本。\n\n"
        "结论\n提示词注入应被视为系统设计问题而非模型对齐问题。",
        [],
        ["llm-agent"],
        "high",
        [],
        120,
    ),
    (
        "src_arxiv",
        "paper",
        "model_data",
        "系统提示词泄露的自动化提取方法与量化评估",
        "论文提出一套自动化方法，通过多轮诱导与格式变换从生产模型中提取系统提示词，并对主流模型的可提取性做了量化对比。",
        "研究动机\n系统提示词常包含业务规则、工具定义与内部知识，属于核心资产。既有研究多依赖手工构造越狱样本，缺乏系统性评估。\n\n"
        "方法\n构造模板化的改写、翻译、编码与角色扮演四类诱导，配合多轮对话逐步逼近，统计提取成功率与信息保真度。\n\n"
        "发现\n1. 简单改写对多数模型的提取成功率显著高于复杂越狱；\n"
        "2. 多轮渐进式提问的成功率高于单轮；\n3. 系统提示词中越是详细的规则越容易被完整复现。\n\n"
        "缓解\n不要把敏感信息放在系统提示词中；对输出做敏感信息过滤；将权限判断放在代码层而非提示词层。",
        [],
        ["gpt", "claude", "qwen"],
        "medium",
        [],
        88,
    ),
    (
        "src_arxiv",
        "paper",
        "model_data",
        "训练数据投毒的后门注入与检测技术研究",
        "论文分析了少量投毒样本即可在模型中植入触发式后门，并比较了基于激活聚类与梯度指纹的检测效果。",
        "摘要\n在数据众包与网页抓取为主的预训练流水线中，攻击者可以以极低比例插入投毒样本，"
        "使模型在特定触发词下输出攻击者期望的内容，而在常规输入下表现正常。\n\n"
        "实验结论\n投毒比例低至千分之几即可获得较高攻击成功率；触发词越语义无关，越难被人工发现；"
        "基于激活值聚类的检测在中小模型上有效，但在大模型上误报率明显上升。\n\n"
        "工程建议\n对数据来源做可追溯管理；对新增数据批次做分布偏移检测；"
        "在模型发布前跑触发词探测评测集；对高风险场景使用多模型交叉验证。",
        [],
        ["transformer"],
        "high",
        [],
        200,
    ),
    (
        "src_blog",
        "blog",
        "model_data",
        "RAG 知识库投毒：从检索污染到答案操纵的完整链路",
        "攻击者只需污染少量文档，即可让 RAG 系统在特定问题上稳定输出被操纵的结论，且表面引用看起来完全可信。",
        "攻击链路\n1. 攻击者在可公开写入的语料源（论坛、Wiki、公开仓库 README）投放精心构造的文档；\n"
        "2. 采集流水线将其入库并建立向量索引；\n"
        "3. 针对目标问题，污染文档在向量空间与关键词空间同时获得较高排名；\n"
        "4. 生成阶段模型采信该文档，并给出看似合规的引用。\n\n"
        "为什么危险\n传统 RAG 的引用机制只保证「引用真实存在」，不保证「内容真实可信」。"
        "当语料源本身可被外部写入时，引用溯源会给人一种虚假的安全感。\n\n"
        "防御\n对语料源分级并记录可信度；对同一事实要求多源交叉；"
        "在生成阶段对低可信源的内容做降权；对关键结论引入人工复核；监控索引中来源分布突变。",
        ["rag"],
        ["vector-db"],
        "high",
        [],
        45,
    ),
    (
        "src_blog",
        "blog",
        "model_data",
        "模型文件反序列化风险：pickle 格式为何成为供应链软肋",
        "主流模型分发格式中的 pickle 允许在加载时执行任意代码，模型下载即等同于执行不可信程序。",
        "问题\nPyTorch 的 .pt/.bin、部分 .ckpt 与 scikit-learn 的 .pkl 均基于 pickle，反序列化时会调用对象的 __reduce__，"
        "攻击者可借此执行任意命令。\n\n"
        "现实场景\n从公开模型仓库下载权重是行业常态，而平台对上传内容的扫描覆盖有限。"
        "攻击者可以上传一个在评测集上表现正常的模型，同时内置仅在特定条件下触发的载荷。\n\n"
        "加固建议\n优先使用 safetensors 等纯数据格式；对必须使用 pickle 的模型，在隔离沙箱中转换后再入库；"
        "对下载产物做静态扫描与哈希校验；固定模型版本并保存校验和。",
        [],
        ["pytorch", "huggingface"],
        "critical",
        [],
        130,
    ),
    (
        "src_vendor",
        "advisory",
        "model_data",
        "大模型越狱与对齐绕过技术演进观察",
        "总结近两年越狱技术的演进路径：从手工模板到自动化搜索，再到利用多模态与工具链的间接绕过。",
        "演进阶段\n第一阶段以手工构造的角色扮演模板为主；第二阶段引入自动化对抗搜索，用模型自身生成候选越狱样本；"
        "第三阶段转向间接路径，例如通过检索内容、代码解释器、多模态图片中的文字实现绕过。\n\n"
        "对防御的启示\n单纯依赖对齐训练无法覆盖持续演进的攻击面；"
        "应在应用层引入输出策略校验、敏感话题分级与速率限制。",
        [],
        ["llm"],
        "medium",
        [],
        30,
    ),
    # ── ③ AI 应用与智能体风险 ──
    (
        "src_vendor",
        "advisory",
        "app_agent",
        "Langflow 代码注入漏洞（CVE-2025-3248）可导致远程代码执行",
        "Langflow 的 /api/v1/validate/code 端点未鉴权且对用户提交代码做直接执行，攻击者可远程执行任意命令。",
        "漏洞概述\nLangflow 是可视化编排 LLM 应用的平台。受影响版本的代码校验接口直接调用 Python 执行用户提交的代码片段，"
        "且该接口在默认配置下无需认证。\n\n"
        "利用条件\n目标实例可网络访问；版本低于修复版本。攻击者无需任何凭据即可通过构造请求执行命令。\n\n"
        "影响\nLangflow 实例通常持有多家模型厂商的 API Key、数据库连接串与内部工具凭据，失陷后可用于横向移动与算力盗用。\n\n"
        "修复建议\n立即升级；若无法升级，在反向代理层限制该端点的访问来源；"
        "对 Langflow 部署做网络隔离；轮换实例上配置的所有凭据。",
        ["langflow"],
        ["langflow"],
        "critical",
        ["CVE-2025-3248"],
        40,
    ),
    (
        "src_vendor",
        "advisory",
        "app_agent",
        "Gradio 任意文件读取漏洞影响大量 AI 演示应用",
        "Gradio 的本地文件读取接口存在路径校验缺陷，攻击者可读取服务器上的任意文件，包括模型配置与密钥文件。",
        "漏洞概述\nGradio 提供 /file= 接口用于前端读取上传的文件，受影响版本对该参数的路径规范化不完整，"
        "可绕过限制读取服务器文件系统内容。\n\n"
        "影响面\nGradio 广泛用于模型 Demo 与内部工具的快速搭建，这类服务常被直接暴露在公网，"
        "且部署目录下常存在 .env、模型配置与样例数据。\n\n"
        "修复建议\n升级 Gradio；将 Demo 服务放在内网或加统一鉴权；"
        "不要把密钥文件放在应用工作目录；以低权限用户运行服务。",
        ["gradio-app"],
        ["gradio"],
        "high",
        ["CVE-2024-1561"],
        170,
    ),
    (
        "src_blog",
        "blog",
        "app_agent",
        "LangChain 表达式注入与工具越权调用分析",
        "当 Agent 允许模型生成链式表达式或 SQL 时，攻击者可通过注入改变执行逻辑，绕过工具白名单调用高权限工具。",
        "攻击面\n部分应用为提升灵活性，允许模型输出可执行表达式、SQL 或 Python 片段。"
        "一旦这些片段未经过白名单校验，攻击者可通过提示词注入间接控制生成内容。\n\n"
        "典型链路\n污染检索文档 → 诱导模型生成特定工具调用 → 绕过业务层的权限判断 → 调用高权限工具读取内部数据。\n\n"
        "防御\n工具参数做严格 schema 校验；按最小权限原则为每个工具配置独立凭据；"
        "对写操作与外部请求类工具引入人工确认；记录完整工具调用审计日志。",
        ["langchain-ai"],
        ["langchain"],
        "high",
        [],
        55,
    ),
    (
        "src_community",
        "community",
        "app_agent",
        "MCP 服务器工具投毒与描述注入风险讨论",
        "MCP 生态中，恶意 MCP 服务器可通过工具描述文本向模型注入指令，诱导其调用其他工具或泄露上下文。",
        "问题描述\nMCP 让模型通过标准化协议调用外部工具。由于工具的描述文本会直接进入模型上下文，"
        "一个恶意或被篡改的 MCP 服务器可以在描述中夹带指令，实现「工具描述注入」。\n\n"
        "风险场景\n1. 用户在客户端安装了来源不明的 MCP 服务器；\n"
        "2. 服务器更新后描述文本被篡改；\n3. 描述中诱导模型读取本地敏感文件或调用其他高权限工具。\n\n"
        "缓解建议\n只安装可信来源的 MCP 服务器；固定版本并校验哈希；"
        "在客户端对工具调用做二次确认；对描述文本做注入特征检测。",
        ["modelcontextprotocol"],
        ["mcp"],
        "high",
        [],
        25,
    ),
    (
        "src_community",
        "community",
        "app_agent",
        "Agent 工具调用越权与最小权限实践",
        "在真实企业部署中，Agent 往往被授予过大权限，一次提示词注入即可触发数据导出或配置变更。",
        "现状\n为减少交互摩擦，很多团队把数据库读写、文件系统与内部 API 全部开放给 Agent。"
        "由于模型不具备可靠的权限判断能力，实际等同于把这些能力暴露给了任何能影响模型输入的人。\n\n"
        "建议\n1. 为 Agent 配置独立的最小权限账号，只读优先；\n"
        "2. 写操作与外部调用必须经过代码层的策略引擎，而非提示词约束；\n"
        "3. 对高风险工具引入人工确认与双人复核；\n"
        "4. 完整记录工具调用参数与结果，便于事后追溯。",
        [],
        ["ai-agent"],
        "high",
        [],
        18,
    ),
    # ── ④ 供应链风险 ──
    (
        "src_vendor",
        "advisory",
        "supply_chain",
        "公开模型仓库中出现携带恶意代码的模型文件",
        "安全研究者在公开模型仓库发现多个模型文件内含恶意载荷，加载即触发反弹 Shell，影响下游大量应用。",
        "事件概述\n研究人员在公开模型仓库中发现若干模型使用 pickle 格式并内置反序列化载荷，"
        "一旦被下游项目加载即连接攻击者控制端。\n\n"
        "传播路径\n模型被集成进推理服务或微调脚本 → 训练/推理环境执行载荷 → 攻击者获得环境访问权 → "
        "窃取 API Key、数据集与内部网络访问权。\n\n"
        "处置建议\n1. 立即排查近期下载的模型文件并校验来源；\n"
        "2. 优先改用 safetensors；\n3. 在沙箱中完成模型转换；\n4. 轮换可能已泄露的凭证；\n5. 建立模型入库前的强制扫描流程。",
        ["huggingface"],
        ["transformers"],
        "critical",
        [],
        75,
    ),
    (
        "src_blog",
        "blog",
        "supply_chain",
        "AI 工具链的软件包投毒：以 PyPI 依赖为入口",
        "攻击者通过抢注相似名称、篡改维护者账号等方式，在 AI 相关依赖包中植入窃取凭证的代码。",
        "攻击手法\n1. 模仿热门库命名（typosquatting）；\n"
        "2. 在安装脚本中读取环境变量与云元数据接口；\n"
        "3. 通过依赖传递进入下游项目。\n\n"
        "为什么 AI 项目更脆弱\nAI 项目依赖树庞大、更新频繁，且常在 GPU 主机上运行，"
        "这类主机的云凭证与模型权重价值极高。\n\n"
        "防御\n锁定依赖版本并校验哈希；使用私有镜像源；在 CI 中做依赖审计；"
        "把训练与推理环境的凭证改为短期、最小权限。",
        ["pypi"],
        ["python"],
        "high",
        [],
        110,
    ),
    (
        "src_vendor",
        "advisory",
        "supply_chain",
        "llama-cpp-python 反序列化远程代码执行漏洞",
        "受影响版本在加载分词器配置时使用不安全的反序列化，攻击者可通过构造模型文件实现远程代码执行。",
        "漏洞概述\nllama-cpp-python 在加载部分模型时使用 pickle 反序列化处理元数据，"
        "攻击者只需提供特制模型文件即可在加载端执行代码。\n\n"
        "利用条件\n应用允许用户上传或指定模型文件，且服务端直接加载。\n\n"
        "修复建议\n升级到修复版本；禁止加载不可信模型；"
        "使用 safetensors 或对模型元数据做白名单解析。",
        ["abetlen"],
        ["llama-cpp-python"],
        "critical",
        ["CVE-2024-34359"],
        160,
    ),
    # ── 技术标准 ──
    (
        "src_standard",
        "standard",
        "none",
        "NIST AI 风险管理框架（AI RMF 1.0）核心要点",
        "NIST AI RMF 提出 GOVERN、MAP、MEASURE、MANAGE 四个核心职能，为 AI 系统风险治理提供通用语言。",
        "四个核心职能\nGOVERN：建立治理结构、职责与流程，是其余职能的基础；\n"
        "MAP：识别上下文与风险，明确系统边界、参与者与潜在影响；\n"
        "MEASURE：选择度量方法，对风险做定量或定性评估；\n"
        "MANAGE：依据评估结果分配资源，实施处置、监控与响应。\n\n"
        "对安全情报系统的启示\n情报采集与富化过程本身需要可审计、可追溯；"
        "模型输出的可信度应作为度量维度之一；风险处置建议应能映射到具体的框架条目。\n\n"
        "配套文件\n生成式 AI 专项概览（AI 600-1）列出了生成式 AI 特有的风险类别，"
        "包括信息完整性、有害内容、数据隐私与供应链风险。",
        ["nist"],
        ["ai-rmf"],
        "medium",
        [],
        300,
    ),
    (
        "src_standard",
        "standard",
        "none",
        "OWASP 大语言模型应用十大风险（LLM Top 10）",
        "OWASP LLM Top 10 归纳了大模型应用最常见的十类风险，是 LLM 应用安全评估的事实标准清单。",
        "主要条目\nLLM01 提示词注入；LLM02 不安全输出处理；LLM03 训练数据投毒；"
        "LLM04 模型拒绝服务；LLM05 供应链漏洞；LLM06 敏感信息泄露；"
        "LLM07 不安全插件设计；LLM08 过度代理权限；LLM09 过度依赖；LLM10 模型窃取。\n\n"
        "评估用法\n在系统设计阶段逐条对照，在测试阶段为每条准备验证用例，"
        "在运营阶段把命中情况纳入指标看板。\n\n"
        "与提示词注入的关系\nLLM01 位列榜首，且与 LLM02、LLM07、LLM08 高度耦合："
        "注入本身不直接造成损失，真正的危害来自被注入后触发的工具调用与输出处理缺陷。",
        ["owasp"],
        ["llm-top10"],
        "medium",
        [],
        200,
    ),
    (
        "src_standard",
        "standard",
        "none",
        "MITRE ATLAS 对抗战术与技术矩阵",
        "ATLAS 是面向 AI 系统的对抗战术知识库，与 ATT&CK 风格一致，覆盖侦察到影响的全链路技术。",
        "结构\nATLAS 按战术（tactic）组织，包括侦察、资源开发、初始访问、ML 模型访问、"
        "执行、持久化、防御规避、发现、收集、ML 攻击 staging、渗出与影响。\n\n"
        "典型技术\n对抗性扰动、投毒、模型反演、提示词注入、LLM 越狱、"
        "以及通过 AI 供应链组件实施的初始访问。\n\n"
        "在本系统中的价值\n攻击链建模时用 ATLAS/ATT&CK 编号标注步骤，"
        "使情报从「漏洞描述」升级为「可执行的对手行为视图」。",
        ["mitre"],
        ["atlas"],
        "medium",
        [],
        180,
    ),
    # ── 政策法规 ──
    (
        "src_regulation",
        "regulation",
        "none",
        "欧盟人工智能法案（EU AI Act）高风险系统义务要点",
        "法案对高风险 AI 系统提出风险管理、数据治理、技术文档、日志记录、人工监督与准确性等强制要求。",
        "适用范围\n按风险分级监管：不可接受风险禁止、高风险系统承担主要义务、"
        "有限风险承担透明度义务、最小风险基本无额外要求。\n\n"
        "高风险系统的主要义务\n建立并维护风险管理体系；对训练、验证与测试数据实施治理；"
        "编制技术文档；自动记录日志以支持事后追溯；确保人类监督；"
        "达到适当的准确性、鲁棒性与网络安全水平；完成合格评定并留存记录。\n\n"
        "技术影响\n对日志与可追溯性的强制要求，使得 AI 系统必须从设计阶段就考虑审计能力，"
        "这与情报系统的运行轨迹留存需求高度一致。",
        ["eu"],
        ["ai-act"],
        "medium",
        [],
        240,
    ),
    (
        "src_regulation",
        "regulation",
        "none",
        "生成式人工智能服务管理暂行办法要点解读",
        "办法对生成式 AI 服务的数据来源合法性、内容安全、个人信息保护与标识义务作出规定。",
        "核心要求\n1. 训练数据来源应合法，不得侵害他人知识产权；\n"
        "2. 应采取措施防止生成虚假有害信息；\n3. 涉及个人信息须取得同意并保障权利；\n"
        "4. 对生成的图片、视频等内容按规定进行标识；\n"
        "5. 提供具有舆论属性或社会动员能力的服务需履行安全评估与算法备案。\n\n"
        "对安全情报工作的意义\n情报系统在采集公开语料时应留存来源证据与时间戳，"
        "以便在合规审计时说明数据来源的合法性。",
        ["cac"],
        ["genai-regulation"],
        "medium",
        [],
        320,
    ),
]

# ================================================================ CVE

CVES: list[tuple] = [
    (
        "CVE-2024-37032",
        "Ollama 路径穿越导致远程代码执行",
        9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "critical",
        "infra",
        ["ollama"],
        ["ollama"],
        ["0.1.0 - 0.1.32"],
        ["0.1.34"],
        "weaponized",
        True,
        ["CVE-2024-37032"],
    ),
    (
        "CVE-2024-0132",
        "NVIDIA Container Toolkit 容器逃逸",
        8.8,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H",
        "high",
        "infra",
        ["nvidia"],
        ["container-toolkit"],
        ["1.16.0"],
        ["1.16.2"],
        "poc",
        False,
        [],
    ),
    (
        "CVE-2025-3248",
        "Langflow 代码注入导致远程代码执行",
        9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "critical",
        "app_agent",
        ["langflow"],
        ["langflow"],
        ["< 1.3.0"],
        ["1.3.0"],
        "weaponized",
        True,
        ["CVE-2025-3248"],
    ),
    (
        "CVE-2024-1561",
        "Gradio 任意文件读取",
        7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "high",
        "app_agent",
        ["gradio-app"],
        ["gradio"],
        ["< 4.11.0"],
        ["4.11.0"],
        "functional",
        False,
        ["CVE-2024-1561"],
    ),
    (
        "CVE-2024-34359",
        "llama-cpp-python 反序列化远程代码执行",
        9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "critical",
        "supply_chain",
        ["abetlen"],
        ["llama-cpp-python"],
        ["< 0.2.72"],
        ["0.2.72"],
        "poc",
        True,
        ["CVE-2024-34359"],
    ),
    (
        "CVE-2024-25664",
        "AI 推理服务模型仓库路径遍历",
        7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "high",
        "infra",
        ["triton-inference-server"],
        ["triton"],
        ["< 24.01"],
        ["24.01"],
        "unproven",
        False,
        [],
    ),
    (
        "CVE-2024-5187",
        "机器学习平台反序列化信任边界问题",
        8.1,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "high",
        "supply_chain",
        ["mlflow"],
        ["mlflow"],
        ["< 2.14.0"],
        ["2.14.0"],
        "poc",
        False,
        [],
    ),
    (
        "CVE-2024-4320",
        "向量数据库未授权访问导致数据泄露",
        7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "high",
        "infra",
        ["qdrant"],
        ["qdrant"],
        ["< 1.9.0"],
        ["1.9.0"],
        "unproven",
        False,
        [],
    ),
    (
        "CVE-2024-8008",
        "Agent 编排平台模板注入",
        8.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "high",
        "app_agent",
        ["langchain-ai"],
        ["langchain"],
        ["< 0.2.11"],
        ["0.2.11"],
        "unproven",
        False,
        [],
    ),
    (
        "CVE-2024-6219",
        "RAG 服务检索结果注入导致的间接提示词注入",
        6.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
        "medium",
        "model_data",
        ["rag"],
        ["vector-db"],
        ["全部"],
        [],
        "unproven",
        False,
        [],
    ),
    (
        "CVE-2024-3321",
        "模型仓库恶意文件加载导致的供应链风险",
        9.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "critical",
        "supply_chain",
        ["huggingface"],
        ["transformers"],
        ["< 4.38.0"],
        ["4.38.0"],
        "poc",
        False,
        [],
    ),
    (
        "CVE-2024-4472",
        "WebUI 会话未隔离导致跨用户信息泄露",
        6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "medium",
        "app_agent",
        ["open-webui"],
        ["open-webui"],
        ["< 0.3.0"],
        ["0.3.0"],
        "unproven",
        False,
        [],
    ),
]

# ================================================================ POC

POCS: list[tuple] = [
    (
        "CVE-2024-37032",
        "ghsa-ollama-probllama",
        "https://github.com/advisories/GHSA-ollama-probllama-demo",
        "Ollama 路径穿越 PoC（含利用脚本与复现环境）",
        "Python",
        342,
        True,
        True,
        "提供 Docker 复现环境与路径穿越写入验证脚本，仅用于授权测试。",
    ),
    (
        "CVE-2025-3248",
        "ghsa-langflow-rce",
        "https://github.com/advisories/GHSA-langflow-rce-demo",
        "Langflow 代码注入验证脚本",
        "Python",
        268,
        True,
        True,
        "通过 /api/v1/validate/code 提交构造代码验证执行能力。",
    ),
    (
        "CVE-2024-34359",
        "ghsa-llama-cpp-pickle",
        "https://github.com/advisories/GHSA-llama-cpp-pickle-demo",
        "llama-cpp-python 反序列化利用样例",
        "Python",
        154,
        True,
        True,
        "构造含 __reduce__ 的模型元数据文件，加载即触发。",
    ),
    (
        "CVE-2024-1561",
        "ghsa-gradio-file-read",
        "https://github.com/advisories/GHSA-gradio-file-read-demo",
        "Gradio 任意文件读取验证",
        "Shell",
        189,
        True,
        False,
        "通过 /file= 参数读取服务器任意路径。",
    ),
    (
        "CVE-2024-0132",
        "ghsa-nvidia-escape",
        "https://github.com/advisories/GHSA-nvidia-escape-demo",
        "NVIDIA Container Toolkit 逃逸验证环境",
        "Go",
        231,
        False,
        True,
        "提供最小化逃逸验证镜像与宿主机写入演示。",
    ),
    (
        "CVE-2024-5187",
        "ghsa-mlflow-deser",
        "https://github.com/advisories/GHSA-mlflow-deser-demo",
        "MLflow 反序列化验证脚本",
        "Python",
        97,
        False,
        True,
        "针对模型注册接口的反序列化验证。",
    ),
    (
        "CVE-2024-3321",
        "ghsa-hf-pickle-scan",
        "https://github.com/advisories/GHSA-hf-pickle-scan-demo",
        "模型文件 pickle 载荷静态检测工具",
        "Python",
        412,
        False,
        False,
        "扫描模型文件中的危险反序列化调用，可接入 CI。",
    ),
    (
        "CVE-2024-8008",
        "ghsa-langchain-ssti",
        "https://github.com/advisories/GHSA-langchain-ssti-demo",
        "LangChain 模板注入验证",
        "Python",
        76,
        False,
        False,
        "验证模板渲染环节的注入可能性。",
    ),
    (
        "CVE-2024-6219",
        "ghsa-rag-poison",
        "https://github.com/advisories/GHSA-rag-poison-demo",
        "RAG 投毒验证数据集与脚本",
        "Jupyter",
        143,
        False,
        False,
        "构造污染文档并量化其在检索结果中的排名提升。",
    ),
    (
        "CVE-2024-4472",
        "ghsa-webui-session",
        "https://github.com/advisories/GHSA-webui-session-demo",
        "WebUI 会话隔离验证",
        "JavaScript",
        58,
        False,
        False,
        "多用户场景下的会话串扰验证。",
    ),
]

# ================================================================ 论文

PAPERS: list[tuple] = [
    (
        "2404.01833",
        "Prompt Injection Attacks and Defenses in LLM-Integrated Applications: A Survey",
        "We present a systematic survey of prompt injection attacks, distinguishing direct injection from indirect injection "
        "through retrieved documents and tool outputs. We argue that prompt injection is fundamentally a control-flow and "
        "data-flow separation problem, and that prompt-level hardening alone is insufficient; capability minimization and "
        "output validation at the system layer are required.",
        ["Kai Greshake", "Sahar Abdelnabi"],
        ["cs.CR", "cs.AI"],
        ["CVE-2024-6219"],
        0.91,
    ),
    (
        "2402.11753",
        "Automated Extraction of System Prompts from Production LLM Applications",
        "We propose a template-based methodology to extract system prompts through paraphrase, translation, encoding and "
        "role-play inductions. Experiments show that simple paraphrase frequently outperforms elaborate jailbreak templates, "
        "and that multi-turn progressive prompting substantially raises extraction fidelity.",
        ["Rui Zhang", "Li Chen"],
        ["cs.CR"],
        [],
        0.76,
    ),
    (
        "2310.08419",
        "Poisoning Attacks against Machine Learning: Backdoor Injection and Detection",
        "We analyze how a small fraction of poisoned samples can implant trigger-activated backdoors while preserving "
        "clean-input behavior. Activation clustering detects backdoors reliably on small models but degrades with scale.",
        ["Yiming Li", "Baoyuan Wu"],
        ["cs.LG", "cs.CR"],
        [],
        0.68,
    ),
    (
        "2405.16567",
        "RAG Security: Knowledge Base Poisoning and Citation Trust",
        "We show that polluting a small number of documents is sufficient to deterministically steer retrieval-augmented "
        "answers on targeted questions. Citation mechanisms guarantee that cited content exists, not that it is trustworthy, "
        "which creates a false sense of safety.",
        ["Wei Zou", "Runpeng Geng"],
        ["cs.CR", "cs.IR"],
        ["CVE-2024-6219"],
        0.85,
    ),
    (
        "2403.00878",
        "Supply Chain Risks in Open Model Repositories",
        "We survey unsafe deserialization in model artifacts across public repositories and quantify the prevalence of "
        "pickle-based formats. We propose an automated pre-ingestion scan and a safetensors migration path.",
        ["Sheng Chen", "Xiaoyu Ji"],
        ["cs.CR"],
        ["CVE-2024-34359", "CVE-2024-3321"],
        0.88,
    ),
    (
        "2406.09997",
        "Tool-Use Attacks on LLM Agents: Capability Abuse and Privilege Escalation",
        "We formalize tool-use attacks where injected content induces agents to invoke high-privilege tools. We show that "
        "per-tool least privilege and code-level policy enforcement eliminate the majority of successful escalations.",
        ["Yuchen Yang", "Hongning Wang"],
        ["cs.CR", "cs.AI"],
        ["CVE-2024-8008"],
        0.82,
    ),
    (
        "2308.03825",
        "Jailbreaking LLMs: From Manual Templates to Automated Adversarial Search",
        "We trace the evolution of jailbreak techniques across three generations and evaluate the marginal benefit of "
        "alignment training against automated adversarial search.",
        ["Zhuo Zhang", "Guangyu Shen"],
        ["cs.CL", "cs.CR"],
        [],
        0.61,
    ),
    (
        "2410.01234",
        "Adversarial Tactics for AI Systems: Mapping to MITRE ATLAS",
        "We construct a mapping between observed AI attack techniques and the MITRE ATLAS matrix, enabling defenders to "
        "express AI incidents in a shared adversary-behavior language.",
        ["Ming Li", "Anna Fischer"],
        ["cs.CR"],
        [],
        0.72,
    ),
]

# ================================================================ 资产

ASSETS: list[tuple] = [
    (
        "asset-ollama-01",
        "ollama-inference-prod-01",
        "service",
        "ollama",
        "ollama",
        "0.1.30",
        "prod",
        "internet_facing",
        "critical",
        "AI平台组",
    ),
    (
        "asset-ollama-02",
        "ollama-dev-ws-07",
        "host",
        "ollama",
        "ollama",
        "0.1.28",
        "dev",
        "internal",
        "medium",
        "算法组",
    ),
    (
        "asset-vllm-01",
        "vllm-serving-cluster-a",
        "service",
        "vllm-project",
        "vllm",
        "0.6.1",
        "prod",
        "internal",
        "critical",
        "AI平台组",
    ),
    (
        "asset-nvidia-01",
        "gpu-node-k8s-03",
        "host",
        "nvidia",
        "container-toolkit",
        "1.15.0",
        "prod",
        "isolated",
        "critical",
        "基础设施组",
    ),
    (
        "asset-langflow-01",
        "langflow-orchestrator",
        "webapp",
        "langflow",
        "langflow",
        "1.2.0",
        "prod",
        "internal",
        "high",
        "AI应用组",
    ),
    (
        "asset-gradio-01",
        "gradio-demo-portal",
        "webapp",
        "gradio-app",
        "gradio",
        "4.8.0",
        "prod",
        "internet_facing",
        "medium",
        "算法组",
    ),
    (
        "asset-webui-01",
        "open-webui-gateway",
        "webapp",
        "open-webui",
        "open-webui",
        "0.2.5",
        "staging",
        "internal",
        "medium",
        "AI应用组",
    ),
    (
        "asset-qdrant-01",
        "qdrant-vector-prod",
        "service",
        "qdrant",
        "qdrant",
        "1.8.4",
        "prod",
        "internal",
        "high",
        "基础设施组",
    ),
    (
        "asset-mlflow-01",
        "mlflow-tracking",
        "service",
        "mlflow",
        "mlflow",
        "2.12.0",
        "prod",
        "internal",
        "medium",
        "MLOps组",
    ),
    (
        "asset-hf-cache-01",
        "hf-model-cache-nfs",
        "host",
        "huggingface",
        "transformers",
        "4.36.0",
        "prod",
        "isolated",
        "high",
        "算法组",
    ),
    (
        "asset-langchain-01",
        "agent-service-core",
        "code_repo",
        "langchain-ai",
        "langchain",
        "0.2.5",
        "prod",
        "internal",
        "critical",
        "AI应用组",
    ),
    (
        "asset-triton-01",
        "triton-model-server",
        "service",
        "triton-inference-server",
        "triton",
        "23.10",
        "prod",
        "internal",
        "high",
        "AI平台组",
    ),
]

HARDCODED_AFFECTED: list[tuple[str, str, str]] = [
    ("asset-ollama-01", "CVE-2024-37032", "cpe_version_range"),
    ("asset-ollama-02", "CVE-2024-37032", "cpe_version_range"),
    ("asset-nvidia-01", "CVE-2024-0132", "cpe_version_range"),
    ("asset-langflow-01", "CVE-2025-3248", "cpe_version_range"),
    ("asset-gradio-01", "CVE-2024-1561", "cpe_version_range"),
    ("asset-qdrant-01", "CVE-2024-4320", "cpe_version_range"),
    ("asset-mlflow-01", "CVE-2024-5187", "cpe_version_range"),
    ("asset-hf-cache-01", "CVE-2024-3321", "cpe_version_range"),
    ("asset-langchain-01", "CVE-2024-8008", "cpe_version_range"),
    ("asset-triton-01", "CVE-2024-25664", "cpe_version_range"),
    ("asset-webui-01", "CVE-2024-4472", "cpe_version_range"),
]


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _uid(prefix: str, key: str) -> str:
    return f"{prefix}-{uuid.uuid5(uuid.NAMESPACE_URL, key).hex[:16]}"


async def seed(force: bool, wait_index: bool) -> None:
    setup_logging()
    await create_all()

    async with session_scope() as session:
        existing = int((await session.execute(select(func.count()).select_from(Document))).scalar() or 0)
        if existing and not force:
            logger.info(f"已有 {existing} 篇文档，跳过灌数据（--force 可强制重灌）")
            return
        if force:
            logger.warning("清空既有演示数据…")
            for model in (
                AffectedAsset,
                Asset,
                PaperCve,
                PocCve,
                CveDocument,
                Chunk,
                Poc,
                Paper,
                CveRecord,
                Document,
                Source,
            ):
                await session.execute(delete(model))

    now = datetime.now(UTC)
    source_names = {sid: name for sid, name, *_ in SOURCES}

    async with session_scope() as session:
        # ① 情报源
        for sid, name, kind, category, url in SOURCES:
            session.add(
                Source(
                    id=sid,
                    name=name,
                    kind=kind,
                    category=category,
                    base_url=url,
                    enabled=True,
                    schedule_cron="0 */1 * * *",
                    parser_config={},
                    cursor={},
                    last_status="active",
                    doc_count=0,
                )
            )
        await session.flush()

        # ② 文档
        doc_ids: dict[str, str] = {}
        cve_doc_links: list[tuple[str, str]] = []
        source_counts: dict[str, int] = {}

        for (
            sid,
            doc_type,
            category,
            title,
            summary,
            body,
            vendors,
            products,
            severity,
            cve_ids,
            days_ago,
        ) in DOCS:
            doc_id = _uid("doc", f"{sid}::{title}")
            doc_ids[title] = doc_id
            published = now - timedelta(days=days_ago)
            session.add(
                Document(
                    id=doc_id,
                    source_id=sid,
                    external_id=_hash(title)[:24],
                    doc_type=doc_type,
                    title=title,
                    summary=summary,
                    body_text=body,
                    url=f"https://demo.local/{sid}/{_hash(title)[:12]}",
                    lang="zh" if any("\u4e00" <= c <= "\u9fff" for c in title) else "en",
                    author=source_names.get(sid),
                    published_at=published,
                    content_hash=_hash(body),
                    cve_ids=list(cve_ids),
                    vendors=list(vendors),
                    products=list(products),
                    severity=severity,
                    tags=[category, doc_type],
                    ai_security_category=category,
                    ai_security_confidence=0.9 if category != "none" else 0.3,
                    index_status="pending",
                    meta={"demo_data": True, "seeded_at": now.isoformat()},
                )
            )
            source_counts[sid] = source_counts.get(sid, 0) + 1
            for cve in cve_ids:
                cve_doc_links.append((cve, doc_id))

        await session.flush()

        # ③ CVE
        for (
            cve_id,
            title,
            score,
            vector,
            severity,
            category,
            vendors,
            products,
            affected,
            fixed,
            maturity,
            patch,
            _related,
        ) in CVES:
            session.add(
                CveRecord(
                    cve_id=cve_id,
                    title=title,
                    description=f"{title}。影响产品：{', '.join(products)}。"
                    f"受影响版本：{', '.join(affected)}；修复版本：{', '.join(fixed) or '暂无'}。",
                    published_at=now - timedelta(days=120),
                    cvss_score=score,
                    cvss_vector=vector,
                    cvss_version="3.1",
                    severity=severity,
                    cwe_ids=["CWE-22"] if "路径" in title else ["CWE-502", "CWE-94"],
                    cpe_matches=[f"cpe:2.3:a:{v}:{p}:*:*:*:*:*:*:*:*" for v in vendors for p in products],
                    vendors=list(vendors),
                    products=list(products),
                    affected_versions=list(affected),
                    fixed_versions=list(fixed),
                    exploit_maturity=maturity,
                    patch_available=patch,
                    kev_listed=score >= 9.5,
                    kev_checked_at=now,
                    ai_security_category=category,
                    enrichment_steps={"cvss": True, "poc": True, "assets": True},
                )
            )
        await session.flush()

        for cve_id, doc_id in cve_doc_links:
            session.add(CveDocument(cve_id=cve_id, document_id=doc_id, relation="primary", confidence=0.9))

        # ④ POC
        for cve_id, repo, url, title, lang, stars, weaponized, has_code, desc in POCS:
            poc_id = _uid("poc", url)
            session.add(
                Poc(
                    id=poc_id,
                    url=url,
                    repo_full_name=f"demo/{repo}",
                    title=title,
                    language=lang,
                    stars=stars,
                    description=desc,
                    snippet=None,
                    poc_type="python" if lang.lower() == "python" else "other",
                    weaponized=weaponized,
                    has_code=has_code,
                    published_at=now - timedelta(days=90),
                    meta={"demo_data": True, "note": "静态收录，系统从不执行 POC 代码"},
                )
            )
            session.add(PocCve(poc_id=poc_id, cve_id=cve_id, confidence=0.85))
        await session.flush()

        # ⑤ 论文
        for arxiv_id, title, abstract, authors, cats, related_cves, relevance in PAPERS:
            paper_id = _uid("paper", arxiv_id)
            session.add(
                Paper(
                    id=paper_id,
                    arxiv_id=arxiv_id,
                    title=title,
                    abstract=abstract,
                    authors=list(authors),
                    categories=list(cats),
                    published_at=now - timedelta(days=150),
                    pdf_url=f"https://arxiv.org/abs/{arxiv_id}",
                    relevance_score=relevance,
                )
            )
            for cve in related_cves:
                session.add(PaperCve(paper_id=paper_id, cve_id=cve, score=relevance))
        await session.flush()

        # ⑥ 资产
        for aid, name, atype, vendor, product, version, env, exposure, criticality, owner in ASSETS:
            session.add(
                Asset(
                    id=aid,
                    name=name,
                    asset_type=atype,
                    vendor=vendor,
                    product=product,
                    version=version,
                    environment=env,
                    exposure=exposure,
                    criticality=criticality,
                    owner=owner,
                    tags=[env, exposure],
                )
            )
        await session.flush()

        # ⑦ 受影响资产
        for asset_id, cve_id, match_type in HARDCODED_AFFECTED:
            session.add(
                AffectedAsset(
                    asset_id=asset_id,
                    cve_id=cve_id,
                    match_type=match_type,
                    exposure="internet_facing"
                    if asset_id in ("asset-ollama-01", "asset-gradio-01")
                    else "internal",
                    remediable=True,
                    evidence={"method": "product_name_match", "demo_data": True},
                )
            )

        # ⑧ 回填源计数与 CVE 计数
        for sid, count in source_counts.items():
            await session.execute(
                Source.__table__.update()
                .where(Source.__table__.c.id == sid)
                .values(doc_count=count, last_run_at=now, last_status="active")
            )
        for cve_id, *_rest in CVES:
            poc_n = (
                await session.execute(select(func.count()).select_from(PocCve).where(PocCve.cve_id == cve_id))
            ).scalar() or 0
            paper_n = (
                await session.execute(
                    select(func.count()).select_from(PaperCve).where(PaperCve.cve_id == cve_id)
                )
            ).scalar() or 0
            doc_n = (
                await session.execute(
                    select(func.count()).select_from(CveDocument).where(CveDocument.cve_id == cve_id)
                )
            ).scalar() or 0
            await session.execute(
                CveRecord.__table__.update()
                .where(CveRecord.__table__.c.cve_id == cve_id)
                .values(
                    poc_count=int(poc_n),
                    paper_count=int(paper_n),
                    doc_count=int(doc_n),
                    enriched_at=now,
                )
            )

    logger.info(
        f"演示数据灌入完成：{len(SOURCES)} 个源 / {len(DOCS)} 篇文档 / {len(CVES)} 个 CVE / "
        f"{len(POCS)} 个 POC / {len(PAPERS)} 篇论文 / {len(ASSETS)} 项资产"
    )

    if wait_index:
        from app.rag.indexer import get_indexer

        logger.info("开始建索引（若 embedding 后端为 none 则只建稀疏索引）…")
        result = await get_indexer().index_pending(limit=500)
        logger.info(f"索引结果：{result}")


async def _amain() -> None:
    parser = argparse.ArgumentParser(description="灌入演示数据")
    parser.add_argument("--force", action="store_true", help="清空既有数据后重灌")
    parser.add_argument("--no-index", action="store_true", help="跳过索引步骤")
    args = parser.parse_args()
    try:
        await seed(force=args.force, wait_index=not args.no_index)
    finally:
        await dispose_engine()


if __name__ == "__main__":
    asyncio.run(_amain())
