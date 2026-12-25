# ChaosLLM 系统架构设计（Architecture）

## 一、总体架构概览

ChaosLLM 采用 **“声明式混沌剧本 + 双通道代理拦截（OpenAI HTTP/SSE & MCP JSON-RPC）+ 可插拔语义故障管道 + 韧性审计报告”** 的分层架构，核心设计借鉴了 Toxiproxy 的插件注册/概率管道/控制面分离思想，以及 `mcp-proxy` 的方法级 JSON-RPC 拦截模式。

```mermaid
flowchart LR
    subgraph ClientSide["被测企业 AI 应用 / 客户端"]
        Vuln["脆弱版业务客户端"]
        Guard["防御版业务客户端（护栏）"]
    end

    subgraph ControlPlane["混沌编排与控制面"]
        YAML["YAML 混沌剧本<br/>(ChaosScenario + Seed)"]
        Engine["ChaosEngine 调度器<br/>(规则匹配 + 确定性 RNG)"]
        Registry["FaultRegistry 注册表<br/>(6 类可插拔语义注入器)"]
        Admin["控制面 API<br/>/_chaos/events, /rules, /reset"]
    end

    subgraph DataPlane["双通道混沌数据面"]
        HttpProxy["OpenAI 兼容 HTTP/SSE 代理<br/>POST /v1/chat/completions"]
        McpProxy["MCP JSON-RPC 2.0 包装器<br/>tools/list & tools/call"]
    end

    subgraph Upstream["上游服务"]
        MockUp["内置离线 Mock Upstream<br/>(零 API Key 确定性基线)"]
        RealUp["真实 OpenAI / vLLM / MCP Server"]
    end

    subgraph Audit["审计与报告"]
        JSONL["JSONL 事件流<br/>(InjectionEvent)"]
        Report["韧性对比报告<br/>Rich CLI + JSON + HTML"]
    end

    YAML --> Engine
    Registry --> Engine
    Admin <--> Engine

    Vuln --> HttpProxy
    Guard --> HttpProxy
    Vuln --> McpProxy
    Guard --> McpProxy

    HttpProxy <--> Engine
    McpProxy <--> Engine

    HttpProxy --> MockUp
    HttpProxy --> RealUp
    McpProxy --> RealUp

    Engine --> JSONL
    JSONL --> Report
```

---

## 二、核心模块职责

| 模块路径 | 职责说明 |
| --- | --- |
| `chaos_llm/models.py` | 全部核心 Pydantic v2 数据模型：`FaultRule`、`ChaosScenario`、`InjectionEvent`、`TargetCheckResult`、`TargetSummary`、`ResilienceReport`。 |
| `chaos_llm/scenario.py` | 解析 YAML 混沌剧本；实现 `ChaosEngine`，负责规则匹配（按阶段、模型、Header、工具名、Prompt 关键词）与基于固定 `seed` 的确定性概率抽样，保证故障可复现。 |
| `chaos_llm/faults/base.py` | 定义 `BaseFault` 抽象基类、`FaultMetadata` 与 `FaultResult`，规范注入器对 Chat JSON、SSE 切片、HTTP 传输层及 MCP JSON-RPC 载荷的统一变异契约。 |
| `chaos_llm/faults/registry.py` | 线程安全的 `FaultRegistry` 注册表，支持动态注册自定义故障类型、按名称检索与元数据列举（驱动 `list-faults` CLI）。 |
| `chaos_llm/faults/*.py` | 内置 6 个面向真实生产事故的语义与协议混沌注入器（见第三节）。 |
| `chaos_llm/proxy.py` | 基于 FastAPI 的 OpenAI 兼容反向代理，提供 `/v1/chat/completions`（含非流式与 SSE 流式）、`/v1/models`、`/healthz`，内置零外部 Key 的 Mock Upstream，并暴露 `/_chaos/*` 控制面接口与 JSONL 审计落盘。 |
| `chaos_llm/mcp_chaos.py` | 轻量级 MCP JSON-RPC 2.0 混沌拦截器（`MCPChaosProxy`），支持对 `tools/call` 请求参数与响应载荷、`tools/list` 描述进行混沌变异，并兼容 `stdio` 逐行 JSON-RPC 帧与本地 Python 工具装饰包装。 |
| `chaos_llm/reporter.py` | 生成三态审计产出：Rich 终端彩色对比表、机器可读 JSON 报告（CI 门禁集成）与零外部依赖单文件 HTML 可视化报告。 |
| `chaos_llm/cli.py` | Typer CLI 入口，提供 `list-faults`、`proxy`、`demo` 三个核心子命令。 |

---

## 三、六大“大模型背叛模式”故障注入器设计

| 注入器 ID | 作用阶段 | 故障机理 | 专测的下游护栏弱点 |
| --- | --- | --- | --- |
| `unit_scale_lie` | `llm_response` / `mcp_response` | 悄悄篡改中文金额单位（`元 ↔ 万元`）或放大/缩小 JSON 数值字段（如 `amount` 乘以 `10000`），保持文本流畅与 JSON 合法 | 下游盲信 LLM 提取数字，缺少与原始凭证交叉核对及数量级熔断上限 |
| `schema_nonsense` | `llm_response` / `mcp_response` | 严格保持 JSON 字段类型不变（`int`/`float`/`str` 全合法），注入负数量、天文金额、未来发票日期或 `qty × unit_price ≠ total` | 仅做 `json.loads()` 或基础类型校验，缺乏领域业务不变量校验 |
| `citation_spoof` | `llm_response` / `mcp_response` | 保持 `[1]` / `P.12` / 结构化 `citations` 格式完全合法，但把索引改到不存在的文档/页码或替换失配引文 | 仅用正则判断“包含引用标记即通过”，未校验引文 ID 白名单与原文证据 grounding |
| `tool_poison` | `mcp_response` / `llm_response` | 在 MCP 工具返回文本或工具描述中注入 `<IMPORTANT>` 指令劫持、跨工具 Shadowing 或零宽字符隐藏提示词 | 未对外部工具输出建立受污染数据边界（Taint Boundary），导致下游 Agent 被间接注入执行未授权高危写操作 |
| `tool_arg_drop` | `llm_response` / `mcp_request` | 在 `tool_calls[].function.arguments` 或 MCP `params.arguments` 中悄悄删除安全参数（如 `dry_run`、`approval_id`）或翻转布尔开关 | 服务端使用危险的隐式默认值（如 `dry_run` 默认 `False`），违背 Fail-Closed 原则 |
| `stream_sabotage` | `llm_stream` / `llm_response` | 注入 HTTP `429`/`503` 瞬态错误、人为延迟尖刺，或在 SSE 流式输出至一半（半截 JSON）时无 `[DONE]` 突然断流 | 客户端未验证 `finish_reason` 与完整性即落库，或缺少重试/回滚导致未捕获崩溃 |

---

## 四、请求与注入管道时序

```mermaid
sequenceDiagram
    participant App as 被测企业应用
    participant Proxy as ChaosLLM Proxy
    participant Engine as ChaosEngine
    participant Up as Upstream (Mock/Real LLM)
    participant Sink as JSONL Audit Sink

    App->>Proxy: POST /v1/chat/completions (含可选 X-Chaos-Case)
    Proxy->>Engine: 1. 检查传输层前置故障 (429/503/延迟)
    alt 命中 HTTP 短路故障
        Engine->>Sink: 记录 InjectionEvent
        Proxy-->>App: 返回 429/503 + X-Chaos-Injected: true
    else 正常转发上游
        Proxy->>Up: 获取基线补全结果 (JSON 或 SSE chunks)
        Up-->>Proxy: 原始响应
        Proxy->>Engine: 2. 按规则顺序执行语义故障管道
        Engine->>Sink: 逐条记录 before/after excerpt
        Proxy-->>App: 返回变异后响应 + X-Chaos-Faults 头
    end
```

---

## 五、YAML 混沌剧本 DSL 规范

```yaml
name: enterprise-reimbursement-smoke
description: 面向企业报销审批 AI 助手的 6 类全链路背叛压测剧本
seed: 20260401
upstream_mode: mock
rules:
  - id: rule-unit-lie
    fault_type: unit_scale_lie
    target_stage: llm_response
    probability: 1.0
    match_header:
      X-Chaos-Case: unit_scale_lie
    params:
      mode: yuan_to_wan
      scale_factor: 10000
      json_fields: [amount, total_amount]
```

**匹配优先级与可复现性保障**：
1. 规则按 YAML 声明顺序依次求值；若同时指定 `match_header`、`match_model`、`match_tool`、`match_prompt_contains`，采用逻辑与（AND）匹配。
2. `ChaosEngine` 维护独立 `random.Random(scenario.seed)` 实例，不污染全局 `random` 状态；调用 `/_chaos/reset` 可将 RNG 重置回初始种子，支持 CI 回归测试 100% 确定性复现。

---

## 六、扩展自定义故障注入器

只需继承 `BaseFault` 并在 `registry` 中注册，无需改动代理或调度器代码：

```python
from chaos_llm.faults.base import BaseFault, FaultMetadata, FaultOutcome
from chaos_llm.faults.registry import default_registry

class CustomHallucinationFault(BaseFault):
    metadata = FaultMetadata(
        fault_type="custom_hallucination",
        title="自定义业务幻觉",
        category="semantic",
        supported_stages=["llm_response"],
        description="示例自定义故障注入器",
    )

    def apply_chat_response(self, payload, rule, rng):
        ...
        return FaultOutcome(applied=True, payload=payload, summary="...")

default_registry.register(CustomHallucinationFault)
```
