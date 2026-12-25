# ToxiLLM v2.1 系统架构设计（Architecture）

## 一、总体架构概览

ToxiLLM 采用 **“强类型声明式剧本 + 有状态序列调度 + 多协议真流式代理 + 全双工异步 MCP 中间人 + `O(1)` VCR 离线卡带 + 零构建实时观察台”** 的分层解耦架构：

```mermaid
flowchart LR
    subgraph AppSide["被测真实 AI 应用 / Agent / CI 测试"]
        OpenAISDK["openai.OpenAI SDK<br/>(Chat & Responses)"]
        AnthropicSDK["Anthropic Messages SDK"]
        MCPClient["MCP Client<br/>(stdio / Streamable HTTP)"]
        PytestSDK["ToxiServer / GuardrailSuite / pytest11"]
    end

    subgraph ControlPlane["强类型编排与控制面"]
        YAML["YAML 剧本 + Pydantic extra=forbid"]
        Engine["ChaosEngine<br/>(Seed RNG + 序列计数 + 有界环形缓冲)"]
        Registry["FaultRegistry<br/>(7 类内置 + entry_points 插件)"]
        Ctrl["控制面 API & 观察台<br/>/_toxi/* · /_toxi/ui (可选 Token 保护)"]
    end

    subgraph DataPlane["多协议混沌数据面"]
        HTTPProxy["FastAPI 代理<br/>/v1/chat/completions /v1/responses /v1/messages"]
        StreamEngine["双模式流式引擎<br/>真异步零缓冲透传 / 流式语义重组回吐"]
        MCPHttp["Streamable HTTP MCP 2025-03-26<br/>POST / GET / DELETE /mcp"]
        StdioMITM["全双工异步 stdio MITM<br/>独立 stderr 泵 + 通知原样透传"]
    end

    subgraph Upstream["上游与离线基线"]
        VCR["VCRCassette O(1) 追加录播卡带<br/>(record / replay / 断电自愈 / compact)"]
        MockUp["离线零 Key Mock 基线"]
        RealUp["真实 OpenAI / Anthropic / MCP Server"]
    end

    subgraph Outputs["可观测与 CI 产出"]
        Tracer["ToxiTraceRecorder<br/>真实会话 JSONL 录制"]
        Audit["JSONL 注入事件流"]
        Report["Rich CLI / JSON / JUnit XML / Diff 高亮 HTML"]
    end

    YAML --> Engine
    Registry --> Engine
    Ctrl <--> Engine

    OpenAISDK --> HTTPProxy
    AnthropicSDK --> HTTPProxy
    PytestSDK -.本地随机端口.-> HTTPProxy
    MCPClient --> MCPHttp
    MCPClient --> StdioMITM

    HTTPProxy <--> StreamEngine
    StreamEngine <--> Engine
    MCPHttp <--> Engine
    StdioMITM <--> Engine

    HTTPProxy --> VCR
    HTTPProxy --> MockUp
    HTTPProxy --> RealUp
    MCPHttp --> RealUp
    StdioMITM --> RealUp

    HTTPProxy --> Tracer
    MCPHttp --> Tracer
    StdioMITM --> Tracer
    Engine --> Audit
    Audit --> Report
```

---

## 二、核心模块职责

| 模块路径 | 职责说明 |
| --- | --- |
| `toxillm/models.py` | 核心 Pydantic v2 模型、7 个 `StrictFaultParams(extra="forbid")` 强类型参数模型、有状态调度字段（`on_calls` / `after_calls` / `max_triggers`）与 `RulePatch`。 |
| `toxillm/faults/registry.py` | 线程安全故障注册表、无状态实例热路径缓存（`get_instance`），以及 `importlib.metadata.entry_points(group="toxillm.faults")` 第三方插件自动发现与异常隔离。 |
| `toxillm/scenario.py` | 剧本解析、强类型校验、有状态序列计数调度器，以及防长跑 OOM 的有界环形缓冲（`deque(maxlen=max_events)` + 单调总计数）。 |
| `toxillm/protocols.py` | OpenAI Chat、OpenAI Responses、Anthropic Messages 三协议请求提取、响应归一化、SSE 流重组与重新分片编码，以及 `/v1` 防双拼规范化。 |
| `toxillm/proxy.py` | FastAPI 多协议代理与 Streamable HTTP `/mcp`（2025-03-26）代理；可配置 `--upstream-timeout` 连接池复用；透明透传上游错误码；双模式流式引擎；`/_toxi/*` 控制面与 `PATCH` 热开关。 |
| `toxillm/ui.py` | 零构建、零 CDN 单页实时混沌观察台（`GET /_toxi/ui`），含 LCS 词级高亮 Diff、规则序列命中统计、一键热开关与浅/深双主题。 |
| `toxillm/cassette.py` | 线程安全 `VCRCassette`：稳定 SHA-256 指纹、`O(1)` JSONL 追加写、异常中断尾部半行自愈与同目录 `tmp + fsync + os.replace` 原子 `compact()`。 |
| `toxillm/trace_recorder.py` | 挂载于代理与 MCP 通道的真实会话轨迹录制器（输出 OpenAI 兼容 JSONL + `_toxi`/`_chaos` 元信息）。 |
| `toxillm/mcp_chaos.py` | 方法级 MCP JSON-RPC 2.0 请求/响应混沌管道（`apply_request_faults` / `apply_response_faults`），原生处理 `initialize`、`ping`、`tools/list`、`tools/call` 与通知帧。 |
| `toxillm/stdio_mitm.py` | 全双工异步 `stdio` MCP 子进程 MITM：独立 `stderr` 排空线程防 Windows 管道死锁，双向读写按 JSON-RPC `id` 关联响应并原样透传服务端通知流。 |
| `toxillm/sdk.py` & `toxillm/pytest_plugin.py` | 本地随机端口 `ToxiServer` / `toxi_session`、`GuardrailSuite`（支持满缓冲回绕安全归因）及零硬依赖 `pytest11` 插件（自动注册 `toxillm` marker 兼容 `--strict-markers`）。 |
| `toxillm/reporter.py` | Rich 终端对比表、JSON、JUnit XML、`diff_reports` 退化对比与单文件离线词级 Diff 高亮双主题 HTML 报告。 |
| `toxillm/invariants_compiler.py` | `invariants.v1.json` 契约编译器，产出 100% 通过强类型参数校验的靶向剧本。 |
| `chaos_llm/` | 极薄向后兼容转发层，保证既有引用零断链。 |

---

## 三、双模式流式引擎原理

真实生产中绝大多数 LLM 应用与 Agent 框架默认开启 `stream=True`。ToxiLLM 在流式路径上采取自动分流策略：

1. **纯传输流式模式（无语义重写规则 + 无延迟工具匹配语义规则 + `forward` 模式）**：直接异步 `async for` 逐帧透传上游 SSE，零全量缓冲；若命中 `stream_sabotage`，按 `delay_ms` / `chunk_delay_ms` 实时注入抖动并在到达第 `truncate_after_chunks` 帧时立刻硬截断连接。
2. **语义流式改写模式（命中任意语义背叛规则或 VCR 录播）**：收集上游（或卡带/Mock）SSE 事件流 → 通过 `protocols.py` 无损重组为标准结构化消息（含文本与流式 `tool_calls` 参数拼接） → 执行 6 大语义故障注入器（并防止二次工具匹配重复累加有状态计数器） → 按原协议（OpenAI Chat / Responses / Anthropic）重新分片流式回吐，并可在尾部继续叠加 `stream_sabotage` 断流。

---

## 四、全双工异步 `stdio` MCP 中间人原理

`toxillm mcp-wrap` 不采用易死锁、易错位的同步“一发一收”阻塞模型，而是启动三个协同执行流：

1. **下游 `stderr` 排空线程**：持续消费子进程 `stderr` 并转发，确保下游即便输出数十 KB 调试日志也不会填满操作系统管道缓冲区导致进程死锁。
2. **下游 `stdout` 读取线程**：持续解析子进程 JSON-RPC 帧；遇到无 `id` 的服务端通知（`notifications/progress`、`notifications/message` 等）或服务端主动请求时立即原样透传；遇到带 `id` 的响应帧时，从 `pending_requests` 表按 `id` 找回原请求的 `method` 与 `tool_name`，执行 `mcp_response` 混沌规则后回写客户端。
3. **客户端 `stdin` 主循环**：对客户端 `tools/call` 请求执行 `mcp_request` 混沌规则（如 `tool_arg_drop`），登记 `pending_requests[id]` 后非阻塞发往子进程。
