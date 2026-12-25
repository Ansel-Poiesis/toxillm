# ToxiLLM v2.0 系统架构设计（Architecture）

## 一、总体架构概览

ToxiLLM 采用 **“强类型声明式剧本 + 多协议真流式代理 + 全双工异步 MCP 中间人 + VCR 离线卡带 + 开发者 SDK / pytest 夹具”** 的五层解耦架构：

```mermaid
flowchart LR
    subgraph AppSide["被测真实 AI 应用 / Agent / CI 测试"]
        OpenAISDK["openai.OpenAI SDK<br/>(Chat & Responses)"]
        AnthropicSDK["Anthropic Messages 客户端"]
        MCPClient["MCP Client<br/>(stdio / Streamable HTTP)"]
        PytestSDK["ToxiServer / GuardrailSuite / pytest"]
    end

    subgraph ControlPlane["强类型编排与控制面"]
        YAML["YAML 剧本 + Pydantic extra=forbid"]
        Engine["ChaosEngine<br/>(确定性 Seed RNG + 规则匹配)"]
        Registry["FaultRegistry<br/>(6 类语义与协议注入器)"]
        Ctrl["控制面 API (可选 Token 保护)<br/>/_toxi/* (+ /_chaos/* 兼容)"]
    end

    subgraph DataPlane["多协议混沌数据面"]
        HTTPProxy["FastAPI 代理<br/>/v1/chat/completions · /v1/responses · /v1/messages"]
        StreamEngine["双模式流式引擎<br/>真异步零缓冲透传 / 流式语义重组回吐"]
        MCPHttp["Streamable HTTP MCP<br/>POST /mcp (JSON & SSE)"]
        StdioMITM["全双工异步 stdio MITM<br/>独立 stderr 泵 + 通知原样透传"]
    end

    subgraph Upstream["上游与离线基线"]
        VCR["VCRCassette 原子录播卡带<br/>(record / replay)"]
        MockUp["离线零 Key Mock 基线"]
        RealUp["真实 OpenAI / Anthropic / MCP Server"]
    end

    subgraph Outputs["可观测与 CI 产出"]
        Tracer["ToxiTraceRecorder<br/>真实会话 JSONL 录制"]
        Audit["JSONL 注入事件流"]
        Report["Rich CLI / JSON / JUnit XML / 单文件 HTML"]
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
| `toxillm/models.py` | 核心 Pydantic v2 模型及 6 个 `StrictFaultParams(extra="forbid")` 强类型参数模型，杜绝参数拼错静默失效。 |
| `toxillm/scenario.py` | 剧本解析、强类型校验、支持流式自动匹配语义规则的 `MatchContext` 与确定性 `ChaosEngine`。 |
| `toxillm/protocols.py` | OpenAI Chat、OpenAI Responses、Anthropic Messages 三协议请求提取、响应归一化、SSE 流重组与重新分片编码，以及 `/v1` 防双拼规范化。 |
| `toxillm/proxy.py` | FastAPI 多协议代理与 Streamable HTTP `/mcp` 代理；Lifespan `httpx.AsyncClient` 连接池复用；透明透传上游错误码；双模式流式引擎；`/_toxi/*` 控制面 Token 鉴权。 |
| `toxillm/cassette.py` | 线程安全 `VCRCassette`，基于请求稳定 SHA-256 指纹支持 `record`/`replay`，采用同目录 `tmp + fsync + os.replace` 原子落盘。 |
| `toxillm/trace_recorder.py` | 挂载于代理与 MCP 通道的真实会话轨迹录制器（输出 OpenAI 兼容 JSONL + `_toxi`/`_chaos` 元信息）。 |
| `toxillm/mcp_chaos.py` | 方法级 MCP JSON-RPC 2.0 请求/响应混沌管道（`apply_request_faults` / `apply_response_faults`）。 |
| `toxillm/stdio_mitm.py` | 全双工异步 `stdio` MCP 子进程 MITM：独立 `stderr` 排空线程防 Windows 管道死锁，双向读写按 JSON-RPC `id` 关联响应并原样透传服务端通知流。 |
| `toxillm/sdk.py` & `toxillm/pytest_plugin.py` | 本地随机端口 `ToxiServer` / `toxi_session`、`GuardrailSuite` 通用评测运行器及零硬依赖 `pytest11` 插件。 |
| `toxillm/reporter.py` | Rich 终端对比表、JSON、JUnit XML（GitHub Actions 原生集成）与交互筛选单文件 HTML 报告。 |
| `toxillm/invariants_compiler.py` | `invariants.v1.json` 契约编译器，产出 100% 通过强类型参数校验的靶向剧本。 |
| `chaos_llm/` | 极薄向后兼容转发层，保证既有引用与四件套互连零断链。 |

---

## 三、双模式流式引擎原理

真实生产中绝大多数 LLM 应用与 Agent 框架默认开启 `stream=True`。ToxiLLM 在流式路径上采取自动分流策略：

1. **纯传输流式模式（无语义重写规则 + `forward` 模式）**：直接异步 `async for` 逐帧透传上游 SSE，零全量缓冲；若命中 `stream_sabotage`，按 `delay_ms` / `chunk_delay_ms` 实时注入抖动并在到达第 `truncate_after_chunks` 帧时立刻硬截断连接。
2. **语义流式改写模式（命中任意语义背叛规则或 VCR 录播）**：收集上游（或卡带/Mock）SSE 事件流 → 通过 `protocols.py` 无损重组为标准结构化消息（含文本与流式 `tool_calls` 参数拼接） → 执行 5 大语义故障注入器 → 按原协议（OpenAI Chat / Responses / Anthropic）重新分片流式回吐，并可在尾部继续叠加 `stream_sabotage` 断流。

---

## 四、全双工异步 `stdio` MCP 中间人原理

`toxillm mcp-wrap` 不采用易死锁、易错位的同步“一发一收”阻塞模型，而是启动三个协同执行流：

1. **下游 `stderr` 排空线程**：持续消费子进程 `stderr` 并转发，确保下游即便输出数十 KB 调试日志也不会填满操作系统管道缓冲区导致进程死锁。
2. **下游 `stdout` 读取线程**：持续解析子进程 JSON-RPC 帧；遇到无 `id` 的服务端通知（`notifications/progress`、`notifications/message` 等）或服务端主动请求时立即原样透传；遇到带 `id` 的响应帧时，从 `pending_requests` 表按 `id` 找回原请求的 `method` 与 `tool_name`，执行 `mcp_response` 混沌规则后回写客户端。
3. **客户端 `stdin` 主循环**：对客户端 `tools/call` 请求执行 `mcp_request` 混沌规则（如 `tool_arg_drop`），登记 `pending_requests[id]` 后非阻塞发往子进程。
