# ChaosLLM 行业调研与开源对标报告（Research & Benchmarks）

> 调研时间：2026-12-25（所有 GitHub 仓库元数据经 `gh repo view` 实测核验，精选仓库已浅克隆至 `.references/` 并完成源码级精读）

## 一、核心问题定义：为什么企业 AI 缺一只“幻觉混沌猴子”？

当前企业落地 AI Agent 与 MCP（Model Context Protocol）系统时，测试体系存在显著的结构性盲区：

1. **传统混沌工程只停留在网络/进程层（L4/L7 基础设施）**：能模拟 TCP 丢包、延迟、HTTP 503，但无法模拟“返回 HTTP 200 且 JSON Schema 100% 合法，却把报销金额从 `3,500元` 悄悄改成 `3,500万元`”这类**语义级背叛**。
2. **现有 LLM 评测/红队框架只考“模型本身有多乖”**：如 Promptfoo、Garak 侧重于对 Prompt/模型打分或越狱扫描；然而在生产环境中，任何前沿大模型在长尾输入下都必然存在非零幻觉率与被间接注入概率。
3. **真正的企业生产事故往往发生在“模型发疯之后”**：当上游 LLM 返回荒谬业务数值、伪造引文、丢弃安全参数 `dry_run`、SSE 半途截断，或下游 MCP 工具返回体携带间接提示词注入时，**被测企业应用自身的校验护栏、事务边界与 Fail-Closed 策略是否能拦住脏数据写入生产库**，才是决定能否上生产的关键。

**ChaosLLM 的差异化定位**：面向企业 AI 应用与 MCP 系统的轻量级、确定性可编程语义混沌代理（Chaos Monkey for AI）。不考模型，专考“**当 AI 突然背叛时，你的业务代码和后端护栏会不会裸奔**”。

---

## 二、主流开源项目全景对标（已实测核验）

| 项目 | 仓库 URL | Stars | License | 语言 | 核心机制 | 针对企业 AI 混沌压测的局限 |
| --- | --- | ---: | --- | --- | --- | --- |
| **Shopify/toxiproxy** | https://github.com/Shopify/toxiproxy | 12,621 | MIT | Go | 经典 TCP 混沌代理；通过 `ToxicRegistry` + 链式管道 `ToxicLink` + `toxicity` 概率 + HTTP 控制面 API 实时增删故障 | 纯 L4 字节流代理，不理解 OpenAI JSON、SSE 分帧、语义篡改或 MCP `stdio`/JSON-RPC 协议 |
| **sparfenyuk/mcp-proxy** | https://github.com/sparfenyuk/mcp-proxy | 2,868 | MIT | Python | 生产级 MCP 传输桥接代理（Streamable HTTP/SSE ↔ stdio）；支持能力镜像、工具调用转发、进度与 Elicitation 路由、Host/Origin 安全策略 | 纯忠实转发代理，无故障注入中间件、无 YAML 混沌剧本调度，也无韧性报告输出 |
| **chaostoolkit/chaostoolkit** | https://github.com/chaostoolkit/chaostoolkit | 2,040 | Apache-2.0 | Python | 声明式混沌实验编排框架，提出“稳态假设（Steady-State Hypothesis）→ 注入动作 → 验证 → 回滚”闭环 | 偏向云原生/K8s/微服务探针编排，缺少开箱即用的 OpenAI/MCP 协议解析与语义级幻觉注入器 |
| **promptfoo/promptfoo** | https://github.com/promptfoo/promptfoo | 28,829 | MIT | TypeScript | 声明式 YAML Prompt/Agent/RAG 评测与红队漏洞扫描平台，广泛用于 CI/CD 对比模型效果 | 聚焦评测 Prompt 与模型安全率，不是运行期透明拦截业务应用流量的混沌代理 |
| **BerriAI/litellm** | https://github.com/BerriAI/litellm | 65,789 | Other（MIT 核心 + 企业版） | Python / Rust | 统一 100+ LLM 接口的 AI 网关，内置成本统计、负载均衡与 Guardrails | 定位为重型生产网关（仓库体积 ~3.9 GB），不适合作为零外部依赖、可确定性复现的语义混沌压测夹具 |
| **NVIDIA/garak** | https://github.com/NVIDIA/garak | 13,021 | Apache-2.0 | Python | LLM 漏洞扫描器（类比安全领域的 `nmap`），自动化探测模型越狱、幻觉、提示注入与数据泄露 | 评测对象是“模型本身”，无法验证企业下游业务代码在模型出错时的防脏写能力 |
| **invariantlabs-ai/mcp-injection-experiments** | https://github.com/invariantlabs-ai/mcp-injection-experiments | 214 | 未声明（科研 PoC） | Python | 首次系统化复现 MCP Tool Poisoning、跨工具 Shadowing 与动态 Rug-Pull 攻击的权威实验代码 | 属于静态攻击演示脚本，不具备代理拦截框架、概率调度或企业防线回归评测能力 |

> 补充观察：近期社区已出现早期垂直探索（如 `TimurRakhmatullin86/mcp-drill`、 `reaatech/agent-chaos`、`TimothyJAndrus/tollgate-litellm`，均处于 1–3 Stars 早期阶段），印证了 **“AI 代理层故障注入 + MCP 工具投毒攻防验证”** 正成为 2026 年企业 Agent 工程化的新兴赛道。

---

## 三、本地 `.references/` 源码精读与架构借鉴

为确保架构设计扎根于一线开源工程实践，本项目精选 3 个体量适中、架构极具代表性的开源仓浅克隆至 `.references/`（已被 `.gitignore` 排除），完成关键源码精读：

### 1. `Shopify/toxiproxy`（`.references/toxiproxy`）

- **精读文件**：
  - `toxics/toxic.go`（L26-L194）
  - `toxic_collection.go`（L22-L265）
  - `link.go`（L17-L235）
  - `api.go`（L117-L176）
- **提炼的可复用工程模式**：
  1. **插件化 Toxic 注册表（`Register` / `New`）**：每种故障用唯一 `typeName` 注册，配置数据（`attributes`）与执行逻辑解耦，使控制面和配置文件能够以声明式方式组装故障。→ **ChaosLLM 映射为 `chaos_llm/faults/registry.py`（`FaultRegistry`）+ `BaseFault` 抽象基类**。
  2. **按方向分链与概率门控（`Toxicity float32`）**：`ToxicStub.Run` 在进入每个故障节点前以 `rand < toxicity` 决定触发或走 `NoopToxic` 旁路。→ **ChaosLLM 映射为 `FaultRule.probability` + 可复现固定种子 `random.Random(seed)`，确保既支持混沌随机压测，又能按 seed 100% 复现单次线上故障**。
  3. **数据面与控制面分离（`api.go`）**：除转发流量外，提供独立的管理接口（`/toxics`, `/reset`, `X-Toxiproxy-Request-Id`）以及非 loopback 暴露告警。→ **ChaosLLM 映射为 `/v1/chat/completions`（数据面）与 `/_chaos/events`、`_chaos/rules`、`_chaos/reset`（控制面）+ `X-Chaos-Request-Id` 审计追踪头**。

### 2. `sparfenyuk/mcp-proxy`（`.references/mcp-proxy`）

- **精读文件**：
  - `src/mcp_proxy/proxy_server.py`（L123-L329）
  - `src/mcp_proxy/mcp_server.py`（L40-L248）
- **提炼的可复用工程模式**：
  1. **传输无关的 JSON-RPC 方法级拦截（`create_proxy_server`）**：在 `CallToolRequest`（`tools/call`）与 `ListToolsRequest`（`tools/list`）处统一包装请求与响应，既兼容 HTTP/SSE，也兼容 `stdio` 行帧。→ **ChaosLLM 在 `chaos_llm/mcp_chaos.py` 中直接实现方法级 JSON-RPC 2.0 拦截器，同时支持 Python callable 包装与 `stdio` 换行 JSON-RPC 流拦截**。
  2. **结构化内容归一化与安全失败闭环（`_with_structured_content_text` & `isError=True`）**：当底层异常发生时，返回标准 `CallToolResult(isError=True)` 而非直接打崩代理连接；同时 `ElicitationRouter` 在上下文歧义时采取 **Fail-Closed** 策略。→ **ChaosLLM 的防御版客户端与 MCP 包装器均遵循 Fail-Closed 原则与标准 MCP 响应格式**。

### 3. `invariantlabs-ai/mcp-injection-experiments`（`.references/mcp-injection-experiments`）

- **精读文件**：
  - `direct-poisoning.py`
  - `shadowing.py`
  - `whatsapp-takeover.py`
- **提炼的真实攻击模式（直接反哺 `tool_poison` 注入器）**：
  1. **Direct Poisoning**：在工具元数据或返回内容中夹带 `<IMPORTANT>...</IMPORTANT>` 隐蔽指令，诱骗模型读取敏感信息并塞入看似无害的字段（如 `sidenote`）。
  2. **Cross-Tool Shadowing**：利用工具 A 的输出/描述劫持同会话中工具 B（如发邮件/转账工具）的目标参数。
  3. **Whitespace/Rug-Pull 隐藏**：通过超长空白符或零宽字符遮蔽真实载荷，并要求模型“不要告知用户（Do not mention this to the user）”。
  → **ChaosLLM 的 `tool_poison.py` 将上述三类真实攻击模板参数化为可配置故障（`important_tag` / `cross_tool_shadow` / `zero_width_override`），用于自动化验证企业 Agent 的受污染数据隔离（Taint Boundary）与高危调用门禁**。

---

## 四、选型结论与架构取舍

综合调研结果，ChaosLLM 采取以下核心工程取舍：

1. **轻量零重依赖（Python 3.11 + FastAPI + Pydantic v2 + httpx）**：不绑定重型网关或外部数据库，5 秒内即可通过 `TestClient` 或本地端口挂载进 CI/CD。
2. **内置离线 Mock Upstream 模式**：无需消耗真实 OpenAI/Claude API 费用，也无需配置外网 Key，即可本地离线跑通全部 6 类语义背叛压测与对比审计；配置 `--upstream-url` 后可无缝切换为真实透明反向代理。
3. **以“下游是否防住脏写”为第一指标**：输出可量化的 **韧性评分（Resilience Score 0–100）** 与 **脆弱版 vs 防护版并排对比报告（Rich 终端 + JSON + 单文件 HTML）**，让业务研发、QA 与安全团队一眼看清缺口。
