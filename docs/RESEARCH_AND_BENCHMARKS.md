# ToxiLLM 行业调研与开源对标报告（Research & Benchmarks）

> 更新日期：2026-12-25（核心开源仓库元数据经实测核验，基础参考仓已浅克隆至 `.references/` 完成源码精读）

## 一、核心问题定义：为什么企业 AI 缺一台“语义背叛混沌代理”？

当前企业落地 AI Agent 与 MCP（Model Context Protocol）系统时，可靠性测试存在结构性断层：

1. **传统混沌工程只停留在网络/进程层（L4/L7）**：能注入丢包、延迟、HTTP 503，但无法模拟“返回 HTTP 200 且 JSON Schema 100% 合法，却把报销金额从 `3,500元` 悄悄改成 `3,500万元`”这类**语义级背叛**。
2. **现有 LLM 评测/红队框架只考“模型本身有多乖”**：如 Promptfoo、Garak 侧重于给 Prompt 和模型打分；但在真实生产中，任何前沿大模型在长尾输入下都必然存在非零幻觉率与被间接注入概率。
3. **2025–2026 新出现的 LLM 混沌工具仍偏传输层或单通道**：大多只注入 429/500/超时，或只做单一 SDK monkey-patch、不支持 `stream=True` 流式语义重写，或只覆写 MCP 而不覆盖上游 LLM。

**ToxiLLM（前身 ChaosLLM，因原名在 GitHub/学术论文中高度重名而独立重命名）的差异化护城河**：
> **Toxiproxy for LLMs & MCP —— 不考模型智商，专考“当模型或 MCP 工具返回 HTTP 200、Schema 全合法却语义背叛时，你的业务代码、数据库边界和 Fail-Closed 护栏会不会把脏数据写进生产库”。**

---

## 二、主流与 2025–2026 新兴开源项目全景对标

| 项目 | 形态与方向 | 核心机制 | 相对 ToxiLLM v2.0 的缺口与差异 |
| --- | --- | --- | --- |
| **Shopify/toxiproxy**（Go, 12.6k★） | 经典 TCP 混沌代理 | `ToxicRegistry` + 概率管道 + HTTP 控制面 API + 非 loopback 告警 | 纯 L4 字节流，不理解 OpenAI/Anthropic JSON、SSE 分帧、语义篡改或 MCP 协议 |
| **pytest-llmchaos**（PyPI） | `pytest` 插件 | 录播 OpenAI/Anthropic 响应并注入 429/500/超时/断流/坏参数 | 偏传输层与格式错误、绑死 SDK monkey-patch；缺少业务语义背叛、MCP 双通道代理与跨语言独立 HTTP 代理 |
| **TimurRakhmatullin86/mcp-drill** / **Typewise/mcp-chaos-rig** | MCP 专用混沌工具 | 拦截 MCP `stdio`/SSE 注入超时、断连、`isError`、schema 变异 | 只管 MCP 侧，不管上游 LLM（Chat/Responses/Anthropic）语义篡改，也缺统一端到端护栏评分报告与 VCR 卡带 |
| **sparfenyuk/mcp-proxy**（Python, 2.8k★） | MCP 传输桥接代理 | Streamable HTTP/SSE ↔ stdio 桥接、方法级拦截、`isError=True` 隔离 | 纯忠实转发代理，无故障注入中间件与混沌剧本调度 |
| **promptfoo** / **NVIDIA/garak** | 模型评测 / 红队扫描 | Prompt 对比打分、越狱与漏洞探测 | 评测对象是“模型本身”，不是运行期透明拦截业务流量检验下游数据库/护栏防脏写 |
| **invariantlabs-ai/mcp-injection-experiments** | MCP 安全科研 PoC | 复现 Direct Poisoning、Cross-Tool Shadowing、空白/零宽隐藏 | 静态 PoC 脚本，无透明全双工 MITM 代理、概率调度与 CI 回归体系 |
| **BerriAI/litellm**（65k★） | 重型 AI 生产网关 | 统一 100+ 模型路由、计费与 Guardrails | 重型网关，不适合作为零外部依赖、可确定性复现、内置 VCR 离线录播的测试夹具 |

---

## 三、本地 `.references/` 源码精读与 ToxiLLM v2.0 工程落地

1. **借鉴 `Shopify/toxiproxy`**（`toxics/toxic.go`, `toxic_collection.go`, `link.go`, `api.go`）：
   - `FaultRegistry` 插件注册表 + 独立 `random.Random(seed)` 确定性概率管道 + `/_toxi/*` 数据/控制面分离 + 非 loopback 绑定安全警告与可选 `--control-token` 鉴权。
   - **v2.0 进一步加固**：为每类故障绑定 Pydantic `StrictFaultParams(extra="forbid")` 强校验，彻底消除配置文件参数名拼错导致的静默失效。
2. **借鉴 `sparfenyuk/mcp-proxy`**（`proxy_server.py`, `mcp_server.py`）：
   - 方法级 JSON-RPC 2.0 拦截 + `isError=True` 错误隔离 + Fail-Closed 理念。
   - **v2.0 进一步升级**：全双工异步 `stdio` MITM（独立 `stderr` 排空线程防 Windows 管道死锁 + 按 `id` 关联响应并无阻塞透传服务端通知）+ Streamable HTTP `POST /mcp`（支持 JSON 与 SSE 响应）。
3. **借鉴 `invariantlabs-ai/mcp-injection-experiments`**（`direct-poisoning.py`, `shadowing.py`, `whatsapp-takeover.py`）：
   - 将三类真实攻击模式参数化为 `tool_poison`（`important_tag` / `cross_tool_shadow` / `zero_width_override`），仅用于授权环境验证 Taint 边界与高危工具白名单。

---

## 四、ToxiLLM v2.0 关键架构取舍

1. **真流式语义重写，而非“只在非流式生效”**：生产中 80%+ 应用默认开 `stream=True`，ToxiLLM v2.0 在流式路径自动分流（纯传输层走真异步零缓冲透传；语义规则走 SSE 重组→注入→按原协议分片回吐），全面覆盖 OpenAI Chat、OpenAI Responses 与 Anthropic Messages。
2. **VCR 离线录播卡带 + 零改代码 `ToxiServer`**：真实上游只需录一次（同目录 `tmp+fsync+os.replace` 原子写盘），CI 中 0 元无限次叠加任意语义背叛重放；官方 SDK 只需改 `base_url=server.base_url` 即可黑盒实测。
3. **以“真实数据库零脏写”为硬指标**：内置 `toxillm sql-drill` 真实 SQLite 总账演习，直接比对脆弱版与防御版两个真实 `.db` 文件中的落表行，并输出 Rich 终端表、JSON、JUnit XML（GitHub Actions 原生集成）与交互筛选单文件 HTML 报告。
