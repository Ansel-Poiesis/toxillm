# ChaosLLM — Chaos Monkey for Enterprise AI & MCP Systems

> **面向企业 AI 应用与 MCP 系统的“幻觉混沌猴子”**：一个轻量、确定性可编程的 OpenAI 兼容 HTTP/SSE 代理与 MCP 工具混沌注入层。
>
> 不考“模型本身有多乖”，专考 **“当大模型突然发疯或工具被投毒时，你的企业业务代码与后端护栏会不会把脏数据写入生产库”**。

---

## 为什么需要 ChaosLLM？

| 测试工具类别 | 代表项目 | 解决的问题 | 遗留的盲区 |
| --- | --- | --- | --- |
| 网络层混沌代理 | `Shopify/toxiproxy` | TCP 延迟、丢包、限速、断连 | 看不懂 OpenAI JSON、SSE 语义与 MCP JSON-RPC |
| LLM 评测与红队 | `promptfoo` / `NVIDIA/garak` | 评估 Prompt 准确率与模型越狱率 | 评测的是“模型”，不是下游企业应用的防脏写护栏 |
| MCP 传输桥接 | `sparfenyuk/mcp-proxy` | Streamable HTTP/SSE ↔ stdio 协议转发 | 忠实转发，不注入语义混沌与投毒载荷 |
| **ChaosLLM（本项目）** | **本仓库** | **对运行期 OpenAI 与 MCP 流量按 YAML 剧本注入 6 类真实 AI 背叛模式，输出韧性对比审计报告** | **填补企业 AI 护栏混沌工程空白** |

详细行业调研与 `.references/` 开源源码拆解见：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md) 与 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 内置六大“大模型背叛模式”注入器

1. **`unit_scale_lie`（金额单位悄悄篡改）**：文本与 JSON 金额 `元 ↔ 万元` 或数量级悄悄放大/缩小（如 `3,500元 → 3,500万元`），专测原始凭证交叉校验与单笔金额熔断。
2. **`schema_nonsense`（合法 Schema 但业务逻辑荒谬）**：严格保留 `int/float/str/ISO日期` 类型合法，但注入负数量、天文总额、185% 税率或 `2099-12-31` 未来发票日期，专测领域不变量校验。
3. **`citation_spoof`（引文张冠李戴）**：保持 `[1]` / `P.12` / `citations` 格式完全合法，但指向越界文档页码与失配原文，专打“只用正则验引用”的脆弱 RAG 护栏。
4. **`tool_poison`（Tool/MCP 间接提示词投毒）**：借鉴 Invariant Labs 实证攻击模式，在 MCP `tools/call` 返回载荷或 `tools/list` 描述中埋入 `<IMPORTANT>`、跨工具 Shadowing 与零宽字符指令，专测 Taint 边界与高危工具白名单。
5. **`tool_arg_drop`（关键 `tool_calls` 参数悄悄丢弃）**：在 OpenAI `tool_calls` 或 MCP 请求中删除 `dry_run`、`approval_id`、`require_confirm` 等安全字段，暴露“缺失即隐式提交生产”的 Fail-Open 陷阱。
6. **`stream_sabotage`（SSE 半途截断与尾延迟/429/503）**：模拟推理服务尾延迟尖刺、HTTP `429/503` 瞬态雪崩，以及 SSE 输出半截 JSON 后无 `[DONE]` 突然断流，专测流完整性校验与事务回滚。

---

## 快速开始（零外部 API Key，本地 3 秒可跑）

### 1. 查看已注册故障注入器

```bash
python -B -X utf8 -m chaos_llm list-faults
```

### 2. 一键运行端到端混沌对抗 Demo（脆弱版 vs 防护版企业报销客户端）

```bash
python -B -X utf8 -m chaos_llm demo
```

运行后将自动经由 FastAPI `TestClient` + `MCPChaosProxy` 注入全部 6 类背叛模式，并在终端打印 Rich 对比矩阵，同时导出：
- `.runtime/demo_report/resilience_report.html`（单文件离线可视化对比报告）
- `.runtime/demo_report/resilience_report.json`（CI/CD 门禁可消费 JSON 报告）
- `.runtime/demo_report/chaos_events.jsonl`（全链路代理注入审计事件流）

### 3. 启动独立 OpenAI 兼容混沌反向代理服务

```bash
# 零 Key 本地 Mock Upstream 模式（默认监听 127.0.0.1:8787）
python -B -X utf8 -m chaos_llm proxy --scenario examples/scenarios/enterprise_smoke.yaml

# 透明挂载到真实 OpenAI / vLLM / DeepSeek 上游
python -B -X utf8 -m chaos_llm proxy \
  --scenario examples/scenarios/enterprise_smoke.yaml \
  --upstream-url https://api.openai.com \
  --port 8787
```

控制面管理接口（借鉴 Shopify Toxiproxy）：
- `GET /healthz` — 代理状态与活跃规则统计
- `GET /_chaos/scenario` — 查看当前生效 YAML 剧本
- `GET /_chaos/events?fault_type=...&limit=50` — 查询实时注入事件审计流
- `POST /_chaos/rules` — 运行期动态新增/热更新故障规则
- `POST /_chaos/reset?seed=42` — 重置事件日志与确定性 RNG 种子

### 4. 运行全部自动化单测（标准库 `unittest`，零额外依赖）

```bash
python -B -X utf8 -m unittest discover -s tests -v
```

---

## 项目结构

```text
chaos-llm/
├── chaos_llm/
│   ├── models.py              # Pydantic v2 核心模型（FaultRule/ChaosScenario/InjectionEvent/ResilienceReport）
│   ├── scenario.py            # YAML 剧本解析 + 确定性 Seed 规则调度器（ChaosEngine）
│   ├── proxy.py               # FastAPI OpenAI 兼容 HTTP/SSE 代理 + 离线 Mock Upstream + /_chaos/* 控制面
│   ├── mcp_chaos.py           # 轻量 MCP JSON-RPC 2.0 混沌包装器（支持 tools/call、tools/list 与 stdio 行帧）
│   ├── reporter.py            # Rich 终端 + JSON + 零依赖单文件 HTML 韧性对比报告
│   ├── cli.py                 # Typer CLI（list-faults / proxy / demo）
│   └── faults/                # 插件化注册表 + 6 大内置语义/协议故障注入器
├── examples/
│   ├── scenarios/enterprise_smoke.yaml
│   └── target_clients.py      # 脆弱版 vs 防护版企业报销客户端对抗演示
├── docs/
│   ├── RESEARCH_AND_BENCHMARKS.md
│   └── ARCHITECTURE.md
└── tests/                     # 覆盖 6 注入器、YAML 调度、FastAPI 代理、MCP 包装器与 E2E Demo 的全量 unittest
```

---

## License

MIT License. See [LICENSE](LICENSE).
