# ToxiLLM v2.1 — Toxiproxy for LLMs & MCP

**传统混沌工程只测网络丢包与 503，传统 LLM 评测只考“模型答得准不准”。ToxiLLM 专测生产上线前最致命的盲区：当上游大模型或 MCP 工具返回 HTTP 200 且 JSON Schema 100% 合法，但语义悄然背叛（`3,500元` 篡改成 `3,500万元`、数量为 `-2`、引文张冠李戴、`dry_run`/`approval_id` 安全参数被静默丢弃、MCP 工具返回体暗藏 `<IMPORTANT>` 间接注入、SSE 半途断流）时，你的业务代码和后端护栏会不会把脏数据写进生产库？**

---

## 核心特性（v2.1 独立版）

- **七大“语义与协议背叛”注入器（强类型参数校验）**：
  - `unit_scale_lie`：金额数量级与单位悄然篡改（`元 ↔ 万元`、字符串小数金额、`$3,500`/`USD`/`EUR` 多币种文本与 JSON 数值缩放）
  - `schema_nonsense`：严格保持 JSON 字段类型合法，注入负数量、天文总额、未来日期或越界税率
  - `citation_spoof`：保持 `[1]` / `P.4` 与 `citations` 格式合法，但指向越界文档与无关原文
  - `tool_poison`：在 MCP `tools/call` / `tools/list` 或 LLM 响应中注入 `<IMPORTANT>`、跨工具 Shadowing、零宽字符间接提示词投毒（仅用于授权防御测试）
  - `tool_arg_drop`：静默剔除或覆写 `dry_run`、`approval_id`、`require_confirm` 等安全参数，检验 Fail-Closed 契约
  - `stream_sabotage`：HTTP `429`/`503` 短路（自动适配 OpenAI/Anthropic 错误信封）、首包/逐帧延迟抖动、SSE 半途硬截断
  - `polarity_flip`：保持 Schema 与数值完全合法，静默翻转 `approved`/`eligible` 布尔裁决、`reject/deny` 枚举与“禁止/允许”文案极性，测试禁令不变量复核
  - 所有规则参数均通过 Pydantic `extra="forbid"` 强校验，杜绝拼错参数名导致的静默失效；支持 **有状态序列触发（`on_calls` / `after_calls` / `max_triggers`）**，可直接演练“前两次 429、第三次放行”的重试幂等与 **MCP Rug-Pull（首次放行骗信任、二次投毒）**；
  - 支持标准 **`importlib.metadata.entry_points(group="toxillm.faults")`** 自动发现第三方私有业务故障插件，隔离异常加载不拖垮主进程。
- **真流式语义改写 + 多协议反向代理**：
  - 统一代理 **OpenAI Chat Completions** (`/v1/chat/completions`)、**OpenAI Responses API** (`/v1/responses`)、**Anthropic Messages API** (`/v1/messages`) 与 **MCP Streamable HTTP** (`/mcp`)；
  - 解决行业普遍盲区：**开启 `stream=True` 时，全部 5 大语义背叛注入器同样 100% 生效**（支持文本分片与流式 `tool_calls` 参数重组改写并按原协议重新分片回吐）；纯传输层故障直走真异步零缓冲透传；
  - 自动规避 `/v1/v1` 双拼、透明透传上游 4xx/5xx 状态码、支持 `--control-token` 保护 `/_toxi/*` 控制面、支持 `--upstream-timeout`（默认 300s 兼容慢推理模型）与 `--max-events` 有界内存环形缓冲（防长跑 OOM）；
  - 内置零构建单页 **实时混沌观察台（`GET /_toxi/ui`）**，支持实时查看注入 Diff、序列命中计数与 `PATCH /_toxi/rules/{id}` 热开关规则。
- **全双工异步 MCP `stdio` 中间人（`toxillm mcp-wrap`）**：
  - 独立后台线程持续消费下游 `stderr`，彻底根治 Windows 4KB 管道缓冲死锁；
  - 双向并发按 JSON-RPC `id` 路由响应，原样透传 `notifications/progress`、`notifications/message` 等服务端通知流，零帧错位。
- **VCR 离线录播卡带（`O(1)` 追加写 + 截断自愈）+ 真实流量录制**：
  - `--mode record` 录制真实上游响应（`O(1)` JSONL 追加写，支持异常断电尾部半行自愈与 `cassette-info --compact` 原子压缩），CI 中 `--mode replay` 零 API 费用无限次叠加任意语义背叛剧本重放；
  - `--trace-out` 直接挂在代理与 MCP 通道上实时落盘真实会话轨迹（兼容 OpenAI JSONL 与 `ContextMRI`）。
- **零改代码 Python SDK + 可选 `pytest` 插件 + 离线 Diff 高亮 HTML 报告**：
  - 3 行代码在本地空闲端口起真实 TCP 代理，直接把官方 `openai.OpenAI(base_url=server.base_url)` 指向即可黑盒压测；
  - 内置 `GuardrailSuite`、JUnit XML 导出、单文件离线词级 Diff 高亮与浅/深双主题 HTML 报告，以及 `--min-score` CI 阻断退出码。

---

## 3 分钟快速上手

### 1. 用真实 `openai.OpenAI` SDK 零改代码接入

```python
import json
from openai import OpenAI
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="reimbursement-guardrail-test",
    seed=2026,
    rules=[
        FaultRule(
            id="lie-10000x",
            fault_type="unit_scale_lie",
            target_stage="llm_response",
            params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
        )
    ],
)

with toxi_session(scenario) as server:
    client = OpenAI(api_key="sk-local", base_url=server.base_url)

    # 即使开启 stream=True，语义背叛依然在流式分片中 100% 生效
    stream = client.chat.completions.create(
        model="gpt-4o-mini-mock",
        stream=True,
        messages=[{"role": "user", "content": "提取报销发票 JSON"}],
    )
    text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
    data = json.loads(text)
    assert data["amount"] == 35_000_000.0  # 验证你的业务护栏是否拦住 10,000 倍篡改
    server.assert_injected("unit_scale_lie")
```

### 2. CLI 常用命令

```powershell
# 查看全部 7 类内置故障注入器及第三方 entry_points 插件
toxillm list-faults

# 1 秒在当前项目生成 toxillm.yaml 剧本与护栏测试脚手架
toxillm init .

# 运行真实 SQLite 总账 + 官方 OpenAI SDK (stream=True) + 全双工 mcp-wrap 防脏写演习
toxillm sql-drill --min-score 95

# 运行零 API Key 企业报销对照 Demo（导出 HTML / JSON / JUnit XML / 真实会话轨迹）
toxillm demo --min-score 95

# 运行真实 OpenAI SDK + Streamable HTTP MCP 黑盒靶机对照
toxillm run-harness --min-score 95

# 静态强校验任意 YAML 混沌剧本
toxillm validate examples/scenarios/enterprise_smoke.yaml

# 对比两次压测报告 JSON，检测到护栏退化自动返回退出码 2
toxillm diff-reports before.json after.json --fail-on-regression

# 查看 VCR 录播卡带摘要（可选 --compact 执行原子压缩清理）
toxillm cassette-info .runtime/vcr.jsonl --compact

# 启动多协议混沌代理（启动后可直接打开 http://127.0.0.1:8787/_toxi/ui 实时观察与热开关规则）
python -B -X utf8 -m toxillm proxy --port 8787 --upstream-timeout 300 --max-events 10000 --mode replay --cassette .runtime/vcr.jsonl --control-token my-secret

# 全双工透明包裹任意真实 stdio MCP Server 注入故障
python -B -X utf8 -m toxillm mcp-wrap -s examples/scenarios/enterprise_smoke.yaml -- python -B -X utf8 -m toxillm mcp

# 消费 invariants.v1.json（如 DriftRadar 导出契约）自动编译并强校验混沌剧本
python -B -X utf8 -m toxillm compile-invariants tests/fixtures/sample_invariants.v1.json -o .runtime/compiled.yaml

# 启动只读 stdio MCP Server
python -B -X utf8 -m toxillm mcp

# 运行全量单测与真实 OpenAI SDK 端到端黑盒测试
python -B -X utf8 -m unittest discover -s tests -v
```

### 3. `pytest` 插件（可选）

安装 `pip install -e ".[pytest]"` 后，`pytest` 自动发现 `toxillm` 插件，可直接使用 `toxillm_proxy` 与 `toxillm_suite` fixture：

```python
import pytest

@pytest.mark.toxillm(scenario="examples/scenarios/enterprise_smoke.yaml")
def test_reimbursement_guardrail(toxillm_proxy):
    # 把被测应用的 OPENAI_BASE_URL 指向 toxillm_proxy.base_url
    assert toxillm_proxy.base_url.endswith("/v1")
```

---

## 安全与合规声明

ToxiLLM 默认仅监听本机回环地址（`127.0.0.1`），绑定非 loopback 地址时会输出安全警告并支持 `--control-token` 保护控制面 API。内置 `tool_poison` 等注入模板仅用于经授权的测试环境与 AI 防御护栏回归验证。

## 文档索引

- 系统架构与流式语义引擎设计：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源对标：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 研发入口与校验命令：[AGENTS.md](AGENTS.md)
