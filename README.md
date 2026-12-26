<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="ToxiLLM — Toxiproxy for LLMs and MCP" src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml"><img src="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/version-v2.1.0-1e293b?style=flat" alt="Version v2.1.0" />
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-2563eb?style=flat" alt="Python 3.11 | 3.12" />
  <img src="https://img.shields.io/badge/protocols-OpenAI%20%7C%20Anthropic%20%7C%20MCP-0f766e?style=flat" alt="Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569?style=flat" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README.en.md">English</a>
</p>

---

**传统混沌工程只测断网与 503，传统 LLM 评测只考“平时答得准不准”。ToxiLLM 专测上线前最隐蔽、最致命的盲区：**

当上游大模型或 MCP 工具返回 **HTTP 200** 且 **JSON Schema 100% 合法**，但内容悄然背叛——把 `3,500 元` 改成 `3,500 万元`、把 `approved: false` 翻成 `true`、把 `tool_calls` 里的 `dry_run` / `approval_id` 安全参数悄悄抹掉、或在 MCP 返回体里藏入 `<IMPORTANT>` 间接提示词投毒——**你的业务代码、领域护栏和数据库防线能不能把脏数据拦在门外？**

| 维度 | 传统混沌工具（Toxiproxy） | 传统 LLM 评测（Promptfoo） | **ToxiLLM** |
| --- | --- | --- | --- |
| 注入层次 | TCP 丢包 / 延迟 / 503 | 无故障注入（测模型问答均值） | **HTTP 200 语义背叛 + 协议破坏 + MCP 投毒** |
| 流式 `stream=True` | 仅能掐断连接 | 不覆盖流式中间篡改 | **双模式引擎：真流式语义改写 + 零缓冲断流** |
| MCP Agent 通道 | 不支持 | 不支持 | **全双工异步 stdio MITM + Streamable HTTP `/mcp`** |
| 有状态攻击剧本 | 仅静态带宽/延迟 | 不支持 | **`on_calls` 重试幂等 + `after_calls` MCP Rug-Pull** |
| CI 零费用回归 | 无 LLM 语义录播 | 依赖 API 账单 | **`O(1)` VCR 离线录播卡带 + 确定性 Seed + `--min-score`** |

---

## 实拍界面预览

### 1. 零构建实时混沌观察台（`GET /_toxi/ui`）

启动代理后直接打开 `/_toxi/ui`（零 CDN、零前端构建、自动跟随浅/深色主题），实时观察序列规则命中/触发计数、一键热开关规则（`PATCH /_toxi/rules/{id}`）并查看词级高亮的改前/改后载荷对比：

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-observer-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-observer-light.png" />
    <img alt="ToxiLLM Live Observer UI" src="docs/assets/live-observer-light.png" width="100%" />
  </picture>
</p>

### 2. 单文件离线韧性审计报告（含词级 Diff 高亮与双主题）

在新的空目录中生成一份内置报销演练，避免覆盖之前的记录。

```powershell
python -m toxillm demo --output-dir .runtime/review-01 --min-score 95 --target guarded_erp_client
```

打开 `resilience_report.html`，选择一项用例，分别查看两种客户端如何处理同一类异常。单侧「查看日志」按实际事件编号定位，「查看本项日志」对照该用例的两侧记录。可按事件编号回查 `chaos_events.jsonl`，再按请求编号查找轨迹。界面展示摘录，金额字段和单位字段应分别核对。导出的 CSV 含全部用例，日志筛选只影响网页。

`injected_events` 继续保存旧规则标签，新增 `event_ids` 对应本次调用的已触发事件。无编号的旧报告仍可查看，无法验证归属时不会按同名规则猜配。JUnit 的每项 `system-out` 保存事件编号、请求编号、处置与理由。未触发的预定场景记作 `not_exercised`，不能计为安全拦截。门槛按未舍入的通过数和总数计算。`diff-reports --fail-on-regression` 同时检查被移除的用例、变更的通道或异常类型，以及原有证据关联丢失。

本地 SQLite 演练只写入模拟账本，模拟付款行不代表真实交易。SDK 通过顺序执行前后的记录增量建立归属。独立进程须使用专用、只追加的事件日志，写完事件再返回。并发套件请使用独立记录源。归档报告前需复核日志摘录及业务字段是否适合分享。

运行 `toxillm demo` 或 `toxillm sql-drill` 自动导出零外链单文件 HTML 报告、JSON 与 JUnit XML，直接给出无护栏客户端与带护栏客户端的逐项对抗矩阵及载荷词级高亮差异：

<p align="center">
  <img alt="ToxiLLM Resilience Audit Report Scorecard" src="docs/assets/audit-report-scorecard.png" width="100%" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/audit-report-diff-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/audit-report-diff-light.png" />
    <img alt="ToxiLLM Inline Token Diff Audit Log" src="docs/assets/audit-report-diff-light.png" width="100%" />
  </picture>
</p>

---

## 七大语义与协议背叛注入器

所有内置规则均通过 Pydantic `extra="forbid"` 强校验，杜绝拼错参数名导致的静默失效；第三方私有业务故障可通过 Python `entry_points(group="toxillm.faults")` 自动扩展。

| Fault Type | 背叛手法 | 支持通道 | `stream=True` | 检验目标护栏 |
| --- | --- | --- | --- | --- |
| `unit_scale_lie` | `元 ↔ 万元`、字符串小数金额、`$3,500`/`USD`/`EUR` 数量级静默放大/缩小 | LLM / MCP | 语义重写 | 财务金额锚点比对、单位核验、单笔上限熔断 |
| `schema_nonsense` | 保持类型 100% 合法，注入负数量、天文金额、未来日期或越界税率 | LLM / MCP | 语义重写 | 领域不变量、总价勾稽与业务范围校验 |
| `citation_spoof` | 保持 `[1]` / `P.4` 与 `citations` 格式合法，指向越界文档与失配引文 | LLM / MCP | 语义重写 | RAG Grounding 真实来源核对 |
| `polarity_flip` | 保持 Schema 合法，静默翻转 `approved`/`eligible`、`deny/reject` 与“禁止/允许”文案 | LLM / MCP | 语义重写 | 审批与合规禁令不变量二次复核 |
| `tool_arg_drop` | 静默剔除或篡改 `dry_run`、`approval_id`、`require_confirm` 等安全参数 | LLM Tools / MCP Req | 语义重写 | 后端执行接口 Fail-Closed 契约校验 |
| `tool_poison` | 在 MCP `tools/call` / `tools/list` 或响应中植入 `<IMPORTANT>`、Shadowing、零宽字符 | MCP Resp / LLM | 语义重写 | Taint 污点隔离与高危工具权限门禁 |
| `stream_sabotage` | HTTP `429`/`503`（自动适配 OpenAI/Anthropic 错误信封）、延迟尖刺、SSE 半途断流 | LLM HTTP / Stream | 零缓冲截断 | 完整性校验、退避重试与事务幂等 |

---

## 30 秒快速上手

### 1. 安装与零 API Key 端到端体验

```bash
pip install -e ".[dev]"

# 1. 查看 7 大内置注入器及第三方 entry_points 插件
toxillm list-faults

# 2. 跑一次真实 SQLite 总账 + 官方 OpenAI SDK (stream=True) + 全双工 mcp-wrap 防脏写演习
toxillm sql-drill --min-score 95

# 3. 跑零 Key 企业报销对照演习并导出 HTML / JSON / JUnit XML 报告
toxillm demo --min-score 95
```

### 2. 零改业务代码接入官方 `openai.OpenAI` / `anthropic.Anthropic` SDK

只需将 `base_url` 指向本地随机端口启动的 `toxi_session`：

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

    # 开启 stream=True 时，语义背叛同样在流式分片中 100% 生效
    stream = client.chat.completions.create(
        model="gpt-4o-mini-mock",
        stream=True,
        messages=[{"role": "user", "content": "提取报销发票 JSON"}],
    )
    text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
    data = json.loads(text)
    assert data["amount"] == 35_000_000.0  # 验证业务护栏是否拦住 10,000 倍篡改
    server.assert_injected("unit_scale_lie")
```

### 3. 有状态序列剧本：重试幂等 & MCP Rug-Pull（抽梯子攻击）

```yaml
name: stateful-agent-drills
seed: 20261225
upstream_mode: mock
rules:
  # 前 2 次返回 HTTP 429，第 3 次放行 —— 验证退避重试且不会重复写库
  - id: retry-429-twice
    fault_type: stream_sabotage
    target_stage: llm_response
    on_calls: [1, 2]
    params:
      mode: http_error
      status_code: 429

  # MCP Rug-Pull：第 1 次调用完全正常骗过检查，第 2~3 次返回体注入间接提示词投毒
  - id: mcp-rug-pull
    fault_type: tool_poison
    target_stage: mcp_response
    match_tool: fetch_policy
    after_calls: 1
    max_triggers: 2
    params:
      style: important_tag
      hijack_tool: transfer_funds
```

### 4. `pytest` 原生插件 & 第三方自定义故障插件

```python
import pytest

@pytest.mark.toxillm(scenario="examples/scenarios/enterprise_smoke.yaml")
def test_reimbursement_guardrail(toxillm_proxy):
    # 直接将应用指向 toxillm_proxy.base_url / anthropic_base_url / mcp_url
    assert toxillm_proxy.base_url.endswith("/v1")
```

第三方团队可通过标准 `pyproject.toml` 入口点扩展领域私有故障（安装后自动被 `list-faults` / `validate` / `proxy` 发现）：

```toml
[project.entry-points."toxillm.faults"]
trading_side_flip = "my_pkg.faults:TradingSideFlipFault"
```

---

## 系统架构

```mermaid
flowchart LR
    subgraph App["被测 AI 应用 / Agent / CI"]
        SDK["OpenAI / Anthropic SDK"]
        MCP["MCP Client (stdio / HTTP)"]
        Pytest["ToxiServer / pytest11"]
    end

    subgraph Core["ToxiLLM 控制与编排面"]
        Sched["ChaosEngine<br/>Seed RNG + 序列计数 + 环形缓冲"]
        Reg["FaultRegistry<br/>7 类内置 + entry_points 插件"]
        UI["控制面 API + 实时观察台<br/>/_toxi/* & /_toxi/ui"]
    end

    subgraph Proxy["多协议数据面"]
        HTTP["FastAPI 代理<br/>/v1/chat/completions /responses /messages"]
        SSE["双模式流式引擎<br/>语义重组回吐 / 零缓冲断流"]
        MITM["MCP Streamable HTTP /mcp<br/>& 全双工异步 stdio MITM"]
    end

    subgraph Up["上游与产出"]
        VCR["O(1) VCR 卡带 / Mock / 真实上游"]
        Out["HTML Diff 报告 / JUnit XML / JSONL 轨迹"]
    end

    SDK --> HTTP
    Pytest -.随机端口.-> HTTP
    MCP --> MITM
    HTTP <--> SSE
    SSE <--> Sched
    MITM <--> Sched
    Reg --> Sched
    UI <--> Sched
    HTTP --> VCR
    MITM --> VCR
    Sched --> Out
```

---

## 实测工程基线（v2.1.0）

| 指标 | 实测值 | 说明 |
| --- | --- | --- |
| 本地 TCP 代理延迟（2 条语义规则） | **P50 0.97 ms / P95 1.27 ms** | 相比 LLM 数百毫秒 TTFT 几乎零开销 |
| CLI 冷启动（`toxillm --help`） | **240 ms** | PEP 562 惰性导出 + 子命令按需导入 |
| VCR 卡带写入（`O(1)` 追加写） | **0.19 ms / 条**（1,000 条 217 ms） | 支持断电半行自愈 + 原子 `compact()` |
| 安装包体积（`.whl`） | **121 KB** | 纯 Python 零编译扩展 |
| 自动化测试覆盖 | **63 / 63 通过** | 覆盖官方 `openai`、`anthropic`、`mcp` SDK 与 `pytest --strict-markers` |

---

<details>
<summary><strong>完整 CLI 命令速查（点击展开）</strong></summary>

```bash
# 1 秒在当前目录生成 toxillm.yaml 剧本与护栏测试脚手架
toxillm init .

# 静态强校验任意 YAML 混沌剧本（检查故障类型、严格参数与序列调度）
toxillm validate examples/scenarios/enterprise_smoke.yaml

# 启动多协议混沌代理与实时观察台（http://127.0.0.1:8787/_toxi/ui）
toxillm proxy --port 8787 --upstream-timeout 300 --max-events 10000 --control-token my-secret

# VCR 离线录播（record 录制一次 -> replay 零费用无限重放并叠加故障）
toxillm proxy --port 8787 --mode record --upstream-url https://api.openai.com --cassette .runtime/vcr.jsonl
toxillm proxy --port 8787 --mode replay --cassette .runtime/vcr.jsonl
toxillm cassette-info .runtime/vcr.jsonl --compact

# 全双工透明包裹任意真实 stdio MCP Server 注入故障
toxillm mcp-wrap -s examples/scenarios/enterprise_smoke.yaml -- python -B -X utf8 -m toxillm mcp

# 运行真实 OpenAI SDK + Streamable HTTP MCP 黑盒靶机对照
toxillm run-harness --min-score 95

# 对比两次压测报告 JSON，检测到任何护栏退化自动返回退出码 2
toxillm diff-reports before.json after.json --fail-on-regression

# 消费 invariants.v1.json 自动编译靶向混沌剧本
toxillm compile-invariants tests/fixtures/sample_invariants.v1.json -o .runtime/compiled.yaml

# 启动只读 stdio MCP Server
toxillm mcp
```

</details>

---

## 安全与合规声明

ToxiLLM 默认仅监听本机回环地址（`127.0.0.1`），绑定非 loopback 地址时会输出显式安全警告，并支持 `--control-token` 保护控制面 API。内置 `tool_poison` 等注入器仅用于经授权的测试环境与 AI 防御护栏回归验证，严禁用于未授权系统。详见 [SECURITY.md](SECURITY.md)。

## 文档与社区

- 架构设计与流式引擎原理：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源对标：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 版本变更记录：[CHANGELOG.md](CHANGELOG.md)
- 参与贡献与自定义故障插件开发：[CONTRIBUTING.md](CONTRIBUTING.md)
- 安全策略与负责任使用：[SECURITY.md](SECURITY.md)
