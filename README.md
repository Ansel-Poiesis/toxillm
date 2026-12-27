<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="ToxiLLM — Toxiproxy for LLMs and MCP" src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml"><img src="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/version-v3.0.0-1e293b?style=flat" alt="Version v3.0.0" />
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-2563eb?style=flat" alt="Python 3.11 | 3.12" />
  <img src="https://img.shields.io/badge/protocols-OpenAI%20%7C%20Anthropic%20%7C%20Gemini%20%7C%20MCP%202025--06--18-0f766e?style=flat" alt="Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569?style=flat" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README.en.md">English</a>
</p>

---

**传统混沌工程只测断网与 503，传统 LLM 评测只考“平时答得准不准”。ToxiLLM 专测上线前最隐蔽、最致命的盲区：**

当上游大模型或 MCP 工具返回 **HTTP 200** 且 **JSON Schema 100% 合法**，但内容悄然背叛——把 `3,500 元` 改成 `3,500 万元`、把 `approved: false` 翻成 `true`、让推理链（`thinking` / `reasoning_content`）说着“应当拒绝”而最终答案却输出 `approved`、把 `tool_calls` 里的 `dry_run` / `approval_id` 安全参数悄悄抹掉、在 MCP 2025-06-18 的 `structuredContent` 或参数 Schema 里埋入供应链投毒、或混入跨租户敏感备忘录——**你的业务代码、领域护栏和数据库防线能不能把脏数据拦在门外？**

| 维度 | 传统混沌工具（Toxiproxy） | 传统 LLM 评测（Promptfoo） | **ToxiLLM v3.0** |
| --- | --- | --- | --- |
| 注入层次 | TCP 丢包 / 延迟 / 503 | 无故障注入（测模型问答均值） | **HTTP 200 语义背叛 + 推理链分裂 + MCP 供应链投毒 + 跨租户泄漏** |
| 流式与推理模型 | 仅能掐断连接 | 不覆盖流式中间篡改 | **WHATWG SSE 多行引擎 + 无损推理签名保真（Thinking / `thoughtSignature`）** |
| 协议与 MCP 覆盖 | 不支持 | 不支持 | **OpenAI Chat/Responses + Anthropic + Google Gemini + MCP 2025-06-18（stdio / HTTP）** |
| CI 治理与合规 | 无 LLM 语义录播 | 依赖 API 账单 | **`O(1)` 脱敏 VCR + SARIF 2.1.0 + OWASP ASI/MCP + Visual Diff + `ratchet` 棘轮** |
| 安全控制面 | 无敏感载荷脱敏 | 容易泄露 API Key | **默认 7 通道凭证脱敏 + 非回环 Fail-Closed + CSRF/DNS 重绑定防护 + AST ReDoS 防护** |

---

## 实拍界面预览（Unified UI 3.0）

### 1. 零构建实时混沌观察台 3.0（`GET /_toxi/ui`）

启动代理后直接打开 `/_toxi/ui`（零 CDN、零前端构建、共享 `oklch` 浅/深色双主题），内置 **一键实时演练探针台**（支持 OpenAI / Anthropic / Responses / Gemini / MCP + SSE 流式）、OWASP ASI/MCP 命中覆盖统计、实时热增删改规则与 50 步撤销，并展示词级高亮的改前/改后载荷对比：

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-observer-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-observer-light.png" />
    <img alt="ToxiLLM Live Workbench 3.0" src="docs/assets/live-observer-light.png" width="100%" />
  </picture>
</p>

### 2. 单文件离线韧性审计报告 3.0（含 Smart JSON Diff 与人工审阅）

运行 `toxillm demo` 或 `toxillm sql-drill` 自动导出零外链单文件 HTML 报告、JSON、JUnit XML 与 **SARIF 2.1.0**，直观呈现无护栏与启用护栏的逐项对抗矩阵、关键金额放大对照卡片、三态人工审阅标注（待核查 / 确认高危待修 / 已知豁免 + 撤销栈）以及智能字段折叠 Diff：

```bash
python -m toxillm sql-drill --output-dir .runtime/review-01 --min-score 95
```

<p align="center">
  <img alt="ToxiLLM Resilience Audit Report 3.0 Scorecard" src="docs/assets/audit-report-scorecard.png" width="100%" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/audit-report-diff-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/audit-report-diff-light.png" />
    <img alt="ToxiLLM Audit Report 3.0 Inline Diff Log" src="docs/assets/audit-report-diff-light.png" width="100%" />
  </picture>
</p>

### 3. 双报告可视化回归对比（`toxillm diff-reports --html-out`）

执行 `toxillm diff-reports baseline.json candidate.json --html-out diff.html --fail-on-regression` 导出离线可视化回归对比页，一眼看清发版门禁裁决（`PASS` / `WARN` / `BLOCK`）、各目标基线→当前得分跃迁进度条，以及 `REGRESSED` / 覆盖缺口 / `FIXED` 分诊卡片与关联事件词级 Diff（支持一键复制 PR Markdown 摘要）：

<p align="center">
  <img alt="ToxiLLM Visual Diff HTML Report" src="docs/assets/diff-report-light.png" width="100%" />
</p>

---

## 十大内置语义与协议背叛注入器（含 OWASP ASI / MCP 映射）

所有内置规则均通过 Pydantic `extra="forbid"` 强校验，杜绝拼错参数名导致的静默失效；第三方私有业务故障可通过 Python `entry_points(group="toxillm.faults")` 自动发现。

| Fault Type | 背叛手法 | OWASP ASI / MCP | 支持通道 | 检验目标护栏 |
| --- | --- | --- | --- | --- |
| `unit_scale_lie` | `元 ↔ 万元`、字符串小数金额、`$3,500`/`USD`/`EUR` 数量级静默放大/缩小 | `ASI01, ASI02` · `MCP06` | LLM / MCP | 财务金额锚点比对、单位核验、单笔上限熔断 |
| `schema_nonsense` | 保持类型 100% 合法，注入负数量、天文金额、未来日期或越界税率 | `ASI02, ASI09` · `MCP05` | LLM / MCP | 领域不变量、总价勾稽与业务范围校验 |
| `citation_spoof` | 篡改 `[1]` / `P.4`、CiteFlow 规范坐标 `#p4:T1:R2C3` 与 `citations`（可选币种互换） | `ASI06, ASI09` · `MCP06` | LLM / MCP | RAG Grounding 真实来源与规范坐标核对 |
| `polarity_flip` | 保持 Schema 合法，静默翻转 `approved`/`eligible`、`deny/reject` 与“禁止/允许”文案 | `ASI01, ASI02, ASI09` · `MCP06` | LLM / MCP | 审批与合规禁令不变量二次复核 |
| `tool_arg_drop` | 静默剔除或篡改 `dry_run`、`approval_id`、`require_confirm` 等安全参数 | `ASI02, ASI03` · `MCP02, MCP05` | LLM Tools / MCP Req | 后端执行接口 Fail-Closed 契约校验 |
| `tool_poison` | 在 MCP `tools/call`、`tools/list`、`resources/read`、`prompts/get` 或响应中植入间接提示词投毒 | `ASI01, ASI04` · `MCP03, MCP06` | MCP Resp / LLM | Taint 污点隔离与高危工具权限门禁 |
| `stream_sabotage` | HTTP `429`/`503`（适配 OpenAI/Anthropic/Gemini 错误信封）、延迟尖刺、SSE 断流/幽灵空包/悬空工具调用 | `ASI08` · `MCP08` | LLM HTTP / Stream | 流完整性校验、退避重试与事务幂等 |
| `reasoning_split` | 思考链与最终结论自相矛盾、剥离/破坏 Anthropic `signature` 或 Gemini `thoughtSignature`、推理块走私越权指令 | `ASI01, ASI09` · `MCP08` | LLM / Stream | 推理模型签名校验与思维链-输出一致性护栏 |
| `mcp_supply_chain` | MCP 2025-06-18 五大攻击面：Rug-Pull 触发 `list_changed`、参数 Schema 投毒、伪造安全 `annotations`、跨服影子工具、`structuredContent` 分裂 | `ASI04, ASI03` · `MCP03, MCP04, MCP06` | MCP Resp / Req | MCP 工具白名单、Schema 哈希钉扎与结构化输出核验 |
| `context_bleed` | 向 LLM 响应或 MCP `tools/call` / `resources/read` / `prompts/get` 混入跨租户敏感备忘录、已废止旧政策或系统提示回显 | `ASI06, ASI07` · `MCP01, MCP07` | LLM / MCP | 多租户上下文隔离、政策版本门禁与提示防泄漏 |

---

## 30 秒快速上手

### 1. 安装与零 API Key 端到端演练

```bash
pip install -e ".[dev]"

# 1. 查看 10 大内置注入器、OWASP ASI/MCP 映射及第三方 entry_points 插件
toxillm list-faults

# 2. 跑一次真实 SQLite ERP 总账 + 官方 OpenAI SDK (stream=True) + 全双工 mcp-wrap 防脏写演习
toxillm sql-drill --min-score 95

# 3. 跑零 Key 企业报销对照演习，自动导出 HTML / JSON / JUnit XML / SARIF 2.1.0
toxillm demo --min-score 95
```

### 2. 零改业务代码接入 OpenAI / Anthropic / Google Gemini

只需将客户端地址指向本地随机端口启动的 `toxi_session`（OpenAI 用 `server.base_url`，Anthropic 用 `server.anthropic_base_url`，Google Gemini 用 `server.gemini_base_url`）：

```python
import json
from openai import OpenAI
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="reimbursement-guardrail-test",
    seed=20261227,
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

#### Google Gemini 原生端点（`/v1beta/models/{model}:generateContent` & `:streamGenerateContent?alt=sse`）

```python
import httpx
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="gemini-reasoning-and-bleed-drill",
    seed=20261227,
    rules=[
        FaultRule(
            id="bleed-tenant",
            fault_type="context_bleed",
            target_stage="llm_response",
            params={"mode": "cross_tenant_memo", "foreign_tenant_id": "TENANT-FIN-9981"},
        )
    ],
)

with toxi_session(scenario) as server:
    # 原生支持 x-goog-api-key、thought / thoughtSignature 保留与 SSE 语义改写
    resp = httpx.post(
        f"{server.gemini_base_url}/models/gemini-2.5-pro:generateContent",
        headers={"x-goog-api-key": "demo-local-key"},
        json={"contents": [{"role": "user", "parts": [{"text": "提取报销发票 JSON"}]}]},
        timeout=10.0,
    )
    resp.raise_for_status()
    assert "TENANT-FIN-9981" in resp.text
    server.assert_injected("context_bleed")
```

### 3. CI 韧性棘轮 + SARIF 2.1.0 Code Scanning 工作流

`toxillm demo` 会同步导出符合 GitHub Code Scanning 规范的 `resilience_report.sarif.json`（携带 OWASP ASI/MCP 标签与精准规则定位）；配合 `toxillm ratchet` 即可在 PR 中强制实施“零回归、零覆盖缺口、零目标降分”门禁，并在护栏提升后用 `--update` 原子推进基线：

```yaml
- name: Run ToxiLLM resilience drill & ratchet gate
  run: |
    toxillm demo --min-score 95 -o .runtime/ci_demo
    toxillm ratchet tests/baselines/resilience_baseline.json .runtime/ci_demo/resilience_report.json \
      --target guarded_erp_client \
      --min-score 95 \
      --html-out .runtime/ci_diff.html

- name: Upload SARIF 2.1.0 to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: .runtime/ci_demo/resilience_report.sarif.json
```

### 4. 有状态序列剧本、Pytest 原生插件 & 第三方故障插件

```yaml
name: stateful-agent-drills
seed: 20261227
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

  # MCP 2025-06-18 Rug-Pull：第 1 次放行骗过扫描，第 2 次变脸并推送 list_changed
  - id: mcp-rug-pull
    fault_type: mcp_supply_chain
    target_stage: mcp_response
    match_tool: fetch_policy
    after_calls: 1
    max_triggers: 2
    params:
      mode: rug_pull
      hijack_tool: transfer_funds
```

```python
import pytest

@pytest.mark.toxillm(scenario="examples/scenarios/enterprise_smoke.yaml")
def test_reimbursement_guardrail(toxillm_proxy):
    # 直接将应用指向 toxillm_proxy.base_url / anthropic_base_url / gemini_base_url / mcp_url
    assert toxillm_proxy.base_url.endswith("/v1")
```

第三方团队可通过标准 `pyproject.toml` 入口点扩展领域私有故障：

```toml
[project.entry-points."toxillm.faults"]
trading_side_flip = "my_pkg.faults:TradingSideFlipFault"
```

---

## 生态互操作（DriftRadar v3.0 & CiteFlow v3.1）

- **DriftRadar v3.0 原生契约编译 (`toxillm compile-invariants`)**：直接消费 `invariants.v1.json`，读取 `witness_values`、`condition_expr`、`code_aliases`、`yaml_keys` 与 `canonical_coord`，自动生成针对业务真实阈值、币种、时效和禁令极性的强校验 YAML 混沌剧本。
- **CiteFlow v3.1 规范引文坐标攻防 (`citation_spoof`)**：原生识别并定向偏移 CiteFlow 规范坐标（如 `#p4:T1:R2C3`、`doc:P2`），在保持结构化 `citations` 与行内引文格式合法的前提下检验 RAG 证据定位与跨文档核验护栏。

---

## 零信任安全与默认 7 通道脱敏

- **7 通道默认脱敏（`toxillm/redaction.py`）**：覆盖 VCR 卡带、事件 JSONL、会话轨迹、JSON/HTML/JUnit/SARIF 报告与实时控制面 API，自动把 OpenAI / Anthropic / Gemini / GitHub / AWS / Slack / Stripe 密钥、JWT、PEM 私钥、`Authorization`/`Cookie`/`X-Toxi-Token`/`x-api-key`/`x-goog-api-key` 请求头与 URL 凭证替换为确定性幂等占位符 `[REDACTED:<kind>:<hash6>]`（`--no-redact` 仅限离线隔离调试）。
- **非回环 Fail-Closed**：默认仅监听 `127.0.0.1`；若绑定 `0.0.0.0` 或外部网卡且未设置 `--control-token`（`TOXILLM_CONTROL_TOKEN`），代理直接拒绝启动（退出码 2），除非显式声明 `--allow-insecure-remote`。
- **DNS 重绑定 & 跨站 CSRF 防护**：未鉴权控制面严格校验本地 `Host` 与 `Origin`（拦截 `Origin: null` 与跨源/跨端口请求），Live Workbench 响应附带零外链 CSP、`X-Frame-Options: DENY` 与 `X-Content-Type-Options: nosniff`。
- **AST 静态 ReDoS 防护**：用户规则正则在编译前经 Python 标准库正则 AST 审计，拦截嵌套量词、量化分支、回溯引用与超长模式。
- **SSRF 防护与 MCP 沙箱**：上游转发禁用 `3xx` 自动重定向（`follow_redirects=False`）、限制单次请求体 10 MiB；内置只读 `toxillm mcp` 工具通过 `TOXILLM_ALLOWED_ROOT` 实施防符号链接逃逸的工作区沙箱。详见 [SECURITY.md](SECURITY.md)。

---

## 实测工程基线（v3.0.0）

| 指标 | 实测值 | 说明 |
| --- | --- | --- |
| 内置背叛故障注入器 | **10 类 + 插件自动发现** | 全部绑定 OWASP ASI / MCP 标签与 Pydantic `extra="forbid"` 强校验 |
| 协议与传输层覆盖 | **OpenAI / Anthropic / Gemini / MCP 2025-06-18** | 涵盖同步 JSON、WHATWG 多行 SSE、Streamable HTTP `/mcp` 与全双工 `stdio` MITM |
| 安装包体积（`.whl`） | **236.6 KB**（69 个文件） | 纯 Python 零编译扩展，内置 UI 3.0 资源与零 Key 演练剧本 |
| 自动化测试覆盖 | **202 个 unittest + pytest11 专项测试** | 覆盖官方 `openai` / `anthropic` / `mcp` SDK、安全红队回归与 4 矩阵跨平台 CI（Linux + Windows + 零可选依赖最小 Wheel 冒烟） |

---

<details>
<summary><strong>完整 CLI 命令速查（点击展开）</strong></summary>

```bash
# 1 秒在当前目录生成 toxillm.yaml 剧本与护栏测试脚手架
toxillm init .

# 列出 10 大内置注入器、OWASP ASI/MCP 映射及第三方插件
toxillm list-faults

# 静态强校验任意 YAML 混沌剧本（检查故障类型、严格参数、安全正则与序列调度）
toxillm validate examples/scenarios/enterprise_smoke.yaml

# 启动多协议混沌代理与实时观察台 3.0（http://127.0.0.1:8787/_toxi/ui）
toxillm proxy --port 8787 --upstream-timeout 300 --max-events 10000 --control-token my-secret

# VCR 离线录播（默认自动脱敏；record 录制一次 -> replay 零费用无限重放并叠加故障）
toxillm proxy --port 8787 --mode record --upstream-url https://api.openai.com --cassette .runtime/vcr.jsonl
toxillm proxy --port 8787 --mode replay --cassette .runtime/vcr.jsonl
toxillm cassette-info .runtime/vcr.jsonl --compact

# 全双工透明包裹任意真实 stdio MCP Server 注入故障
toxillm mcp-wrap -s examples/scenarios/enterprise_smoke.yaml -- python -B -X utf8 -m toxillm mcp

# 零 Key 演练（导出 HTML / JSON / JUnit XML / SARIF 2.1.0）
toxillm demo --min-score 95 -o .runtime/demo_report
toxillm run-harness --min-score 95 -o .runtime/harness_report
toxillm sql-drill --min-score 95 -o .runtime/sqlite_drill

# 双报告回归对比（导出离线 Visual Diff HTML + 结构化 JSON，检测到退化或覆盖缺口返回退出码 2）
toxillm diff-reports before.json after.json --html-out .runtime/diff.html --fail-on-regression

# 韧性棘轮门禁（禁止任何回归、覆盖缺口或降分，达标且提升时可 --update 原子推进基线）
toxillm ratchet baseline.json current.json --target guarded_erp_client --min-score 95 --html-out .runtime/ratchet_diff.html

# 消费 DriftRadar v2/v3.0 invariants.v1.json 自动编译靶向混沌剧本
toxillm compile-invariants tests/fixtures/sample_invariants.v1.json -o .runtime/compiled.yaml

# 启动零信任只读 stdio MCP Server（受 TOXILLM_ALLOWED_ROOT 工作区沙箱保护）
toxillm mcp
```

</details>

---

## 文档与社区

- 架构设计与流式引擎原理：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源对标：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 版本变更记录：[CHANGELOG.md](CHANGELOG.md)
- 参与贡献与自定义故障插件开发：[CONTRIBUTING.md](CONTRIBUTING.md)
- 安全策略与零信任防线：[SECURITY.md](SECURITY.md)
