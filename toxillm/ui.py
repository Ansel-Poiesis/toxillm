"""Zero-build, zero-CDN Live Observer UI served at GET /_toxi/ui (Operate mode)."""

from __future__ import annotations

import html


def render_live_observer_html(*, version: str = "2.1.0", auth_required: bool = False) -> str:
    """Return a self-contained HTML live chaos observer & rule control console."""
    auth_flag = "true" if auth_required else "false"
    ver = html.escape(version)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%231e2430'/%3E%3Cpath d='M9 10h14M16 10v13' stroke='%23f97352' stroke-width='3.2' stroke-linecap='round'/%3E%3C/svg%3E" />
  <title>ToxiLLM 实时混沌观察台</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: oklch(0.975 0.004 250);
      --surface: oklch(1 0 0);
      --surface-subtle: oklch(0.985 0.003 250);
      --ink: oklch(0.20 0.015 255);
      --ink-2: oklch(0.43 0.014 255);
      --border: oklch(0.89 0.007 250);
      --pass: oklch(0.46 0.125 162);
      --pass-bg: oklch(0.955 0.032 162);
      --warn: oklch(0.52 0.145 72);
      --warn-bg: oklch(0.96 0.036 78);
      --fail: oklch(0.50 0.185 26);
      --fail-bg: oklch(0.96 0.032 26);
      --accent: oklch(0.46 0.155 255);
      --del-bg: oklch(0.935 0.028 250);
      --del-ink: oklch(0.32 0.065 255);
      --ins-bg: oklch(0.93 0.072 28);
      --ins-ink: oklch(0.43 0.185 26);
      --radius-lg: 14px;
      --radius-sm: 6px;
    }}
    @media (prefers-color-scheme: dark) {{
      :root:not([data-theme="light"]) {{
        --bg: oklch(0.165 0.012 255);
        --surface: oklch(0.21 0.014 255);
        --surface-subtle: oklch(0.245 0.015 255);
        --ink: oklch(0.935 0.006 250);
        --ink-2: oklch(0.73 0.012 252);
        --border: oklch(0.31 0.015 255);
        --pass: oklch(0.74 0.13 162);
        --pass-bg: oklch(0.27 0.045 162);
        --warn: oklch(0.78 0.13 76);
        --warn-bg: oklch(0.29 0.048 76);
        --fail: oklch(0.73 0.165 25);
        --fail-bg: oklch(0.28 0.055 25);
        --accent: oklch(0.72 0.14 252);
        --del-bg: oklch(0.29 0.04 252);
        --del-ink: oklch(0.84 0.06 250);
        --ins-bg: oklch(0.32 0.085 26);
        --ins-ink: oklch(0.86 0.125 25);
      }}
    }}
    :root[data-theme="dark"] {{
      --bg: oklch(0.165 0.012 255);
      --surface: oklch(0.21 0.014 255);
      --surface-subtle: oklch(0.245 0.015 255);
      --ink: oklch(0.935 0.006 250);
      --ink-2: oklch(0.73 0.012 252);
      --border: oklch(0.31 0.015 255);
      --pass: oklch(0.74 0.13 162);
      --pass-bg: oklch(0.27 0.045 162);
      --warn: oklch(0.78 0.13 76);
      --warn-bg: oklch(0.29 0.048 76);
      --fail: oklch(0.73 0.165 25);
      --fail-bg: oklch(0.28 0.055 25);
      --accent: oklch(0.72 0.14 252);
      --del-bg: oklch(0.29 0.04 252);
      --del-ink: oklch(0.84 0.06 250);
      --ins-bg: oklch(0.32 0.085 26);
      --ins-ink: oklch(0.86 0.125 25);
    }}
    * {{ box-sizing: border-box; }}
    ::selection {{ background: color-mix(in oklch, var(--accent) 24%, transparent); color: var(--ink); }}
    :focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; border-radius: var(--radius-sm); }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 16px;
      line-height: 1.6;
      padding: 20px 18px 48px;
    }}
    .wrap {{ max-width: 1360px; margin: 0 auto; }}
    .bar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 16px 20px;
      margin-bottom: 14px;
    }}
    .bar__left {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px 14px; }}
    .bar h1 {{ margin: 0; font-size: clamp(20px, 2.2vw, 24px); line-height: 1.22; font-weight: 700; text-wrap: balance; }}
    .ver {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 14px; color: var(--ink-2); }}
    .status-pill {{
      display: inline-flex;
      align-items: center;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 14px;
      font-weight: 700;
      white-space: nowrap;
    }}
    .status-pill--ok {{ color: var(--pass); background: var(--pass-bg); }}
    .status-pill--warn {{ color: var(--warn); background: var(--warn-bg); }}
    .status-pill--fail {{ color: var(--fail); background: var(--fail-bg); }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .btn {{
      appearance: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 36px;
      padding: 0 13px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      line-height: 1;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
    }}
    .btn__in {{ display: inline-block; transition: transform 110ms cubic-bezier(0.23, 1, 0.32, 1); }}
    .btn:active .btn__in {{ transform: scale(0.97); }}
    @media (hover: hover) {{
      .btn:hover {{ background: var(--surface-subtle); border-color: color-mix(in oklch, var(--ink) 28%, var(--border)); }}
    }}
    .btn--active {{ background: var(--ink); color: var(--surface); border-color: var(--ink); }}
    .btn--on {{ color: var(--pass); background: var(--pass-bg); border-color: color-mix(in oklch, var(--pass) 35%, var(--border)); min-width: 76px; }}
    .btn--off {{ color: var(--ink-2); background: var(--surface-subtle); min-width: 76px; }}
    .btn--poll {{ min-width: 96px; }}
    .btn--theme {{ min-width: 96px; }}
    .auth-bar {{
      display: none;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      background: var(--warn-bg);
      border: 1px solid color-mix(in oklch, var(--warn) 35%, var(--border));
      border-radius: var(--radius-lg);
      padding: 12px 16px;
      margin-bottom: 14px;
      font-size: 15px;
    }}
    .auth-bar.is-open {{ display: flex; }}
    .auth-input {{
      flex: 1;
      min-width: 220px;
      height: 36px;
      padding: 0 12px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: var(--surface);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 15px;
    }}
    .banner-err {{
      display: none;
      background: var(--fail-bg);
      color: var(--fail);
      border: 1px solid color-mix(in oklch, var(--fail) 35%, var(--border));
      border-radius: var(--radius-sm);
      padding: 10px 14px;
      margin-bottom: 14px;
      font-size: 15px;
      font-weight: 600;
    }}
    .banner-err.is-open {{ display: block; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 14px 18px;
    }}
    .kpi__label {{ font-size: 14px; color: var(--ink-2); }}
    .kpi__val {{
      margin-top: 4px;
      font-size: 20px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      word-break: break-word;
    }}
    .workspace {{
      display: grid;
      grid-template-columns: minmax(340px, 440px) minmax(0, 1fr);
      gap: 14px;
      align-items: start;
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 20px;
    }}
    .panel__head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px 12px;
      margin-bottom: 14px;
    }}
    .panel h2 {{ margin: 0; font-size: 19px; line-height: 1.25; font-weight: 700; }}
    .count-pill {{ font-size: 14px; font-weight: 600; color: var(--ink-2); font-variant-numeric: tabular-nums; white-space: nowrap; }}
    .rule-list {{ display: flex; flex-direction: column; gap: 10px; }}
    .rule-row {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
      background: var(--surface-subtle);
    }}
    .rule-row--off {{ opacity: 0.68; }}
    .rule-row__top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }}
    .rule-id {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 15px; font-weight: 700; word-break: break-all; }}
    .rule-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px 10px;
      margin-top: 8px;
      font-size: 14px;
      color: var(--ink-2);
      font-variant-numeric: tabular-nums;
    }}
    .chip {{
      display: inline-block;
      padding: 2px 9px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 13px;
      white-space: nowrap;
    }}
    .filters {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
    .event-list {{ display: flex; flex-direction: column; gap: 10px; }}
    .evt {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 13px 15px;
      background: var(--surface-subtle);
    }}
    .evt__head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 6px 12px;
      margin-bottom: 8px;
    }}
    .evt__tags {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    .evt__time {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 14px; color: var(--ink-2); font-variant-numeric: tabular-nums; }}
    .evt__sum {{ margin: 0 0 10px; font-size: 15px; text-wrap: pretty; }}
    .diff-row {{ display: flex; align-items: baseline; gap: 8px; }}
    .diff-row + .diff-row {{ margin-top: 6px; }}
    .diff-lbl {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 14px;
      font-weight: 700;
      min-width: 44px;
      padding: 2px 7px;
      border-radius: var(--radius-sm);
      white-space: nowrap;
    }}
    .diff-lbl--base {{ background: var(--del-bg); color: var(--del-ink); }}
    .diff-lbl--mut {{ background: var(--ins-bg); color: var(--ins-ink); }}
    .diff-code {{
      flex: 1;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 14px;
      line-height: 1.55;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 5px 8px;
      border-radius: var(--radius-sm);
      word-break: break-word;
    }}
    .d-del {{ background: var(--del-bg); color: var(--del-ink); text-decoration: line-through; padding: 0 3px; border-radius: 4px; }}
    .d-ins {{ background: var(--ins-bg); color: var(--ins-ink); text-decoration: none; font-weight: 700; padding: 0 3px; border-radius: 4px; }}
    .empty {{
      padding: 28px 16px;
      text-align: center;
      color: var(--ink-2);
      border: 1px dashed var(--border);
      border-radius: 10px;
      font-size: 15px;
    }}
    @media (max-width: 960px) {{
      .workspace {{ grid-template-columns: 1fr; }}
    }}
    @media (max-width: 640px) {{
      body {{ padding: 12px 10px 36px; }}
      .bar, .panel {{ padding: 14px; }}
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }}
      .kpi {{ padding: 11px 12px; }}
      .kpi__val {{ font-size: 16px; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="bar">
      <div class="bar__left">
        <h1>ToxiLLM 实时混沌观察台</h1>
        <span class="ver">v{ver}</span>
        <span id="conn-pill" class="status-pill status-pill--warn">加载中</span>
      </div>
      <div class="actions">
        <button type="button" id="poll-btn" class="btn btn--poll"><span class="btn__in">暂停轮询</span></button>
        <button type="button" id="reset-btn" class="btn"><span class="btn__in">重置计数</span></button>
        <button type="button" id="theme-btn" class="btn btn--theme"><span class="btn__in">深色模式</span></button>
      </div>
    </header>

    <div id="auth-bar" class="auth-bar">
      <span>当前控制面已启用访问令牌，请输入控制令牌以连接</span>
      <input id="token-input" type="password" class="auth-input" placeholder="输入 --control-token" autocomplete="off" />
      <button type="button" id="token-save" class="btn"><span class="btn__in">验证连接</span></button>
    </div>

    <div id="err-banner" class="banner-err" role="alert"></div>

    <section class="kpi-grid">
      <div class="kpi"><div class="kpi__label">剧本与上游模式</div><div id="kpi-scenario" class="kpi__val">-</div></div>
      <div class="kpi"><div class="kpi__label">启用规则</div><div id="kpi-rules" class="kpi__val">0 / 0</div></div>
      <div class="kpi"><div class="kpi__label">累计注入事件</div><div id="kpi-events" class="kpi__val">0</div></div>
      <div class="kpi"><div class="kpi__label">上游读取超时</div><div id="kpi-timeout" class="kpi__val">-</div></div>
    </section>

    <main class="workspace">
      <section class="panel">
        <div class="panel__head">
          <h2>规则与序列计数</h2>
          <span id="seed-label" class="count-pill">Seed -</span>
        </div>
        <div id="rule-list" class="rule-list">
          <div class="empty">正在读取当前混沌规则</div>
        </div>
      </section>

      <section class="panel">
        <div class="panel__head">
          <div>
            <h2>实时注入事件流</h2>
          </div>
          <div class="actions">
            <span id="evt-count" class="count-pill">显示 0 条</span>
            <button type="button" id="clear-btn" class="btn"><span class="btn__in">清空日志</span></button>
          </div>
        </div>
        <div id="fault-filters" class="filters" role="group" aria-label="按故障类型筛选"></div>
        <div id="event-list" class="event-list">
          <div class="empty">等待代理流量命中故障规则</div>
        </div>
      </section>
    </main>
  </div>

  <script>
    (function () {{
      var AUTH_REQUIRED = {auth_flag};
      var TOKEN_KEY = 'toxillm_control_token';
      var root = document.documentElement;
      var polling = true;
      var activeFilter = 'all';
      var timerId = null;

      var connPill = document.getElementById('conn-pill');
      var authBar = document.getElementById('auth-bar');
      var tokenInput = document.getElementById('token-input');
      var errBanner = document.getElementById('err-banner');
      var ruleListEl = document.getElementById('rule-list');
      var eventListEl = document.getElementById('event-list');
      var filtersEl = document.getElementById('fault-filters');

      function esc(s) {{
        return String(s == null ? '' : s)
          .replace(/&/g, '&amp;').replace(/</g, '&lt;')
          .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
      }}

      function tokenize(text) {{
        return String(text || '').match(/[0-9]+(?:\\.[0-9]+)?|[A-Za-z_][A-Za-z0-9_-]*|\\s+|./g) || [];
      }}

      function inlineDiff(before, after) {{
        if (!before || !after || before === after) return [esc(before), esc(after)];
        var a = tokenize(before);
        var b = tokenize(after);
        var m = a.length, n = b.length;
        if (m * n > 25000) {{
          return [esc(before), esc(after)];
        }}
        var dp = new Array(m + 1);
        for (var i = 0; i <= m; i++) dp[i] = new Uint16Array(n + 1);
        for (var i = m - 1; i >= 0; i--) {{
          for (var j = n - 1; j >= 0; j--) {{
            dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
          }}
        }}
        var aOut = [], bOut = [], delBuf = '', insBuf = '';
        function flush() {{
          if (delBuf) {{ aOut.push('<del class="d-del">' + esc(delBuf) + '</del>'); delBuf = ''; }}
          if (insBuf) {{ bOut.push('<ins class="d-ins">' + esc(insBuf) + '</ins>'); insBuf = ''; }}
        }}
        var i = 0, j = 0;
        while (i < m && j < n) {{
          if (a[i] === b[j]) {{
            flush();
            var s = esc(a[i]);
            aOut.push(s);
            bOut.push(s);
            i++; j++;
          }} else if (dp[i + 1][j] >= dp[i][j + 1]) {{
            delBuf += a[i++];
          }} else {{
            insBuf += b[j++];
          }}
        }}
        while (i < m) delBuf += a[i++];
        while (j < n) insBuf += b[j++];
        flush();
        return [aOut.join(''), bOut.join('')];
      }}

      function getToken() {{
        try {{ return sessionStorage.getItem(TOKEN_KEY) || ''; }} catch (e) {{ return ''; }}
      }}
      function setToken(val) {{
        try {{ sessionStorage.setItem(TOKEN_KEY, val); }} catch (e) {{}}
      }}
      function headers() {{
        var h = {{ 'Content-Type': 'application/json' }};
        var tok = getToken();
        if (tok) h['X-Toxi-Token'] = tok;
        return h;
      }}

      function showErr(msg) {{
        errBanner.textContent = msg || '';
        errBanner.classList.toggle('is-open', Boolean(msg));
      }}
      function setConn(text, kind) {{
        connPill.textContent = text;
        connPill.className = 'status-pill status-pill--' + kind;
      }}

      function scheduleLabel(rule) {{
        var parts = [];
        if (rule.on_calls && rule.on_calls.length) parts.push('on=' + JSON.stringify(rule.on_calls));
        if (rule.after_calls != null) parts.push('after>' + rule.after_calls);
        if (rule.max_triggers != null) parts.push('max=' + rule.max_triggers);
        return parts.length ? parts.join(' ') : 'every';
      }}

      async function apiFetch(path, opts) {{
        var res = await fetch(path, Object.assign({{ headers: headers() }}, opts || {{}}));
        if (res.status === 401) {{
          authBar.classList.add('is-open');
          setConn('需控制令牌', 'warn');
          throw new Error('401 控制面鉴权未通过，请填入 --control-token');
        }}
        if (!res.ok) {{
          var detail = await res.text();
          throw new Error('HTTP ' + res.status + ' ' + detail);
        }}
        return res.json();
      }}

      function renderRules(scenario) {{
        var rules = scenario.rules || [];
        var stats = scenario.rule_stats || {{}};
        var enabledCount = rules.filter(function (r) {{ return r.enabled; }}).length;
        document.getElementById('kpi-scenario').textContent = (scenario.name || '-') + ' (' + (scenario.runtime_upstream_mode || scenario.upstream_mode || 'mock') + ')';
        document.getElementById('kpi-rules').textContent = enabledCount + ' / ' + rules.length;
        document.getElementById('kpi-timeout').textContent = scenario.upstream_timeout ? Math.round(scenario.upstream_timeout) + 's' : '-';
        document.getElementById('seed-label').textContent = 'Seed ' + scenario.seed;

        if (!rules.length) {{
          ruleListEl.innerHTML = '<div class="empty">当前剧本未配置故障规则</div>';
          return;
        }}
        ruleListEl.innerHTML = rules.map(function (r) {{
          var st = stats[r.id] || {{ matched_calls: 0, triggered_calls: 0 }};
          var btnCls = r.enabled ? 'btn btn--on' : 'btn btn--off';
          var btnTxt = r.enabled ? '已启用' : '已停用';
          return (
            '<article class="rule-row ' + (r.enabled ? '' : 'rule-row--off') + '">' +
              '<div class="rule-row__top">' +
                '<div>' +
                  '<div class="rule-id">' + esc(r.id) + '</div>' +
                  '<div class="rule-meta">' +
                    '<span class="chip">' + esc(r.fault_type) + '</span>' +
                    '<span class="chip">' + esc(r.target_stage) + '</span>' +
                    '<span class="chip">' + esc(scheduleLabel(r)) + '</span>' +
                  '</div>' +
                '</div>' +
                '<button type="button" class="' + btnCls + '" data-toggle-rule="' + esc(r.id) + '" data-next="' + (r.enabled ? 'false' : 'true') + '">' +
                  '<span class="btn__in">' + btnTxt + '</span>' +
                '</button>' +
              '</div>' +
              '<div class="rule-meta">' +
                '<span>概率 ' + Number(r.probability).toFixed(2) + '</span>' +
                '<span>命中 ' + st.matched_calls + ' 次</span>' +
                '<span>触发 ' + st.triggered_calls + ' 次</span>' +
              '</div>' +
            '</article>'
          );
        }}).join('');
      }}

      function renderEvents(data) {{
        var evts = (data.events || []).slice().reverse();
        var retained = data.count || 0;
        var total = data.total_recorded != null ? data.total_recorded : retained;
        document.getElementById('kpi-events').textContent = total > retained ? (total + ' (保留 ' + retained + ')') : String(total);

        var types = [];
        evts.forEach(function (e) {{ if (types.indexOf(e.fault_type) === -1) types.push(e.fault_type); }});
        types.sort();
        if (activeFilter !== 'all' && types.indexOf(activeFilter) === -1) activeFilter = 'all';
        filtersEl.innerHTML = ['all'].concat(types).map(function (ft) {{
          var lbl = ft === 'all' ? '全部' : ft;
          var cls = activeFilter === ft ? 'btn btn--active' : 'btn';
          return '<button type="button" class="' + cls + '" data-flt="' + esc(ft) + '"><span class="btn__in">' + esc(lbl) + '</span></button>';
        }}).join('');

        var visible = evts.filter(function (e) {{ return activeFilter === 'all' || e.fault_type === activeFilter; }});
        document.getElementById('evt-count').textContent = '显示 ' + visible.length + ' / ' + evts.length + ' 条';

        if (!visible.length) {{
          eventListEl.innerHTML = '<div class="empty">暂无匹配的注入事件，向代理发送请求后将在此实时显示</div>';
          return;
        }}
        eventListEl.innerHTML = visible.slice(0, 120).map(function (e) {{
          var diff = inlineDiff(e.before_excerpt, e.after_excerpt);
          var ts = String(e.timestamp || '').replace('T', ' ').slice(11, 23);
          return (
            '<article class="evt">' +
              '<div class="evt__head">' +
                '<div class="evt__tags">' +
                  '<span class="chip">' + esc(e.fault_type) + '</span>' +
                  '<span class="chip">' + esc(e.rule_id) + '</span>' +
                  '<span class="chip">' + esc(e.channel) + '</span>' +
                '</div>' +
                '<span class="evt__time">' + esc(ts) + '</span>' +
              '</div>' +
              '<p class="evt__sum">' + esc(e.summary) + '</p>' +
              '<div class="diff-row"><span class="diff-lbl diff-lbl--base">改前</span><code class="diff-code">' + diff[0] + '</code></div>' +
              '<div class="diff-row"><span class="diff-lbl diff-lbl--mut">改后</span><code class="diff-code">' + diff[1] + '</code></div>' +
            '</article>'
          );
        }}).join('');
      }}

      async function refresh() {{
        try {{
          var pair = await Promise.all([
            apiFetch('/_toxi/scenario'),
            apiFetch('/_toxi/events?limit=200')
          ]);
          authBar.classList.remove('is-open');
          showErr('');
          setConn(polling ? '实时在线' : '已暂停', polling ? 'ok' : 'warn');
          renderRules(pair[0]);
          renderEvents(pair[1]);
        }} catch (err) {{
          showErr(err && err.message ? err.message : String(err));
          if (!authBar.classList.contains('is-open')) setConn('连接异常', 'fail');
        }}
      }}

      ruleListEl.addEventListener('click', async function (ev) {{
        var btn = ev.target.closest('[data-toggle-rule]');
        if (!btn) return;
        var ruleId = btn.getAttribute('data-toggle-rule');
        var nextEnabled = btn.getAttribute('data-next') === 'true';
        btn.disabled = true;
        try {{
          await apiFetch('/_toxi/rules/' + encodeURIComponent(ruleId), {{
            method: 'PATCH',
            body: JSON.stringify({{ enabled: nextEnabled }})
          }});
          await refresh();
        }} catch (err) {{
          showErr(err && err.message ? err.message : String(err));
        }} finally {{
          btn.disabled = false;
        }}
      }});

      filtersEl.addEventListener('click', function (ev) {{
        var btn = ev.target.closest('[data-flt]');
        if (!btn) return;
        activeFilter = btn.getAttribute('data-flt') || 'all';
        refresh();
      }});

      document.getElementById('poll-btn').addEventListener('click', function () {{
        polling = !polling;
        this.querySelector('.btn__in').textContent = polling ? '暂停轮询' : '恢复轮询';
        setConn(polling ? '实时在线' : '已暂停', polling ? 'ok' : 'warn');
        if (polling) refresh();
      }});

      document.getElementById('reset-btn').addEventListener('click', async function () {{
        try {{
          await apiFetch('/_toxi/reset', {{ method: 'POST' }});
          await refresh();
        }} catch (err) {{
          showErr(err && err.message ? err.message : String(err));
        }}
      }});

      document.getElementById('clear-btn').addEventListener('click', async function () {{
        try {{
          await apiFetch('/_toxi/events', {{ method: 'DELETE' }});
          await refresh();
        }} catch (err) {{
          showErr(err && err.message ? err.message : String(err));
        }}
      }});

      document.getElementById('token-save').addEventListener('click', function () {{
        setToken(tokenInput.value.trim());
        refresh();
      }});

      var themeBtn = document.getElementById('theme-btn');
      function effectiveTheme() {{
        var explicit = root.getAttribute('data-theme');
        if (explicit === 'dark' || explicit === 'light') return explicit;
        return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }}
      function syncTheme() {{
        themeBtn.querySelector('.btn__in').textContent = effectiveTheme() === 'dark' ? '浅色模式' : '深色模式';
      }}
      syncTheme();
      themeBtn.addEventListener('click', function () {{
        root.setAttribute('data-theme', effectiveTheme() === 'dark' ? 'light' : 'dark');
        syncTheme();
      }});

      if (AUTH_REQUIRED && !getToken()) {{
        authBar.classList.add('is-open');
        setConn('需控制令牌', 'warn');
      }} else {{
        refresh();
      }}
      timerId = setInterval(function () {{ if (polling) refresh(); }}, 1500);
      window.addEventListener('beforeunload', function () {{ if (timerId) clearInterval(timerId); }});
    }})();
  </script>
</body>
</html>
"""
