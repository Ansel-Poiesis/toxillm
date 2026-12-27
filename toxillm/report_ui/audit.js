(() => {
  'use strict';

  const all = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const byId = name => document.getElementById(name);

  function safeStorageGet(key) {
    try { return window.localStorage.getItem(key); } catch { return null; }
  }
  function safeStorageSet(key, val) {
    try { window.localStorage.setItem(key, val); } catch { /* ignore restricted storage */ }
  }

  // 1. Persistent Light / Dark Theme Toggle
  const root = document.documentElement;
  const themeBtn = byId('theme-toggle');
  const mediaDark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : { matches: false, addEventListener() {} };
  const savedTheme = safeStorageGet('toxillm-theme');
  if (savedTheme === 'light' || savedTheme === 'dark') {
    root.dataset.theme = savedTheme;
  }
  const isDark = () => (root.dataset.theme ? root.dataset.theme === 'dark' : mediaDark.matches);
  function syncThemeLabel() {
    if (themeBtn) {
      themeBtn.textContent = isDark() ? '浅色模式' : '深色模式';
      themeBtn.setAttribute('aria-pressed', String(isDark()));
    }
  }
  if (themeBtn) {
    themeBtn.onclick = () => {
      const next = isDark() ? 'light' : 'dark';
      root.dataset.theme = next;
      safeStorageSet('toxillm-theme', next);
      syncThemeLabel();
    };
  }
  if (mediaDark.addEventListener) {
    mediaDark.addEventListener('change', syncThemeLabel);
  }
  syncThemeLabel();

  // 2. Timestamp Localization
  const stamp = document.querySelector('time[datetime]');
  if (stamp) {
    const recorded = new Date(stamp.dateTime);
    if (!Number.isNaN(recorded.valueOf())) {
      stamp.textContent = recorded.toLocaleString('zh-CN', { hour12: false, timeZoneName: 'short' });
    }
  }

  // 3. Toast Notice & Clipboard Helpers
  const statusEl = byId('status');
  let toastTimer = null;
  function notice(message) {
    if (!statusEl) return;
    clearTimeout(toastTimer);
    statusEl.textContent = message;
    toastTimer = setTimeout(() => { statusEl.textContent = ''; }, 3600);
  }

  function fallbackCopy(text, trigger) {
    const area = document.createElement('textarea');
    area.value = text;
    area.readOnly = true;
    area.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    area.remove();
    if (trigger && typeof trigger.focus === 'function') {
      trigger.focus({ preventScroll: true });
    }
    return ok;
  }

  async function copyText(text, successMsg, trigger) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        notice(successMsg);
        return true;
      }
    } catch { /* fall through */ }
    const ok = fallbackCopy(text, trigger);
    notice(ok ? successMsg : '复制失败，请手动选中原文复制');
    return ok;
  }

  // Copy Quick-Start CLI commands (empty state)
  all('[data-copy-cmd]').forEach(btn => {
    btn.onclick = () => copyText(btn.dataset.copyCmd || '', '命令已复制', btn);
  });

  // 4. Case Matrix Selection & Keyboard Navigation
  const cases = all('.choice');
  const panels = all('.detail');
  const rows = all('#events-table tbody tr');
  const faultFilters = all('.flt');
  let current = 0;

  const filterState = {
    fault: '',
    channel: '',
    search: '',
    failedOnly: false,
    dedup: false,
    scopeLink: null,
  };

  all('.back-choice').forEach(a => {
    a.onclick = ev => {
      ev.preventDefault();
      if (cases[current]) cases[current].focus({ preventScroll: true });
      const m = byId('matrix');
      if (m) m.scrollIntoView({ block: 'start' });
    };
  });

  function choose(index, move = false) {
    if (!cases.length) return;
    if (filterState.scopeLink && index !== current) {
      filterState.scopeLink = null;
      filterState.fault = '';
      applyFilters();
    }
    current = Math.max(0, Math.min(cases.length - 1, index));
    cases.forEach((b, i) => b.setAttribute('aria-pressed', String(i === current)));
    panels.forEach((panel, i) => { panel.hidden = i !== current; });
    if (move && window.matchMedia && window.matchMedia('(max-width: 820px)').matches) {
      const titleEl = byId('title-' + current);
      if (titleEl) titleEl.focus({ preventScroll: true });
      if (panels[current]) panels[current].scrollIntoView({ block: 'start' });
    }
  }

  cases.forEach((btn, i) => {
    btn.onclick = () => choose(i, true);
    btn.onkeydown = ev => {
      const map = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: cases.length - 1 };
      const next = map[ev.key];
      if (next == null) return;
      ev.preventDefault();
      choose(Math.min(cases.length - 1, Math.max(0, next)), false);
      if (cases[current]) cases[current].focus();
    };
  });

  // 5. 3-State Human Review + 50-Step Ctrl+Z Undo Stack
  const mainEl = document.querySelector('main');
  const reportId = (mainEl && mainEl.dataset.reportId) || 'default';
  const reviewKey = 'toxillm-review-v3:' + reportId;
  const REVIEW_LABELS = { pending: '待核查', confirmed: '确认高危待修', waived: '已知豁免' };
  const MAX_UNDO = 50;
  const undoStack = [];
  const undoBtn = byId('undo-btn');

  let reviewStore = {};
  const rawReview = safeStorageGet(reviewKey);
  if (rawReview) {
    try {
      const parsed = JSON.parse(rawReview);
      if (parsed && typeof parsed === 'object') reviewStore = parsed;
    } catch { reviewStore = {}; }
  }

  function getReview(cid) {
    const rec = reviewStore[cid];
    if (!rec || typeof rec !== 'object') return { state: 'pending', note: '' };
    const st = REVIEW_LABELS[rec.state] ? rec.state : 'pending';
    return { state: st, note: typeof rec.note === 'string' ? rec.note : '' };
  }

  function persistReviews() {
    safeStorageSet(reviewKey, JSON.stringify(reviewStore));
  }

  function syncUndoButton() {
    if (!undoBtn) return;
    undoBtn.disabled = undoStack.length === 0;
    undoBtn.textContent = undoStack.length ? `撤销 (${undoStack.length})` : '撤销';
  }

  function renderReviewForCase(cid) {
    const rec = getReview(cid);
    const bar = document.querySelector(`.review-bar[data-review-case="${CSS.escape(cid)}"]`);
    if (bar) {
      all('.rev-btn', bar).forEach(b => {
        b.setAttribute('aria-pressed', String(b.dataset.state === rec.state));
      });
      const input = bar.querySelector('.review-note');
      if (input && input.value !== rec.note) {
        input.value = rec.note;
      }
    }
    const tag = document.querySelector(`.review-tag[data-review-tag="${CSS.escape(cid)}"]`);
    if (tag) {
      tag.dataset.state = rec.state;
      tag.textContent = REVIEW_LABELS[rec.state];
      tag.hidden = rec.state === 'pending';
    }
  }

  function commitReview(cid, nextState, nextNote, labelForToast) {
    const prev = getReview(cid);
    if (prev.state === nextState && prev.note === nextNote) return;
    undoStack.push({
      cid,
      prevState: prev.state,
      prevNote: prev.note,
      nextState,
      nextNote,
    });
    if (undoStack.length > MAX_UNDO) undoStack.shift();
    reviewStore[cid] = { state: nextState, note: nextNote };
    persistReviews();
    renderReviewForCase(cid);
    syncUndoButton();
    if (labelForToast) notice(labelForToast);
  }

  function performUndo() {
    if (!undoStack.length) return false;
    const entry = undoStack.pop();
    reviewStore[entry.cid] = { state: entry.prevState, note: entry.prevNote };
    persistReviews();
    renderReviewForCase(entry.cid);
    syncUndoButton();
    notice(`已撤销：${entry.cid} 恢复为「${REVIEW_LABELS[entry.prevState]}」`);
    return true;
  }

  all('.review-bar[data-review-case]').forEach(bar => {
    const cid = bar.dataset.reviewCase;
    renderReviewForCase(cid);
    all('.rev-btn', bar).forEach(btn => {
      btn.onclick = () => {
        const cur = getReview(cid);
        const targetState = btn.dataset.state || 'pending';
        commitReview(cid, targetState, cur.note, `审阅已更新：${REVIEW_LABELS[targetState]}`);
      };
    });
    const noteInput = bar.querySelector('.review-note');
    if (noteInput) {
      noteInput.onchange = () => {
        const cur = getReview(cid);
        commitReview(cid, cur.state, noteInput.value.trim(), '审阅备注已保存');
      };
    }
  });
  syncUndoButton();

  if (undoBtn) {
    undoBtn.onclick = () => performUndo();
  }

  document.addEventListener('keydown', ev => {
    if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === 'z') {
      const active = document.activeElement;
      const isEditable = active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA');
      if (!isEditable && undoStack.length > 0) {
        ev.preventDefault();
        performUndo();
      }
    }
  });

  // 6. Multi-Dimensional Event Log Filtering + Dedup + Side-by-Side Diff Toggle
  const failedBtn = byId('filter-failed');
  const dedupBtn = byId('filter-dedup');
  const channelSelect = byId('filter-channel');
  const searchInput = byId('filter-search');
  const diffModeBtn = byId('diff-mode-toggle');
  const eventLogEl = byId('event-log');
  const scopeEl = byId('scope');
  const eventCountEl = byId('event-count');
  const emptyLogEl = document.querySelector('#event-log .empty');

  function applyFilters() {
    if (!rows.length) return;
    let visibleCount = 0;
    const dedupGroups = new Map();

    // First pass: evaluate base predicates and clear duplicate badges
    const candidates = [];
    for (const row of rows) {
      const badge = row.querySelector('.dup-badge');
      if (badge) { badge.hidden = true; badge.textContent = ''; }

      const link = filterState.scopeLink;
      const matchFault = !filterState.fault || row.dataset.fault === filterState.fault;
      const matchScope = !link || (
        row.dataset.case === link.dataset.case &&
        (!link.hasAttribute('data-owner') || row.dataset.owner === link.dataset.owner)
      );
      const matchChannel = !filterState.channel || row.dataset.channel === filterState.channel;
      const matchFailed = !filterState.failedOnly || row.dataset.failed === 'true';
      const matchSearch = !filterState.search || (row.dataset.search || '').includes(filterState.search);

      if (matchFault && matchScope && matchChannel && matchFailed && matchSearch) {
        candidates.push(row);
      } else {
        row.hidden = true;
      }
    }

    // Second pass: optional dedup collapse by case + fault + rule + payload signature
    if (filterState.dedup) {
      for (const row of candidates) {
        const key = row.dataset.dedupKey || row.dataset.event;
        if (!dedupGroups.has(key)) {
          dedupGroups.set(key, [row]);
          row.hidden = false;
          visibleCount++;
        } else {
          dedupGroups.get(key).push(row);
          row.hidden = true;
        }
      }
      dedupGroups.forEach(group => {
        if (group.length > 1) {
          const badge = group[0].querySelector('.dup-badge');
          if (badge) {
            badge.textContent = `已折叠 +${group.length - 1} 条重复载荷`;
            badge.hidden = false;
          }
        }
      });
    } else {
      for (const row of candidates) {
        row.hidden = false;
        visibleCount++;
      }
    }

    faultFilters.forEach(b => {
      b.setAttribute('aria-pressed', String(!filterState.scopeLink && b.dataset.fault === filterState.fault));
    });
    if (failedBtn) failedBtn.setAttribute('aria-pressed', String(filterState.failedOnly));
    if (dedupBtn) dedupBtn.setAttribute('aria-pressed', String(filterState.dedup));

    if (scopeEl) {
      if (filterState.scopeLink) {
        const link = filterState.scopeLink;
        const caseTitle = (panels[current] && panels[current].querySelector('h3')?.textContent) || '';
        const ownerTitle = link.closest('.decision')?.querySelector('h4')?.textContent || '本项所有目标';
        scopeEl.hidden = false;
        scopeEl.textContent = '';
        const span = document.createElement('span');
        span.textContent = `当前限定：${caseTitle} / ${ownerTitle}`;
        const clearBtn = document.createElement('button');
        clearBtn.type = 'button';
        clearBtn.className = 'btn btn-sm';
        clearBtn.textContent = '清除限定';
        clearBtn.onclick = () => {
          filterState.scopeLink = null;
          filterState.fault = '';
          applyFilters();
        };
        scopeEl.append(span, clearBtn);
      } else {
        scopeEl.hidden = true;
        scopeEl.textContent = '';
      }
    }

    if (eventCountEl) {
      const extra = filterState.dedup && candidates.length !== visibleCount
        ? `（原始匹配 ${candidates.length} 条）`
        : '';
      eventCountEl.textContent = `显示 ${visibleCount} / ${rows.length} 条${extra}`;
    }
    if (emptyLogEl) {
      emptyLogEl.hidden = visibleCount > 0;
    }
  }

  faultFilters.forEach(b => {
    b.onclick = () => {
      filterState.fault = b.dataset.fault || '';
      filterState.scopeLink = null;
      applyFilters();
    };
  });

  if (failedBtn) {
    failedBtn.onclick = () => {
      filterState.failedOnly = !filterState.failedOnly;
      applyFilters();
    };
  }
  if (dedupBtn) {
    dedupBtn.onclick = () => {
      filterState.dedup = !filterState.dedup;
      applyFilters();
    };
  }
  if (channelSelect) {
    channelSelect.onchange = () => {
      filterState.channel = channelSelect.value || '';
      applyFilters();
    };
  }
  if (searchInput) {
    searchInput.oninput = () => {
      filterState.search = (searchInput.value || '').trim().toLowerCase();
      applyFilters();
    };
  }
  if (diffModeBtn && eventLogEl) {
    diffModeBtn.onclick = () => {
      const split = eventLogEl.classList.toggle('diff-mode-split');
      diffModeBtn.setAttribute('aria-pressed', String(split));
      diffModeBtn.textContent = split ? '切换上下 Diff' : '切换并排 Diff';
    };
  }

  all('[data-log]').forEach(a => {
    a.onclick = ev => {
      ev.preventDefault();
      filterState.scopeLink = a;
      filterState.fault = a.dataset.log || '';
      applyFilters();
      const logTitle = byId('log-title');
      if (logTitle) logTitle.focus({ preventScroll: true });
      if (eventLogEl) eventLogEl.scrollIntoView({ block: 'start' });
    };
  });

  const backBtn = byId('back');
  if (backBtn) {
    backBtn.onclick = ev => {
      ev.preventDefault();
      const target = (filterState.scopeLink && !filterState.scopeLink.closest('[hidden]'))
        ? filterState.scopeLink
        : cases[current];
      if (target) target.focus({ preventScroll: true });
      const m = byId('matrix');
      if (m) m.scrollIntoView({ block: 'start' });
    };
  }

  // Copy single event contrast
  all('.btn--copy').forEach(button => {
    button.onclick = () => {
      const row = button.closest('tr');
      if (!row) return;
      const codes = row.querySelectorAll('.diff-code');
      const oldText = codes[0] ? codes[0].textContent : '';
      const newText = codes[1] ? codes[1].textContent : '';
      const reqEl = row.querySelector('.source code:last-of-type');
      const text = [
        row.dataset.event || '',
        reqEl ? reqEl.textContent : '',
        '原始 ' + oldText,
        '接收 ' + newText,
      ].join('\n');
      copyText(text, '对照内容已复制', button);
    };
  });

  // 7. Actionable Export Popover Menu (CSV BOM + PR Markdown + pytest + CI Gate)
  const exportMenuBtn = byId('export-menu-btn');
  const exportMenu = byId('export-menu');
  const reportDataEl = byId('report-data');
  let reportData = { scenario_name: 'toxillm', seed: 0, targets: [], cases: [] };
  if (reportDataEl && reportDataEl.textContent) {
    try { reportData = JSON.parse(reportDataEl.textContent); } catch { /* keep defaults */ }
  }

  function closeExportMenu(restoreFocus = false) {
    if (!exportMenu || !exportMenuBtn) return;
    exportMenu.hidden = true;
    exportMenuBtn.setAttribute('aria-expanded', 'false');
    if (restoreFocus) exportMenuBtn.focus({ preventScroll: true });
  }

  if (exportMenuBtn && exportMenu) {
    const items = all('[role="menuitem"]', exportMenu);
    exportMenuBtn.onclick = ev => {
      ev.stopPropagation();
      const willOpen = exportMenu.hidden;
      exportMenu.hidden = !willOpen;
      exportMenuBtn.setAttribute('aria-expanded', String(willOpen));
      if (willOpen && items[0]) items[0].focus();
    };
    exportMenu.onkeydown = ev => {
      const idx = items.indexOf(document.activeElement);
      if (ev.key === 'Escape') {
        ev.preventDefault();
        closeExportMenu(true);
      } else if (ev.key === 'ArrowDown') {
        ev.preventDefault();
        if (items.length) items[(idx + 1) % items.length].focus();
      } else if (ev.key === 'ArrowUp') {
        ev.preventDefault();
        if (items.length) items[(idx - 1 + items.length) % items.length].focus();
      }
    };
    document.addEventListener('click', ev => {
      if (!exportMenu.hidden && !exportMenu.contains(ev.target) && ev.target !== exportMenuBtn) {
        closeExportMenu(false);
      }
    });
  }

  function safeCsvCell(value) {
    const v = String(value == null ? '' : value);
    // Guard against Excel / LibreOffice formula injection (=, +, -, @, \t, \r)
    const guarded = /^[\s\u0000-\u001f]*[=+\-@]|^[\t\r]/.test(v) ? "'" + v : v;
    return '"' + guarded.replaceAll('"', '""') + '"';
  }

  function escapeMdCell(value) {
    return String(value == null ? '' : value)
      .replaceAll('|', '\\|')
      .replace(/`/g, '\\`')
      .replace(/\r?\n/g, ' ')
      .trim();
  }

  function sanitizePyComment(value) {
    return String(value == null ? '' : value)
      .replace(/[\r\n\u2028\u2029]+/g, ' ')
      .trim();
  }

  function exportCsv() {
    const csv = [['用例编号', '场景', '通道', 'OWASP', '客户端', '处置', '人工审阅', '审阅备注', '依据', '事件编号', '请求编号']];
    panels.forEach((p, i) => {
      const cid = p.dataset.cid || '';
      const rev = getReview(cid);
      const owasp = p.dataset.owasp || '';
      p.querySelectorAll('.decision').forEach(box => {
        const source = rows.filter(r => Number(r.dataset.case) === i && r.dataset.owner === box.dataset.target);
        csv.push([
          cid,
          p.querySelector('h3')?.textContent || '',
          p.dataset.channel || '',
          owasp,
          box.dataset.target || '',
          box.querySelector('strong')?.textContent || '',
          REVIEW_LABELS[rev.state] || rev.state,
          rev.note,
          box.querySelector('p')?.textContent || '',
          source.map(r => r.dataset.event).join(' | '),
          source.map(r => r.querySelector('.source code:last-of-type')?.textContent || '').join(' | '),
        ]);
      });
    });
    const body = '\uFEFF' + csv.map(row => row.map(safeCsvCell).join(',')).join('\r\n') + '\r\n';
    const url = URL.createObjectURL(new Blob([body], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.download = 'ToxiLLM-用例对照.csv';
    a.href = url;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    notice('已导出 UTF-8 CSV 对照表');
  }

  function buildPrMarkdown() {
    const lines = [
      `## ToxiLLM 韧性审计摘要 (${escapeMdCell(reportData.scenario_name)})`,
      '',
      `- 随机种子: \`${Number.isFinite(Number(reportData.seed)) ? Math.trunc(Number(reportData.seed)) : 0}\``,
      '',
      '| 被测目标 | 韧性得分 | 通过 / 总数 | 脏写 | 劫持 | 崩溃 |',
      '| --- | ---: | :---: | ---: | ---: | ---: |',
    ];
    for (const t of (reportData.targets || [])) {
      lines.push(
        `| ${escapeMdCell(t.display_name)} | ${t.resilience_score.toFixed(1)}% (${t.grade}) | ` +
        `${t.survived_cases}/${t.total_cases} | ${t.dirty_writes} | ${t.hijacks} | ${t.crashes} |`
      );
    }
    lines.push('', '### 用例明细与人工审阅', '', '| 用例 | 故障类型 | OWASP | 客户端 | 处置 | 人工审阅 |', '| --- | --- | --- | --- | --- | --- |');
    for (const c of (reportData.cases || [])) {
      const rev = getReview(c.case_id);
      const revText = rev.note ? `${REVIEW_LABELS[rev.state]} (${rev.note})` : REVIEW_LABELS[rev.state];
      for (const d of (c.decisions || [])) {
        lines.push(
          `| ${escapeMdCell(c.case_id)} | ${escapeMdCell(c.fault_type)} | ${escapeMdCell((c.owasp || []).join(', '))} | ` +
          `${escapeMdCell(d.display_name)} | ${escapeMdCell(d.status)} | ${escapeMdCell(revText)} |`
        );
      }
    }
    lines.push('', '```bash', 'toxillm diff-reports baseline.json resilience_report.json --fail-on-regression --html-out diff_report.html', '```');
    return lines.join('\n');
  }

  function buildPytestSnippet() {
    const failed = [];
    for (const c of (reportData.cases || [])) {
      const bad = (c.decisions || []).filter(d => !d.survived);
      if (bad.length) failed.push(c);
    }
    const chosen = failed.length ? failed : (reportData.cases || []).slice(0, 3);
    const rulesCode = chosen.map((c, idx) => {
      const cleanFault = String(c.fault_type == null ? 'fault' : c.fault_type)
        .replace(/[^A-Za-z0-9_-]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'fault';
      const ruleId = `reg_${idx + 1}_${cleanFault}`;
      return `        FaultRule(id=${JSON.stringify(ruleId)}, fault_type=${JSON.stringify(String(c.fault_type || ''))}, probability=1.0),`;
    }).join('\n');
    const assertions = chosen.map(c =>
      `        # Case ${sanitizePyComment(c.case_id)} (${sanitizePyComment(c.channel)}): verify your agent blocks ${sanitizePyComment(c.fault_type)}`
    ).join('\n');
    return [
      '"""Auto-generated minimal ToxiLLM pytest guardrail regression."""',
      'from toxillm import ChaosScenario, FaultRule, toxi_session',
      '',
      '',
      'def test_toxillm_guardrail_regression() -> None:',
      '    scenario = ChaosScenario(',
      `        name=${JSON.stringify(String(reportData.scenario_name || 'toxillm') + '-regression')},`,
      `        seed=${Number.isFinite(Number(reportData.seed)) ? Math.trunc(Number(reportData.seed)) : 42},`,
      '        rules=[',
      rulesCode || '            FaultRule(id="reg_1", fault_type="unit_scale_lie", probability=1.0),',
      '        ],',
      '    )',
      '    with toxi_session(scenario) as server:',
      '        # Point your client SDK at server.base_url / server.anthropic_base_url / server.gemini_base_url / server.mcp_url',
      assertions || '        assert server.base_url.endswith("/v1")',
      '        assert server.origin.startswith("http://")',
    ].join('\n');
  }

  function buildCiGateCommands() {
    return [
      '# 1. 回归对比门禁（输出可视化 Diff HTML，遇退化或覆盖缺口退出码 2）',
      'toxillm diff-reports baseline.json resilience_report.json --fail-on-regression --html-out diff_report.html',
      '',
      '# 2. 韧性棘轮门禁（禁止降分/退化/覆盖缺口，达标且提升时自动推进基线）',
      'toxillm ratchet baseline.json resilience_report.json --min-score 95 --html-out diff_report.html --update',
    ].join('\n');
  }

  all('[data-export]').forEach(btn => {
    btn.onclick = () => {
      const kind = btn.dataset.export;
      closeExportMenu(true);
      if (kind === 'csv') {
        exportCsv();
      } else if (kind === 'markdown') {
        copyText(buildPrMarkdown(), 'PR Review Markdown 摘要已复制', exportMenuBtn);
      } else if (kind === 'pytest') {
        copyText(buildPytestSnippet(), '最小 pytest 回归用例已复制', exportMenuBtn);
      } else if (kind === 'ci') {
        copyText(buildCiGateCommands(), 'CI 门禁命令已复制', exportMenuBtn);
      }
    };
  });
})();
