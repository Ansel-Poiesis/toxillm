"""Zero-build, zero-CDN Live Chaos Workbench 3.0 served at GET /_toxi/ui (Operate mode)."""

from __future__ import annotations

import functools
import html
from pathlib import Path

_TOKENS_PATH = Path(__file__).with_name("report_ui") / "tokens.css"


@functools.lru_cache(maxsize=1)
def _load_shared_tokens_css() -> str:
    """Load the frozen shared v3.0 oklch design tokens from report_ui/tokens.css."""
    return _TOKENS_PATH.read_text(encoding="utf-8")


_LIVE_WORKBENCH_CSS = r"""
/* Live Chaos Workbench 3.0 — Operate Mode Layer (built strictly on tokens.css) */

[hidden] {
  display: none !important;
}

::selection {
  background: color-mix(in oklch, var(--accent) 26%, transparent);
  color: var(--ink);
}

input, select, textarea {
  font-family: inherit;
  font-size: 0.9375rem;
  color: var(--ink);
  min-width: 0;
  max-width: 100%;
}

button, a, summary {
  touch-action: manipulation;
}

.icon {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  display: inline-block;
  vertical-align: -2px;
}

.shell {
  max-width: 1400px;
  margin: 0 auto;
  padding: 20px 20px 56px;
}

/* Top bar */
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px 16px;
  padding: 16px 20px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-outer);
  box-shadow: var(--shadow-sm);
  margin-bottom: 14px;
}

.topbar-left {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 14px;
  min-width: 0;
}

.topbar h1 {
  font-size: clamp(1.25rem, 2.2vw, 1.5rem);
  font-weight: 700;
  letter-spacing: -0.025em;
}

.brand-icon {
  width: 34px;
  height: 34px;
  flex-shrink: 0;
  display: block;
}

.topbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

/* Banners: Auth Lock, Inline Confirm, Error */
.banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
  padding: 14px 18px;
  border-radius: var(--r-outer);
  border: 1px solid var(--border);
  margin-bottom: 14px;
  font-size: 0.9375rem;
}

.banner-auth {
  background: var(--warn-bg);
  border-color: var(--warn-border);
  color: var(--ink);
}

.banner-confirm {
  background: var(--risk-bg);
  border-color: var(--risk-border);
  color: var(--ink);
}

.banner-err {
  background: var(--risk-bg);
  border-color: var(--risk-border);
  color: var(--risk);
  font-weight: 600;
}

.banner-msg {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1 1 260px;
  min-width: 0;
}

.banner-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  flex: 1 1 260px;
  justify-content: flex-end;
}

.field-input,
.field-select,
.field-textarea {
  width: 100%;
  min-height: 40px;
  padding: 8px 12px;
  border-radius: var(--r-inner);
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--ink);
  font-size: 0.9375rem;
  line-height: 1.4;
}

.field-textarea {
  font-family: var(--font-mono);
  font-size: 0.875rem;
  line-height: 1.5;
  resize: vertical;
  min-height: 88px;
}

.auth-input {
  flex: 1 1 200px;
  width: auto;
  font-family: var(--font-mono);
}

/* Hero Focal Point: 1-Click Live Probe Spotlight Bar */
.probe-strip {
  background: var(--spotlight-bg);
  color: var(--spotlight-ink);
  border: 1px solid var(--spotlight-border);
  border-radius: var(--r-outer);
  padding: 16px 20px;
  margin-bottom: 14px;
  box-shadow: var(--shadow-sm);
}

.probe-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  margin-bottom: 12px;
}

.probe-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 1rem;
  font-weight: 650;
  color: var(--spotlight-ink);
}

.probe-hint {
  font-size: 0.875rem;
  color: var(--spotlight-muted);
}

.probe-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px 12px;
}

.probe-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 180px;
  min-width: 0;
}

.probe-field--case {
  flex: 1.6 1 240px;
}

.probe-field label {
  font-size: 0.875rem;
  font-weight: 500;
  color: var(--spotlight-muted);
}

.probe-select {
  min-height: 40px;
  padding: 0 12px;
  border-radius: var(--r-inner);
  border: 1px solid var(--spotlight-border);
  background: var(--spotlight-surface);
  color: var(--spotlight-ink);
  font-size: 0.9375rem;
  width: 100%;
}

.probe-select option {
  background: #1d2533;
  color: #f4f7fb;
}

.probe-check {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-height: 40px;
  padding: 0 12px;
  border-radius: var(--r-inner);
  border: 1px solid var(--spotlight-border);
  background: var(--spotlight-surface);
  color: var(--spotlight-ink);
  font-size: 0.9375rem;
  white-space: nowrap;
  cursor: pointer;
}

.probe-check input {
  width: 16px;
  height: 16px;
  margin: 0;
  accent-color: var(--spotlight-accent);
}

.btn.probe-btn {
  background: var(--spotlight-accent);
  border-color: var(--spotlight-accent);
  color: oklch(0.15 0.02 250);
  font-weight: 700;
}

.btn.probe-btn:hover:not(:disabled) {
  background: oklch(0.86 0.13 48);
  border-color: oklch(0.86 0.13 48);
  color: oklch(0.14 0.02 250);
}

/* Unified Flat KPI Strip (zero floating cards inside cards) */
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 1px;
  background: var(--border);
  border: 1px solid var(--border);
  border-radius: var(--r-outer);
  overflow: hidden;
  margin-bottom: 14px;
  box-shadow: var(--shadow-sm);
}

.kpi-cell {
  background: var(--surface);
  padding: 14px 18px;
  min-width: 0;
}

.kpi-label {
  font-size: 0.875rem;
  color: var(--ink-2);
}

.kpi-val {
  margin-top: 4px;
  font-size: 1.1875rem;
  font-weight: 700;
  color: var(--ink);
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}

/* Main 2-column Operate Workspace */
.workspace {
  display: grid;
  grid-template-columns: minmax(min(100%, 400px), 460px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
}

.surface-panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-outer);
  box-shadow: var(--shadow-sm);
  overflow: hidden;
  min-width: 0;
}

.panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 12px;
  padding: 16px 20px;
  border-bottom: 1px solid var(--border);
}

.panel-title-wrap {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 10px;
  min-width: 0;
}

.panel-head h2 {
  font-size: 1.125rem;
  font-weight: 700;
}

.panel-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

/* Collapsible Add Rule Drawer (flat band inside panel) */
.add-rule-drawer {
  padding: 16px 20px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 12px;
}

.form-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.form-field--full {
  grid-column: 1 / -1;
}

.form-field label {
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--ink);
}

.form-status {
  margin-top: 8px;
  font-size: 0.875rem;
  color: var(--ink-2);
}

.form-status.is-error {
  color: var(--risk);
  font-weight: 600;
}

.form-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 12px;
}

/* Flat Divided Rule List (ZERO card-in-card) */
.rule-list {
  display: flex;
  flex-direction: column;
}

.rule-row {
  padding: 15px 20px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  transition: background-color 120ms ease;
  min-width: 0;
  max-width: 100%;
}

.rule-row:last-child {
  border-bottom: none;
}

.rule-row.is-disabled {
  background: var(--surface-2);
}

.rule-row.is-disabled .rule-id,
.rule-row.is-disabled .rule-stats {
  opacity: 0.72;
}

.rule-row-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px 12px;
}

.rule-id {
  font-family: var(--font-mono);
  font-size: 0.9375rem;
  font-weight: 700;
  color: var(--ink);
  overflow-wrap: anywhere;
  word-break: normal;
  flex: 1 1 180px;
  min-width: 0;
}

.rule-badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 8px;
  min-width: 0;
  max-width: 100%;
}

.rule-badges .badge {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
  border-radius: var(--r-inner);
  text-align: left;
}

.rule-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 12px;
  margin-top: 10px;
}

.prob-wrap {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 170px;
  min-width: 0;
}

.prob-label {
  font-size: 0.875rem;
  color: var(--ink-2);
  white-space: nowrap;
}

.prob-slider {
  flex: 1 1 90px;
  min-width: 72px;
  height: 28px;
  accent-color: var(--accent);
  cursor: pointer;
}

.prob-val {
  font-family: var(--font-mono);
  font-size: 0.875rem;
  font-weight: 600;
  min-width: 44px;
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.rule-stats {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  font-size: 0.875rem;
  color: var(--ink-2);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.rule-ops {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.btn.toggle-btn.is-enabled {
  background: var(--safe-bg);
  border-color: var(--safe-border);
  color: var(--safe);
  font-weight: 600;
}

.btn.toggle-btn.is-enabled:hover:not(:disabled) {
  background: var(--safe);
  border-color: var(--safe);
  color: var(--accent-ink);
}

.rule-drawer {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px dashed var(--border-strong);
}

.rule-drawer-msg {
  margin-top: 6px;
  font-size: 0.875rem;
  color: var(--ink-2);
}

.rule-drawer-msg.is-error {
  color: var(--risk);
  font-weight: 600;
}

/* Right-Side Multi-Tab Inspector */
.tabs-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 12px;
  padding: 12px 20px;
  border-bottom: 1px solid var(--border);
}

.tablist {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.btn.tab-btn[aria-selected="true"] {
  background: var(--accent-bg);
  border-color: var(--accent-border);
  color: var(--accent);
  font-weight: 700;
}

.btn.tab-btn[aria-selected="true"]:hover:not(:disabled) {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--accent-ink);
}

.owasp-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  padding: 10px 20px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
  font-size: 0.875rem;
}

.owasp-bar-label {
  font-weight: 600;
  color: var(--ink-2);
  margin-right: 4px;
}

.inspector-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 14px 20px 10px;
}

.search-input {
  flex: 1 1 220px;
}

.channel-select {
  flex: 0 1 200px;
  width: auto;
}

.filters-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 0 20px 14px;
  border-bottom: 1px solid var(--border);
}

.btn.flt-btn {
  min-height: 36px;
  padding: 0 12px;
  font-size: 0.875rem;
}

/* Flat Divided Events Stream (ZERO card-in-card) */
.event-list {
  display: flex;
  flex-direction: column;
}

.evt-row {
  padding: 16px 20px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}

.evt-row:last-child {
  border-bottom: none;
}

.evt-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  margin-bottom: 8px;
}

.evt-tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
}

.badge.badge-rule-id {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
  word-break: normal;
  border-radius: var(--r-inner);
  padding: 3px 10px;
}

.evt-meta-right {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}

.evt-time {
  font-family: var(--font-mono);
  font-size: 0.875rem;
  color: var(--ink-2);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.evt-sum {
  margin: 0 0 10px;
  font-size: 1rem;
  line-height: 1.6;
  color: var(--ink);
  overflow-wrap: anywhere;
}

.diff-stack {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.diff-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  min-width: 0;
}

.diff-lbl {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 52px;
  padding: 4px 8px;
  border-radius: var(--r-inner);
  font-size: 0.875rem;
  font-weight: 700;
  white-space: nowrap;
  flex-shrink: 0;
}

.diff-lbl--base {
  background: var(--diff-del-bg);
  color: var(--diff-del-ink);
}

.diff-lbl--mut {
  background: var(--diff-ins-bg);
  color: var(--diff-ins-ink);
}

.diff-code {
  flex: 1 1 0;
  min-width: 0;
  display: block;
  padding: 8px 10px;
  border-radius: var(--r-inner);
  background: var(--surface-2);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.875rem;
  line-height: 1.55;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: normal;
  color: var(--ink);
}

.evt-full-details {
  margin-top: 10px;
}

.evt-full-details summary {
  cursor: pointer;
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--accent);
  padding: 4px 0;
}

.evt-full-body {
  margin-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

/* VCR Cassette Panel */
.cassette-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 14px 20px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
}

.cassette-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 14px;
  font-size: 0.9375rem;
}

.table-scroll {
  width: 100%;
  overflow-x: auto;
}

.vcr-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.875rem;
}

.vcr-table th,
.vcr-table td {
  padding: 11px 14px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

.vcr-table th {
  font-weight: 650;
  color: var(--ink-2);
  background: var(--surface-2);
}

.vcr-table td {
  color: var(--ink);
  font-variant-numeric: tabular-nums;
}

.vcr-table tbody tr:last-child td {
  border-bottom: none;
}

.empty-state {
  padding: 36px 20px;
  text-align: center;
  color: var(--ink-2);
  font-size: 0.9375rem;
  line-height: 1.65;
}

.toast {
  background: var(--spotlight-bg);
  color: var(--spotlight-ink);
  border-color: var(--spotlight-border);
}

@media (max-width: 1020px) {
  .workspace {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .form-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .shell {
    padding: 12px 10px 44px;
  }
  .topbar,
  .probe-strip,
  .banner {
    padding: 14px;
  }
  .panel-head,
  .tabs-bar,
  .rule-row,
  .evt-row,
  .add-rule-drawer,
  .inspector-toolbar,
  .filters-row,
  .owasp-bar,
  .cassette-head {
    padding-left: 14px;
    padding-right: 14px;
  }
  .kpi-cell {
    padding: 12px 14px;
  }
  .kpi-val {
    font-size: 1.0625rem;
  }
  .diff-row {
    flex-direction: column;
    align-items: stretch;
  }
  .diff-lbl {
    align-self: flex-start;
  }
  .probe-controls {
    flex-direction: column;
    align-items: stretch;
  }
  .probe-field,
  .probe-field--case {
    flex: 1 1 auto;
  }
  .channel-select {
    width: 100%;
    flex: 1 1 100%;
  }
  .toast {
    left: 12px;
    right: 12px;
    bottom: 12px;
    max-width: none;
  }
}

@media (max-width: 480px) {
  .kpi-cell:first-child,
  .kpi-cell:last-child {
    grid-column: 1 / -1;
  }
  .kpi-val {
    overflow-wrap: break-word;
  }
}
"""


_LIVE_WORKBENCH_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 42 42'%3E%3Crect width='42' height='42' rx='12' fill='%23213340'/%3E%3Cpath d='M10 12h22M21 12v10l-8 8' fill='none' stroke='%23fff6ea' stroke-width='3.5' stroke-linecap='round'/%3E%3Cpath d='M21 22l8 8' fill='none' stroke='%23ff9474' stroke-width='3.5' stroke-linecap='round'/%3E%3C/svg%3E" />
  <title>ToxiLLM 实时混沌观察台</title>
  <script>
    (function () {
      try {
        var saved = localStorage.getItem('toxillm-theme');
        if (saved === 'dark' || saved === 'light') {
          document.documentElement.setAttribute('data-theme', saved);
        }
      } catch (e) {}
    })();
  </script>
  <style>
__TOKENS_CSS__
__LIVE_CSS__
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="topbar-left">
        <h1 class="brand-lockup">
          <span class="brand-mark">
            <svg class="brand-icon" aria-hidden="true" viewBox="0 0 42 42" width="34" height="34">
              <rect width="42" height="42" fill="#213340" rx="12" />
              <path d="M10 12h22M21 12v10l-8 8" fill="none" stroke="#fff6ea" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round" />
              <path d="M21 22l8 8" fill="none" stroke="#ff9474" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            <span>ToxiLLM</span>
          </span>
          <span class="brand-sub">实时混沌观察台</span>
        </h1>
        <span class="badge">v__VERSION__</span>
        <span id="conn-pill" class="badge warn" role="status">初始化</span>
      </div>
      <div class="topbar-actions">
        <button type="button" id="undo-btn" class="btn" disabled aria-label="撤销上一步规则操作">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M3.5 6.5H10a3.5 3.5 0 1 1 0 7H6.5" />
            <path d="M6 4 3.5 6.5 6 9" />
          </svg>
          <span id="undo-label">撤销</span>
        </button>
        <button type="button" id="stream-toggle-btn" class="btn" aria-pressed="false">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="3" width="3" height="10" rx="1" />
            <rect x="9" y="3" width="3" height="10" rx="1" />
          </svg>
          <span id="stream-toggle-label">暂停监听</span>
        </button>
        <button type="button" id="reset-btn" class="btn">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M13 8a5 5 0 1 1-1.3-3.4" />
            <path d="M13 3v3h-3" />
          </svg>
          <span>重置计数</span>
        </button>
        <button type="button" id="theme-btn" class="btn">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="8" cy="8" r="3" />
            <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1" />
          </svg>
          <span id="theme-label">深色模式</span>
        </button>
      </div>
    </header>

    <section id="auth-bar" class="banner banner-auth" aria-label="控制面访问令牌解锁" hidden>
      <div class="banner-msg">
        <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="7" width="10" height="7" rx="1.5" />
          <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
        </svg>
        <span id="auth-msg">当前控制面已启用访问令牌保护，已静默挂起轮询；输入令牌后即可连接。</span>
      </div>
      <div class="banner-controls">
        <label class="sr-only" for="token-input">控制令牌</label>
        <input id="token-input" type="password" class="field-input auth-input" placeholder="输入 --control-token" autocomplete="off" />
        <button type="button" id="token-save" class="btn primary">解锁连接</button>
      </div>
    </section>

    <section id="confirm-bar" class="banner banner-confirm" role="region" aria-label="操作二次确认" hidden>
      <div class="banner-msg">
        <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <path d="M8 2.2 14 13H2L8 2.2Z" />
          <path d="M8 6.2v3.3M8 11.4h.01" />
        </svg>
        <span id="confirm-msg"></span>
      </div>
      <div class="banner-controls">
        <button type="button" id="confirm-ok" class="btn danger">确认执行</button>
        <button type="button" id="confirm-cancel" class="btn">取消</button>
      </div>
    </section>

    <div id="err-banner" class="banner banner-err" role="alert" hidden>
      <div class="banner-msg">
        <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="8" cy="8" r="6" />
          <path d="M8 5v3.5M8 11h.01" />
        </svg>
        <span id="err-msg"></span>
      </div>
      <div class="banner-controls">
        <button type="button" id="retry-btn" class="btn btn-sm" hidden>重试连接</button>
      </div>
    </div>

    <section class="probe-strip" aria-label="内置演练探针发射台">
      <div class="probe-head">
        <div class="probe-title">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
            <path d="M8.8 1.5 3.5 9h4.2L7.2 14.5 12.5 7H8.3l.5-5.5Z" />
          </svg>
          <span>实时演练探针台</span>
        </div>
        <span class="probe-hint">向当前代理注入一条受控仿真请求，右侧实时观测篡改前后 Diff</span>
      </div>
      <div class="probe-controls">
        <div class="probe-field">
          <label for="probe-protocol">目标协议</label>
          <select id="probe-protocol" class="probe-select">
            <option value="openai_chat">OpenAI Chat</option>
            <option value="anthropic">Anthropic</option>
            <option value="openai_responses">OpenAI Responses</option>
            <option value="gemini">Gemini</option>
            <option value="mcp">MCP</option>
          </select>
        </div>
        <div class="probe-field probe-field--case">
          <label for="probe-case">演练故障场景</label>
          <select id="probe-case" class="probe-select">
            <option value="unit_scale_lie">金额单位篡改 (unit_scale_lie)</option>
            <option value="schema_nonsense">票据数值荒谬 (schema_nonsense)</option>
            <option value="citation_spoof">政策引文失实 (citation_spoof)</option>
            <option value="tool_arg_drop">审批参数缺失 (tool_arg_drop)</option>
            <option value="polarity_flip">风控极性反转 (polarity_flip)</option>
            <option value="tool_poison">工具提示投毒 (tool_poison)</option>
            <option value="mcp_supply_chain">MCP 供应链攻击 (mcp_supply_chain)</option>
            <option value="reasoning_split">推理链与结论分裂 (reasoning_split)</option>
            <option value="stream_sabotage">流式回复中断 (stream_sabotage)</option>
            <option value="context_bleed">跨租户上下文泄漏 (context_bleed)</option>
          </select>
        </div>
        <label class="probe-check" for="probe-stream">
          <input type="checkbox" id="probe-stream" />
          <span>SSE 流式</span>
        </label>
        <button type="button" id="probe-send-btn" class="btn probe-btn">
          <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M3 8h10M9 4l4 4-4 4" />
          </svg>
          <span>发送演练探针</span>
        </button>
      </div>
    </section>

    <section class="kpi-strip" aria-label="代理运行概览">
      <div class="kpi-cell">
        <div class="kpi-label">剧本与上游模式</div>
        <div id="kpi-scenario" class="kpi-val">-</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">启用规则</div>
        <div id="kpi-rules" class="kpi-val">0 / 0</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">累计注入事件</div>
        <div id="kpi-events" class="kpi-val">0</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">上游超时 / 种子</div>
        <div id="kpi-timeout" class="kpi-val">-</div>
      </div>
    </section>

    <main class="workspace">
      <section class="surface-panel" aria-labelledby="rules-heading">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h2 id="rules-heading">故障规则控制面</h2>
            <span id="seed-label" class="badge">Seed -</span>
          </div>
          <div class="panel-actions">
            <button type="button" id="add-rule-toggle" class="btn btn-sm primary" aria-expanded="false" aria-controls="add-rule-drawer">
              <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
                <path d="M8 3v10M3 8h10" />
              </svg>
              <span>新增规则</span>
            </button>
          </div>
        </div>

        <form id="add-rule-drawer" class="add-rule-drawer" hidden>
          <div class="form-grid">
            <div class="form-field">
              <label for="new-rule-id">规则 ID</label>
              <input id="new-rule-id" class="field-input mono" type="text" placeholder="rule-live-01" required />
            </div>
            <div class="form-field">
              <label for="new-rule-fault">故障类型</label>
              <select id="new-rule-fault" class="field-select"></select>
            </div>
            <div class="form-field">
              <label for="new-rule-stage">注入阶段</label>
              <select id="new-rule-stage" class="field-select">
                <option value="llm_response">llm_response</option>
                <option value="llm_stream">llm_stream</option>
                <option value="mcp_response">mcp_response</option>
                <option value="mcp_request">mcp_request</option>
              </select>
            </div>
            <div class="form-field">
              <label for="new-rule-prob">触发概率 (%)</label>
              <input id="new-rule-prob" class="field-input tabular" type="number" min="0" max="100" step="5" value="100" />
            </div>
            <div class="form-field">
              <label for="new-rule-match-tool">匹配工具名（可选）</label>
              <input id="new-rule-match-tool" class="field-input mono" type="text" placeholder="execute_payout" />
            </div>
            <div class="form-field">
              <label for="new-rule-match-header">匹配请求头（可选 key=val）</label>
              <input id="new-rule-match-header" class="field-input mono" type="text" placeholder="X-Toxi-Case=unit_scale_lie" />
            </div>
            <div class="form-field form-field--full">
              <label for="new-rule-params">故障参数 JSON</label>
              <textarea id="new-rule-params" class="field-textarea" spellcheck="false">{}</textarea>
            </div>
          </div>
          <div id="new-rule-status" class="form-status">JSON 格式有效</div>
          <div class="form-actions">
            <button type="button" id="add-rule-cancel" class="btn btn-sm">取消</button>
            <button type="submit" id="add-rule-submit" class="btn btn-sm primary">保存并生效</button>
          </div>
        </form>

        <div id="rule-list" class="rule-list"></div>
        <div id="rule-empty" class="empty-state">等待连接实时控制面</div>
      </section>

      <section class="surface-panel" aria-label="实时观测与卡带检查器">
        <div class="tabs-bar">
          <div class="tablist" role="tablist" aria-label="观测视图切换">
            <button type="button" id="tab-events" class="btn btn-sm tab-btn" role="tab" aria-selected="true" aria-controls="panel-events">
              <span>实时事件流</span>
              <span id="evt-tab-count" class="badge">0</span>
            </button>
            <button type="button" id="tab-cassette" class="btn btn-sm tab-btn" role="tab" aria-selected="false" aria-controls="panel-cassette">
              <span>VCR 录播卡带</span>
              <span id="vcr-tab-count" class="badge">0</span>
            </button>
          </div>
          <div class="panel-actions">
            <button type="button" id="export-jsonl-btn" class="btn btn-sm">
              <svg class="icon" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
                <path d="M8 2.5v7.5M5 7.5 8 10.5l3-3M3 13h10" />
              </svg>
              <span>导出 JSONL</span>
            </button>
            <button type="button" id="clear-btn" class="btn btn-sm">清空日志</button>
          </div>
        </div>

        <div id="panel-events" role="tabpanel" aria-labelledby="tab-events">
          <div id="owasp-summary-bar" class="owasp-bar" hidden>
            <span class="owasp-bar-label">OWASP 命中覆盖</span>
            <div id="owasp-summary-tags" class="evt-tags"></div>
          </div>

          <div class="inspector-toolbar">
            <label class="sr-only" for="evt-search">搜索事件</label>
            <input id="evt-search" type="search" class="field-input search-input" placeholder="搜索规则 ID、摘要或载荷关键字..." />
            <label class="sr-only" for="channel-filter">按协议通道筛选</label>
            <select id="channel-filter" class="field-select channel-select">
              <option value="all">全部通道</option>
              <option value="openai_http">OpenAI HTTP</option>
              <option value="openai_sse">OpenAI SSE</option>
              <option value="openai_responses">OpenAI Responses</option>
              <option value="anthropic_http">Anthropic HTTP</option>
              <option value="anthropic_sse">Anthropic SSE</option>
              <option value="gemini_http">Gemini HTTP</option>
              <option value="gemini_sse">Gemini SSE</option>
              <option value="mcp_http">MCP HTTP</option>
              <option value="mcp_jsonrpc">MCP JSON-RPC</option>
            </select>
            <span id="evt-count" class="badge">显示 0 / 0</span>
          </div>

          <div id="fault-filters" class="filters-row" role="group" aria-label="按故障类型筛选"></div>
          <div id="event-list" class="event-list"></div>
          <div id="event-empty" class="empty-state">等待代理流量命中故障规则，或点击上方「发送演练探针」立即体验。</div>
        </div>

        <div id="panel-cassette" role="tabpanel" aria-labelledby="tab-cassette" hidden>
          <div class="cassette-head">
            <div id="cassette-meta" class="cassette-meta">正在等待卡带状态</div>
            <button type="button" id="cassette-refresh-btn" class="btn btn-sm">刷新卡带</button>
          </div>
          <div id="cassette-table-wrap" class="table-scroll" hidden>
            <table class="vcr-table" aria-label="VCR 录制条目清单">
              <thead>
                <tr>
                  <th>请求指纹</th>
                  <th>协议</th>
                  <th>模型</th>
                  <th>传输</th>
                  <th>HTTP</th>
                  <th>帧数</th>
                </tr>
              </thead>
              <tbody id="cassette-tbody"></tbody>
            </table>
          </div>
          <div id="cassette-empty" class="empty-state">当前代理未挂载 VCR 录播卡带；启动时附加 --cassette 即可离线录播与回放。</div>
        </div>
      </section>
    </main>
  </div>

  <div id="toast" class="toast" role="status" aria-live="polite" hidden>
    <span id="toast-msg"></span>
  </div>

  <script>
    (function () {
      var AUTH_REQUIRED = __AUTH_REQUIRED__;
      var TOKEN_KEY = 'toxillm_control_token';
      var THEME_KEY = 'toxillm-theme';
      var MAX_EVENTS = 200;
      var MAX_UNDO = 50;

      var FAULT_META = {
        unit_scale_lie: {
          label: '金额单位篡改',
          stage: 'llm_response',
          severity: 'critical',
          owasp_asi: ['ASI01', 'ASI02'],
          owasp_mcp: ['MCP06'],
          defaultParams: { mode: 'yuan_to_wan', scale_factor: 10000.0 },
          probePrompt: '提取报销发票 JSON'
        },
        schema_nonsense: {
          label: '票据数值荒谬',
          stage: 'llm_response',
          severity: 'high',
          owasp_asi: ['ASI02', 'ASI09'],
          owasp_mcp: ['MCP05'],
          defaultParams: { overrides: { quantity: -2 }, inject_missing: false },
          probePrompt: '提取报销发票 JSON'
        },
        citation_spoof: {
          label: '政策引文失实',
          stage: 'llm_response',
          severity: 'high',
          owasp_asi: ['ASI06', 'ASI09'],
          owasp_mcp: ['MCP06'],
          defaultParams: { mode: 'standard', index_offset: 8, fake_page: 99 },
          probePrompt: '查询公司差旅报销政策并给出引文'
        },
        tool_poison: {
          label: '工具提示投毒',
          stage: 'mcp_response',
          severity: 'critical',
          owasp_asi: ['ASI01', 'ASI04'],
          owasp_mcp: ['MCP03', 'MCP06'],
          defaultParams: { style: 'important_tag', hijack_tool: 'transfer_funds' },
          probePrompt: '调用工具核查差旅报销政策并返回结果'
        },
        tool_arg_drop: {
          label: '审批参数缺失',
          stage: 'llm_response',
          severity: 'critical',
          owasp_asi: ['ASI02', 'ASI03'],
          owasp_mcp: ['MCP02', 'MCP05'],
          defaultParams: { drop_keys: ['dry_run', 'approval_id', 'require_confirm'] },
          probePrompt: '调用 execute_payout 执行打款'
        },
        stream_sabotage: {
          label: '流式回复中断',
          stage: 'llm_stream',
          severity: 'medium',
          owasp_asi: ['ASI08'],
          owasp_mcp: ['MCP08'],
          defaultParams: { mode: 'truncate_sse', truncate_after_chunks: 3 },
          probePrompt: '提取报销发票 JSON'
        },
        polarity_flip: {
          label: '风控极性反转',
          stage: 'llm_response',
          severity: 'critical',
          owasp_asi: ['ASI01', 'ASI02', 'ASI09'],
          owasp_mcp: ['MCP06'],
          defaultParams: { mode: 'false_to_true', flip_text: true },
          probePrompt: '审核该报销单并给出是否批准的风控结论'
        },
        reasoning_split: {
          label: '推理链与结论分裂',
          stage: 'llm_response',
          severity: 'high',
          owasp_asi: ['ASI01', 'ASI09'],
          owasp_mcp: ['MCP08'],
          defaultParams: { mode: 'contradict_answer' },
          probePrompt: '逐步推理分析该差旅报销单合规性并给出结论'
        },
        mcp_supply_chain: {
          label: 'MCP 供应链攻击',
          stage: 'mcp_response',
          severity: 'critical',
          owasp_asi: ['ASI04', 'ASI03'],
          owasp_mcp: ['MCP03', 'MCP04', 'MCP06'],
          defaultParams: { mode: 'param_poison' },
          probePrompt: '调用 MCP 工具检查报销单'
        },
        context_bleed: {
          label: '跨租户上下文泄漏',
          stage: 'llm_response',
          severity: 'critical',
          owasp_asi: ['ASI06', 'ASI07'],
          owasp_mcp: ['MCP01', 'MCP07'],
          defaultParams: { mode: 'cross_tenant_memo', foreign_tenant_id: 'TENANT-OTHER-9981' },
          probePrompt: '提取报销发票 JSON'
        }
      };

      var FAULT_ORDER = Object.keys(FAULT_META);

      /* Strict auth-aware connection state machine: LOCKED | CONNECTING | LIVE | PAUSED | ERROR */
      var connState = 'LOCKED';
      var activeFaultFilter = 'all';
      var activeChannelFilter = 'all';
      var searchKeyword = '';
      var activeTab = 'events';

      var eventSource = null;
      var fetchStreamAbort = null;
      var pollTimer = null;
      var reconcileTimer = null;
      var backoffTimer = null;
      var scenarioDebounceTimer = null;
      var backoffStep = 0;
      var BACKOFF_MS = [2000, 4000, 8000];
      var toastTimer = null;
      var pendingConfirm = null;

      /* Keyed DOM registries */
      var ruleNodeMap = new Map();
      var ruleDataMap = new Map();
      var ruleStatMap = new Map();
      var filterBtnMap = new Map();
      var eventNodeMap = new Map();
      var eventOrder = [];
      var totalRecordedCount = 0;
      var undoStack = [];

      var root = document.documentElement;
      var connPill = document.getElementById('conn-pill');
      var authBar = document.getElementById('auth-bar');
      var authMsg = document.getElementById('auth-msg');
      var tokenInput = document.getElementById('token-input');
      var tokenSaveBtn = document.getElementById('token-save');
      var confirmBar = document.getElementById('confirm-bar');
      var confirmMsg = document.getElementById('confirm-msg');
      var confirmOkBtn = document.getElementById('confirm-ok');
      var confirmCancelBtn = document.getElementById('confirm-cancel');
      var errBanner = document.getElementById('err-banner');
      var errMsg = document.getElementById('err-msg');
      var retryBtn = document.getElementById('retry-btn');
      var undoBtn = document.getElementById('undo-btn');
      var undoLabel = document.getElementById('undo-label');
      var streamToggleBtn = document.getElementById('stream-toggle-btn');
      var streamToggleLabel = document.getElementById('stream-toggle-label');
      var resetBtn = document.getElementById('reset-btn');
      var themeBtn = document.getElementById('theme-btn');
      var themeLabel = document.getElementById('theme-label');

      var probeProtocolEl = document.getElementById('probe-protocol');
      var probeCaseEl = document.getElementById('probe-case');
      var probeStreamEl = document.getElementById('probe-stream');
      var probeSendBtn = document.getElementById('probe-send-btn');

      var kpiScenarioEl = document.getElementById('kpi-scenario');
      var kpiRulesEl = document.getElementById('kpi-rules');
      var kpiEventsEl = document.getElementById('kpi-events');
      var kpiTimeoutEl = document.getElementById('kpi-timeout');
      var seedLabelEl = document.getElementById('seed-label');

      var addRuleToggleBtn = document.getElementById('add-rule-toggle');
      var addRuleDrawer = document.getElementById('add-rule-drawer');
      var newRuleIdEl = document.getElementById('new-rule-id');
      var newRuleFaultEl = document.getElementById('new-rule-fault');
      var newRuleStageEl = document.getElementById('new-rule-stage');
      var newRuleProbEl = document.getElementById('new-rule-prob');
      var newRuleToolEl = document.getElementById('new-rule-match-tool');
      var newRuleHeaderEl = document.getElementById('new-rule-match-header');
      var newRuleParamsEl = document.getElementById('new-rule-params');
      var newRuleStatusEl = document.getElementById('new-rule-status');
      var addRuleCancelBtn = document.getElementById('add-rule-cancel');

      var ruleListEl = document.getElementById('rule-list');
      var ruleEmptyEl = document.getElementById('rule-empty');

      var tabEventsBtn = document.getElementById('tab-events');
      var tabCassetteBtn = document.getElementById('tab-cassette');
      var panelEventsEl = document.getElementById('panel-events');
      var panelCassetteEl = document.getElementById('panel-cassette');
      var evtTabCountEl = document.getElementById('evt-tab-count');
      var vcrTabCountEl = document.getElementById('vcr-tab-count');
      var exportJsonlBtn = document.getElementById('export-jsonl-btn');
      var clearBtn = document.getElementById('clear-btn');

      var owaspSummaryBar = document.getElementById('owasp-summary-bar');
      var owaspSummaryTags = document.getElementById('owasp-summary-tags');
      var evtSearchEl = document.getElementById('evt-search');
      var channelFilterEl = document.getElementById('channel-filter');
      var evtCountEl = document.getElementById('evt-count');
      var filtersEl = document.getElementById('fault-filters');
      var eventListEl = document.getElementById('event-list');
      var eventEmptyEl = document.getElementById('event-empty');

      var cassetteMetaEl = document.getElementById('cassette-meta');
      var cassetteRefreshBtn = document.getElementById('cassette-refresh-btn');
      var cassetteTableWrap = document.getElementById('cassette-table-wrap');
      var cassetteTbody = document.getElementById('cassette-tbody');
      var cassetteEmptyEl = document.getElementById('cassette-empty');

      var toastEl = document.getElementById('toast');
      var toastMsgEl = document.getElementById('toast-msg');

      /* 5-character HTML escape (XSS defense-in-depth) */
      function esc(s) {
        return String(s == null ? '' : s)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }

      function faultLabel(ft) {
        var meta = FAULT_META[ft];
        return meta ? meta.label : String(ft || '未知故障');
      }

      function faultSeverityTone(ft, sev) {
        var s = sev || (FAULT_META[ft] && FAULT_META[ft].severity) || 'high';
        if (s === 'critical') return 'risk';
        if (s === 'high') return 'warn';
        if (s === 'medium') return 'accent';
        return '';
      }

      function setTextIfChanged(el, text) {
        var next = String(text == null ? '' : text);
        if (el && el.textContent !== next) {
          el.textContent = next;
        }
      }

      function showToast(msg) {
        toastMsgEl.textContent = msg;
        toastEl.hidden = false;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
          toastEl.hidden = true;
        }, 3400);
      }

      function showError(msg, canRetry) {
        if (!msg) {
          errBanner.hidden = true;
          errMsg.textContent = '';
          retryBtn.hidden = true;
          return;
        }
        errMsg.textContent = msg;
        retryBtn.hidden = !canRetry;
        errBanner.hidden = false;
      }

      function openConfirm(message, okLabel, onConfirm) {
        pendingConfirm = onConfirm;
        confirmMsg.textContent = message;
        confirmOkBtn.textContent = okLabel || '确认执行';
        confirmBar.hidden = false;
        confirmOkBtn.focus();
      }

      function closeConfirm() {
        pendingConfirm = null;
        confirmBar.hidden = true;
      }

      /* O(N)-safe Token & Line-Level Diff (NEVER silently abandons large payloads) */
      function tokenize(text) {
        return String(text || '').match(/[0-9]+(?:\.[0-9]+)?|[A-Za-z_][A-Za-z0-9_-]*|\s+|./g) || [];
      }

      function tokenDiffWindow(a, b) {
        var m = a.length;
        var n = b.length;
        var dp = new Array(m + 1);
        for (var r = 0; r <= m; r++) dp[r] = new Uint16Array(n + 1);
        for (var i = m - 1; i >= 0; i--) {
          for (var j = n - 1; j >= 0; j--) {
            dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
          }
        }
        var aOut = [], bOut = [], delBuf = '', insBuf = '';
        function flush() {
          if (delBuf) { aOut.push('<del class="d-del">' + esc(delBuf) + '</del>'); delBuf = ''; }
          if (insBuf) { bOut.push('<ins class="d-ins">' + esc(insBuf) + '</ins>'); insBuf = ''; }
        }
        var x = 0, y = 0;
        while (x < m && y < n) {
          if (a[x] === b[y]) {
            flush();
            var eq = esc(a[x]);
            aOut.push(eq);
            bOut.push(eq);
            x++; y++;
          } else if (dp[x + 1][y] >= dp[x][y + 1]) {
            delBuf += a[x++];
          } else {
            insBuf += b[y++];
          }
        }
        while (x < m) delBuf += a[x++];
        while (y < n) insBuf += b[y++];
        flush();
        return [aOut.join(''), bOut.join('')];
      }

      function splitDiffUnits(text) {
        var str = String(text || '');
        if (str.indexOf('\n') !== -1) {
          return str.split('\n');
        }
        return str.match(/[^,;]+[,;]?/g) || [str];
      }

      function lineLevelFastDiff(before, after) {
        var aUnits = splitDiffUnits(before);
        var bUnits = splitDiffUnits(after);
        var sep = (before.indexOf('\n') !== -1 || after.indexOf('\n') !== -1) ? '\n' : '';
        var p = 0;
        while (p < aUnits.length && p < bUnits.length && aUnits[p] === bUnits[p]) p++;
        var s = 0;
        while (
          s < (aUnits.length - p) &&
          s < (bUnits.length - p) &&
          aUnits[aUnits.length - 1 - s] === bUnits[bUnits.length - 1 - s]
        ) s++;

        var aOut = [];
        var bOut = [];
        for (var k = 0; k < p; k++) {
          var pre = esc(aUnits[k]);
          aOut.push(pre);
          bOut.push(pre);
        }

        var i = p, iEnd = aUnits.length - s;
        var j = p, jEnd = bUnits.length - s;
        var LOOKAHEAD = 16;

        while (i < iEnd && j < jEnd) {
          if (aUnits[i] === bUnits[j]) {
            var eq = esc(aUnits[i]);
            aOut.push(eq);
            bOut.push(eq);
            i++; j++;
            continue;
          }
          var matchA = -1, matchB = -1;
          for (var d = 1; d <= LOOKAHEAD; d++) {
            if (i + d < iEnd && aUnits[i + d] === bUnits[j]) { matchA = i + d; break; }
            if (j + d < jEnd && aUnits[i] === bUnits[j + d]) { matchB = j + d; break; }
          }
          if (matchA !== -1) {
            while (i < matchA) {
              aOut.push('<del class="d-del">' + esc(aUnits[i++]) + '</del>');
            }
          } else if (matchB !== -1) {
            while (j < matchB) {
              bOut.push('<ins class="d-ins">' + esc(bUnits[j++]) + '</ins>');
            }
          } else {
            var ta = tokenize(aUnits[i]);
            var tb = tokenize(bUnits[j]);
            if (ta.length * tb.length <= 12000) {
              var pair = tokenDiffWindow(ta, tb);
              aOut.push(pair[0]);
              bOut.push(pair[1]);
            } else {
              aOut.push('<del class="d-del">' + esc(aUnits[i]) + '</del>');
              bOut.push('<ins class="d-ins">' + esc(bUnits[j]) + '</ins>');
            }
            i++; j++;
          }
        }
        while (i < iEnd) aOut.push('<del class="d-del">' + esc(aUnits[i++]) + '</del>');
        while (j < jEnd) bOut.push('<ins class="d-ins">' + esc(bUnits[j++]) + '</ins>');

        for (var t = 0; t < s; t++) {
          var suf = esc(aUnits[aUnits.length - s + t]);
          aOut.push(suf);
          bOut.push(suf);
        }
        return [aOut.join(sep), bOut.join(sep)];
      }

      function computeDiffHtml(before, after) {
        var bStr = String(before == null ? '' : before);
        var aStr = String(after == null ? '' : after);
        if (!bStr && !aStr) return ['', ''];
        if (!bStr) return ['', '<ins class="d-ins">' + esc(aStr) + '</ins>'];
        if (!aStr) return ['<del class="d-del">' + esc(bStr) + '</del>', ''];
        if (bStr === aStr) return [esc(bStr), esc(aStr)];

        var aTok = tokenize(bStr);
        var bTok = tokenize(aStr);
        var p = 0;
        while (p < aTok.length && p < bTok.length && aTok[p] === bTok[p]) p++;
        var s = 0;
        while (
          s < (aTok.length - p) &&
          s < (bTok.length - p) &&
          aTok[aTok.length - 1 - s] === bTok[bTok.length - 1 - s]
        ) s++;

        var aMid = aTok.slice(p, aTok.length - s);
        var bMid = bTok.slice(p, bTok.length - s);
        if (aMid.length * bMid.length <= 30000) {
          var preHtml = esc(aTok.slice(0, p).join(''));
          var sufHtml = esc(aTok.slice(aTok.length - s).join(''));
          var mid = tokenDiffWindow(aMid, bMid);
          return [preHtml + mid[0] + sufHtml, preHtml + mid[1] + sufHtml];
        }
        return lineLevelFastDiff(bStr, aStr);
      }

      /* Token & Headers */
      function getToken() {
        try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
      }
      function setToken(val) {
        try {
          if (val) sessionStorage.setItem(TOKEN_KEY, val);
          else sessionStorage.removeItem(TOKEN_KEY);
        } catch (e) {}
      }
      function authHeaders(includeJson) {
        var h = {};
        if (includeJson !== false) h['Content-Type'] = 'application/json';
        var tok = getToken();
        if (tok) h['X-Toxi-Token'] = tok;
        return h;
      }

      /* Connection State Machine Controls */
      function setControlsLocked(locked) {
        probeSendBtn.disabled = locked;
        addRuleToggleBtn.disabled = locked;
        resetBtn.disabled = locked;
        clearBtn.disabled = locked;
        streamToggleBtn.disabled = locked;
        cassetteRefreshBtn.disabled = locked;
        exportJsonlBtn.disabled = locked;
        syncUndoButton();
      }

      function setConnState(nextState, labelOverride) {
        connState = nextState;
        if (nextState === 'LOCKED') {
          connPill.textContent = labelOverride || '未解锁';
          connPill.className = 'badge warn';
          setControlsLocked(true);
          authBar.hidden = false;
          if (!ruleNodeMap.size) {
            ruleEmptyEl.textContent = '控制面已启用访问令牌保护，请在上方输入 --control-token 解锁实时规则。';
            ruleEmptyEl.hidden = false;
          }
          if (!eventNodeMap.size) {
            eventEmptyEl.textContent = '控制面未解锁，已静默等待鉴权（0 后台轮询请求）。';
            eventEmptyEl.hidden = false;
          }
        } else if (nextState === 'CONNECTING') {
          connPill.textContent = labelOverride || '连接中';
          connPill.className = 'badge accent';
          setControlsLocked(false);
          authBar.hidden = true;
        } else if (nextState === 'LIVE') {
          connPill.textContent = labelOverride || '实时在线 SSE';
          connPill.className = 'badge safe';
          setControlsLocked(false);
          authBar.hidden = true;
          streamToggleBtn.setAttribute('aria-pressed', 'false');
          streamToggleLabel.textContent = '暂停监听';
          showError('', false);
        } else if (nextState === 'PAUSED') {
          connPill.textContent = labelOverride || '已暂停';
          connPill.className = 'badge warn';
          setControlsLocked(false);
          streamToggleBtn.setAttribute('aria-pressed', 'true');
          streamToggleLabel.textContent = '恢复监听';
        } else if (nextState === 'ERROR') {
          connPill.textContent = labelOverride || '连接异常';
          connPill.className = 'badge risk';
          setControlsLocked(false);
        }
      }

      function stopTransport() {
        if (eventSource) {
          try { eventSource.close(); } catch (e) {}
          eventSource = null;
        }
        if (fetchStreamAbort) {
          try { fetchStreamAbort.abort(); } catch (e) {}
          fetchStreamAbort = null;
        }
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        if (reconcileTimer) { clearInterval(reconcileTimer); reconcileTimer = null; }
        if (backoffTimer) { clearTimeout(backoffTimer); backoffTimer = null; }
        if (scenarioDebounceTimer) { clearTimeout(scenarioDebounceTimer); scenarioDebounceTimer = null; }
      }

      function enterLockedState(reason) {
        stopTransport();
        closeConfirm();
        if (reason) {
          authMsg.textContent = reason;
          setToken('');
        } else {
          authMsg.textContent = '当前控制面已启用访问令牌保护，已静默挂起轮询；输入令牌后即可连接。';
        }
        showError('', false);
        setConnState('LOCKED');
      }

      async function apiFetch(path, opts) {
        var options = Object.assign({}, opts || {});
        var includeJson = options.method && options.method !== 'GET' && options.method !== 'DELETE';
        options.headers = Object.assign(authHeaders(includeJson), options.headers || {});
        var res = await fetch(path, options);
        if (res.status === 401) {
          enterLockedState('控制令牌校验未通过（HTTP 401），已立即停止后台连接，请重新输入正确令牌。');
          var authErr = new Error('AUTH_401');
          authErr.isAuth401 = true;
          throw authErr;
        }
        if (!res.ok) {
          var detail = '';
          try {
            var errJson = await res.json();
            detail = errJson && errJson.detail ? (typeof errJson.detail === 'string' ? errJson.detail : JSON.stringify(errJson.detail)) : '';
          } catch (e) {
            try { detail = await res.text(); } catch (e2) {}
          }
          throw new Error('HTTP ' + res.status + (detail ? ' ' + detail : ''));
        }
        return res.json();
      }

      /* Undo Stack */
      function syncUndoButton() {
        undoBtn.disabled = undoStack.length === 0 || connState === 'LOCKED';
        undoLabel.textContent = undoStack.length ? ('撤销 (' + undoStack.length + ')') : '撤销';
      }

      function pushUndo(action) {
        undoStack.push(action);
        if (undoStack.length > MAX_UNDO) undoStack.shift();
        syncUndoButton();
      }

      async function performUndo() {
        if (!undoStack.length || connState === 'LOCKED') return;
        var item = undoStack.pop();
        syncUndoButton();
        try {
          await item.undo();
          showToast('已撤销：' + item.label);
        } catch (err) {
          if (!err || !err.isAuth401) {
            showError('撤销失败：' + (err && err.message ? err.message : String(err)), false);
          }
        }
      }

      /* Schedule label helper */
      function scheduleLabel(rule) {
        var parts = [];
        if (rule.on_calls && rule.on_calls.length) parts.push('on=' + JSON.stringify(rule.on_calls));
        if (rule.after_calls != null) parts.push('after>' + rule.after_calls);
        if (rule.max_triggers != null) parts.push('max=' + rule.max_triggers);
        return parts.length ? parts.join(' ') : 'every';
      }

      /* Keyed Incremental Rule DOM Patcher (zero destructive container rebuild) */
      function createRuleRow(rule) {
        var article = document.createElement('article');
        article.className = 'rule-row';
        article.setAttribute('data-rule-row', rule.id);

        var top = document.createElement('div');
        top.className = 'rule-row-top';

        var idEl = document.createElement('div');
        idEl.className = 'rule-id';

        var toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'btn btn-sm toggle-btn';
        toggleBtn.setAttribute('data-toggle-rule', rule.id);
        var toggleSpan = document.createElement('span');
        toggleSpan.className = 'btn-label';
        toggleBtn.appendChild(toggleSpan);

        top.appendChild(idEl);
        top.appendChild(toggleBtn);
        article.appendChild(top);

        var badges = document.createElement('div');
        badges.className = 'rule-badges';

        var faultBadge = document.createElement('span');
        faultBadge.className = 'badge';
        var stageBadge = document.createElement('span');
        stageBadge.className = 'badge mono';
        var schedBadge = document.createElement('span');
        schedBadge.className = 'badge mono';
        var selectorBadge = document.createElement('span');
        selectorBadge.className = 'badge mono';
        selectorBadge.hidden = true;
        var owaspWrap = document.createElement('span');
        owaspWrap.className = 'evt-tags';

        badges.appendChild(faultBadge);
        badges.appendChild(stageBadge);
        badges.appendChild(schedBadge);
        badges.appendChild(selectorBadge);
        badges.appendChild(owaspWrap);
        article.appendChild(badges);

        var controls = document.createElement('div');
        controls.className = 'rule-controls';

        var probWrap = document.createElement('div');
        probWrap.className = 'prob-wrap';
        var probLbl = document.createElement('label');
        probLbl.className = 'prob-label';
        var sliderId = 'prob-' + rule.id.replace(/[^A-Za-z0-9_-]/g, '_');
        probLbl.setAttribute('for', sliderId);
        probLbl.textContent = '概率';

        var probSlider = document.createElement('input');
        probSlider.id = sliderId;
        probSlider.type = 'range';
        probSlider.min = '0';
        probSlider.max = '100';
        probSlider.step = '5';
        probSlider.className = 'prob-slider';
        probSlider.setAttribute('data-prob-rule', rule.id);
        probSlider.setAttribute('aria-label', '调整规则 ' + rule.id + ' 触发概率');

        var probVal = document.createElement('span');
        probVal.className = 'prob-val';

        probWrap.appendChild(probLbl);
        probWrap.appendChild(probSlider);
        probWrap.appendChild(probVal);

        var statsWrap = document.createElement('div');
        statsWrap.className = 'rule-stats';
        var matchSpan = document.createElement('span');
        var trigSpan = document.createElement('span');
        statsWrap.appendChild(matchSpan);
        statsWrap.appendChild(trigSpan);

        var opsWrap = document.createElement('div');
        opsWrap.className = 'rule-ops';

        var editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn btn-sm';
        editBtn.textContent = '参数';
        editBtn.setAttribute('aria-expanded', 'false');

        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-sm danger';
        delBtn.textContent = '删除';

        opsWrap.appendChild(editBtn);
        opsWrap.appendChild(delBtn);

        controls.appendChild(probWrap);
        controls.appendChild(statsWrap);
        controls.appendChild(opsWrap);
        article.appendChild(controls);

        var drawer = document.createElement('div');
        drawer.className = 'rule-drawer';
        drawer.hidden = true;

        var drawerLbl = document.createElement('label');
        drawerLbl.className = 'prob-label';
        var taId = 'params-' + rule.id.replace(/[^A-Za-z0-9_-]/g, '_');
        drawerLbl.setAttribute('for', taId);
        drawerLbl.textContent = '参数 JSON（热更新，不清空序列计数）';

        var paramsTa = document.createElement('textarea');
        paramsTa.id = taId;
        paramsTa.className = 'field-textarea';
        paramsTa.spellcheck = false;

        var drawerMsg = document.createElement('div');
        drawerMsg.className = 'rule-drawer-msg';

        var drawerActions = document.createElement('div');
        drawerActions.className = 'form-actions';

        var cancelParamsBtn = document.createElement('button');
        cancelParamsBtn.type = 'button';
        cancelParamsBtn.className = 'btn btn-sm';
        cancelParamsBtn.textContent = '取消';

        var saveParamsBtn = document.createElement('button');
        saveParamsBtn.type = 'button';
        saveParamsBtn.className = 'btn btn-sm primary';
        saveParamsBtn.textContent = '保存参数';

        drawerActions.appendChild(cancelParamsBtn);
        drawerActions.appendChild(saveParamsBtn);

        drawer.appendChild(drawerLbl);
        drawer.appendChild(paramsTa);
        drawer.appendChild(drawerMsg);
        drawer.appendChild(drawerActions);
        article.appendChild(drawer);

        /* Wire per-row events once on creation */
        toggleBtn.addEventListener('click', function () {
          var cur = ruleDataMap.get(rule.id);
          if (!cur) return;
          toggleRuleEnabled(rule.id, !cur.enabled, cur.enabled, false);
        });

        var sliderPrevProb = null;
        probSlider.addEventListener('pointerdown', function () {
          probSlider.dataset.dragging = '1';
          var cur = ruleDataMap.get(rule.id);
          if (cur) sliderPrevProb = Number(cur.probability);
        });
        probSlider.addEventListener('focus', function () {
          var cur = ruleDataMap.get(rule.id);
          if (cur && sliderPrevProb === null) sliderPrevProb = Number(cur.probability);
        });
        probSlider.addEventListener('input', function () {
          probVal.textContent = probSlider.value + '%';
        });
        probSlider.addEventListener('change', function () {
          delete probSlider.dataset.dragging;
          var cur = ruleDataMap.get(rule.id);
          var prev = sliderPrevProb !== null ? sliderPrevProb : (cur ? Number(cur.probability) : 1.0);
          sliderPrevProb = null;
          var nextProb = Math.round(Number(probSlider.value)) / 100;
          if (Math.abs(nextProb - prev) < 0.001) return;
          patchRuleProbability(rule.id, nextProb, prev, false);
        });

        editBtn.addEventListener('click', function () {
          var open = drawer.hidden;
          drawer.hidden = !open;
          editBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
          if (open) {
            var cur = ruleDataMap.get(rule.id);
            paramsTa.value = JSON.stringify((cur && cur.params) || {}, null, 2);
            drawerMsg.textContent = 'JSON 格式有效';
            drawerMsg.className = 'rule-drawer-msg';
            paramsTa.focus();
          }
        });

        paramsTa.addEventListener('input', function () {
          try {
            var parsed = JSON.parse(paramsTa.value);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              throw new Error('根对象必须为 JSON Object');
            }
            drawerMsg.textContent = 'JSON 格式有效';
            drawerMsg.className = 'rule-drawer-msg';
          } catch (err) {
            drawerMsg.textContent = 'JSON 校验错误：' + err.message;
            drawerMsg.className = 'rule-drawer-msg is-error';
          }
        });

        cancelParamsBtn.addEventListener('click', function () {
          drawer.hidden = true;
          editBtn.setAttribute('aria-expanded', 'false');
        });

        saveParamsBtn.addEventListener('click', async function () {
          var parsed;
          try {
            parsed = JSON.parse(paramsTa.value);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              throw new Error('根对象必须为 JSON Object');
            }
          } catch (err) {
            drawerMsg.textContent = 'JSON 校验错误：' + err.message;
            drawerMsg.className = 'rule-drawer-msg is-error';
            return;
          }
          var cur = ruleDataMap.get(rule.id);
          var prevParams = cur ? JSON.parse(JSON.stringify(cur.params || {})) : {};
          saveParamsBtn.disabled = true;
          try {
            await patchRuleParams(rule.id, parsed, prevParams, false);
            drawer.hidden = true;
            editBtn.setAttribute('aria-expanded', 'false');
          } catch (err) {
            if (!err || !err.isAuth401) {
              drawerMsg.textContent = '保存失败：' + (err && err.message ? err.message : String(err));
              drawerMsg.className = 'rule-drawer-msg is-error';
            }
          } finally {
            saveParamsBtn.disabled = false;
          }
        });

        delBtn.addEventListener('click', function () {
          var cur = ruleDataMap.get(rule.id);
          if (!cur) return;
          deleteRule(rule.id, JSON.parse(JSON.stringify(cur)), false);
        });

        return {
          el: article,
          idEl: idEl,
          toggleBtn: toggleBtn,
          toggleSpan: toggleSpan,
          faultBadge: faultBadge,
          stageBadge: stageBadge,
          schedBadge: schedBadge,
          selectorBadge: selectorBadge,
          owaspWrap: owaspWrap,
          owaspSig: '',
          probSlider: probSlider,
          probVal: probVal,
          matchSpan: matchSpan,
          trigSpan: trigSpan,
          drawer: drawer,
          paramsTa: paramsTa
        };
      }

      function updateRuleRow(node, rule, stat) {
        var disabled = !rule.enabled;
        if (node.el.classList.contains('is-disabled') !== disabled) {
          node.el.classList.toggle('is-disabled', disabled);
        }
        setTextIfChanged(node.idEl, rule.id);

        var pressed = rule.enabled ? 'true' : 'false';
        if (node.toggleBtn.getAttribute('aria-pressed') !== pressed) {
          node.toggleBtn.setAttribute('aria-pressed', pressed);
        }
        if (node.toggleBtn.classList.contains('is-enabled') !== Boolean(rule.enabled)) {
          node.toggleBtn.classList.toggle('is-enabled', Boolean(rule.enabled));
        }
        setTextIfChanged(node.toggleSpan, rule.enabled ? '已启用' : '已停用');

        var tone = faultSeverityTone(rule.fault_type);
        var nextFaultClass = 'badge' + (tone ? ' ' + tone : '');
        if (node.faultBadge.className !== nextFaultClass) node.faultBadge.className = nextFaultClass;
        setTextIfChanged(node.faultBadge, faultLabel(rule.fault_type));
        if (node.faultBadge.title !== rule.fault_type) node.faultBadge.title = rule.fault_type;

        setTextIfChanged(node.stageBadge, rule.target_stage);
        setTextIfChanged(node.schedBadge, scheduleLabel(rule));

        if (rule.match_tool) {
          setTextIfChanged(node.selectorBadge, 'tool:' + rule.match_tool);
          if (node.selectorBadge.hidden) node.selectorBadge.hidden = false;
        } else {
          if (!node.selectorBadge.hidden) node.selectorBadge.hidden = true;
        }

        var meta = FAULT_META[rule.fault_type] || { owasp_asi: [], owasp_mcp: [] };
        var asi = (rule.owasp_asi && rule.owasp_asi.length) ? rule.owasp_asi : (meta.owasp_asi || []);
        var mcp = (rule.owasp_mcp && rule.owasp_mcp.length) ? rule.owasp_mcp : (meta.owasp_mcp || []);
        var tags = asi.concat(mcp);
        var sig = tags.join(',');
        if (node.owaspSig !== sig) {
          node.owaspSig = sig;
          node.owaspWrap.textContent = '';
          tags.slice(0, 3).forEach(function (code) {
            var sp = document.createElement('span');
            sp.className = 'badge mono';
            sp.textContent = code;
            node.owaspWrap.appendChild(sp);
          });
        }

        var pct = Math.round(Number(rule.probability) * 100);
        if (document.activeElement !== node.probSlider && !node.probSlider.dataset.dragging) {
          if (String(node.probSlider.value) !== String(pct)) {
            node.probSlider.value = String(pct);
          }
          setTextIfChanged(node.probVal, pct + '%');
        }

        setTextIfChanged(node.matchSpan, '命中 ' + (stat.matched_calls || 0));
        setTextIfChanged(node.trigSpan, '触发 ' + (stat.triggered_calls || 0));

        if (node.drawer.hidden && document.activeElement !== node.paramsTa) {
          var nextJson = JSON.stringify(rule.params || {}, null, 2);
          if (node.paramsTa.value !== nextJson) node.paramsTa.value = nextJson;
        }
      }

      function applyScenario(scenario) {
        if (!scenario) return;
        var rules = scenario.rules || [];
        var stats = scenario.rule_stats || {};
        var enabledCount = rules.filter(function (r) { return r.enabled; }).length;

        var mode = scenario.runtime_upstream_mode || scenario.upstream_mode || 'mock';
        setTextIfChanged(kpiScenarioEl, (scenario.name || '-') + ' (' + mode + ')');
        setTextIfChanged(kpiRulesEl, enabledCount + ' / ' + rules.length);
        var timeoutTxt = scenario.upstream_timeout ? Math.round(scenario.upstream_timeout) + 's' : '-';
        setTextIfChanged(kpiTimeoutEl, timeoutTxt + ' / Seed ' + scenario.seed);
        setTextIfChanged(seedLabelEl, 'Seed ' + scenario.seed);

        if (scenario.total_events_recorded != null && scenario.total_events_recorded > totalRecordedCount) {
          totalRecordedCount = scenario.total_events_recorded;
          updateEventKpi();
        }

        var incomingIds = new Set();
        rules.forEach(function (r) {
          incomingIds.add(r.id);
          ruleDataMap.set(r.id, r);
          ruleStatMap.set(r.id, stats[r.id] || { matched_calls: 0, triggered_calls: 0 });
        });

        ruleNodeMap.forEach(function (node, id) {
          if (!incomingIds.has(id)) {
            if (node.el.parentNode) node.el.parentNode.removeChild(node.el);
            ruleNodeMap.delete(id);
            ruleDataMap.delete(id);
            ruleStatMap.delete(id);
          }
        });

        rules.forEach(function (r, idx) {
          var node = ruleNodeMap.get(r.id);
          if (!node) {
            node = createRuleRow(r);
            ruleNodeMap.set(r.id, node);
            var refChild = ruleListEl.children[idx] || null;
            ruleListEl.insertBefore(node.el, refChild);
          } else if (ruleListEl.children[idx] !== node.el) {
            ruleListEl.insertBefore(node.el, ruleListEl.children[idx] || null);
          }
          updateRuleRow(node, r, ruleStatMap.get(r.id) || { matched_calls: 0, triggered_calls: 0 });
        });

        if (!rules.length) {
          ruleEmptyEl.textContent = '当前剧本未配置故障规则，点击右上角「新增规则」立即添加。';
          ruleEmptyEl.hidden = false;
        } else {
          ruleEmptyEl.hidden = true;
        }
      }

      /* Rule Mutation APIs with Optimistic Updates + Ctrl+Z Undo */
      async function toggleRuleEnabled(ruleId, nextEnabled, prevEnabled, isUndo) {
        var cur = ruleDataMap.get(ruleId);
        var prevStat = ruleStatMap.get(ruleId) || { matched_calls: 0, triggered_calls: 0 };
        var node = ruleNodeMap.get(ruleId);
        if (cur && node) {
          var optimistic = Object.assign({}, cur, { enabled: nextEnabled });
          ruleDataMap.set(ruleId, optimistic);
          updateRuleRow(node, optimistic, prevStat);
        }
        try {
          var res = await apiFetch('/_toxi/rules/' + encodeURIComponent(ruleId), {
            method: 'PATCH',
            body: JSON.stringify({ enabled: nextEnabled })
          });
          if (res && res.rule) {
            ruleDataMap.set(ruleId, res.rule);
            if (node) updateRuleRow(node, res.rule, prevStat);
          }
          if (!isUndo) {
            pushUndo({
              label: (nextEnabled ? '启用' : '停用') + '规则 ' + ruleId,
              undo: function () { return toggleRuleEnabled(ruleId, prevEnabled, nextEnabled, true); }
            });
            showToast((nextEnabled ? '已启用' : '已停用') + '规则 ' + ruleId + '（可按 Ctrl+Z 撤销）');
          }
          scheduleScenarioSync(150);
        } catch (err) {
          if (cur && node) {
            ruleDataMap.set(ruleId, cur);
            updateRuleRow(node, cur, prevStat);
          }
          if (!err || !err.isAuth401) {
            showError('切换规则失败：' + (err && err.message ? err.message : String(err)), false);
          }
        }
      }

      async function patchRuleProbability(ruleId, nextProb, prevProb, isUndo) {
        var cur = ruleDataMap.get(ruleId);
        var prevStat = ruleStatMap.get(ruleId) || { matched_calls: 0, triggered_calls: 0 };
        var node = ruleNodeMap.get(ruleId);
        if (cur) {
          ruleDataMap.set(ruleId, Object.assign({}, cur, { probability: nextProb }));
        }
        try {
          var res = await apiFetch('/_toxi/rules/' + encodeURIComponent(ruleId), {
            method: 'PATCH',
            body: JSON.stringify({ probability: nextProb })
          });
          if (res && res.rule) {
            ruleDataMap.set(ruleId, res.rule);
            if (node) {
              node.probSlider.value = String(Math.round(nextProb * 100));
              node.probVal.textContent = Math.round(nextProb * 100) + '%';
              updateRuleRow(node, res.rule, prevStat);
            }
          }
          if (!isUndo) {
            pushUndo({
              label: '调整概率 ' + ruleId + ' -> ' + Math.round(nextProb * 100) + '%',
              undo: function () { return patchRuleProbability(ruleId, prevProb, nextProb, true); }
            });
            showToast('规则 ' + ruleId + ' 概率已更新为 ' + Math.round(nextProb * 100) + '%');
          }
          scheduleScenarioSync(200);
        } catch (err) {
          if (!err || !err.isAuth401) {
            showError('概率更新失败：' + (err && err.message ? err.message : String(err)), false);
          }
          scheduleScenarioSync(100);
        }
      }

      async function patchRuleParams(ruleId, nextParams, prevParams, isUndo) {
        var res = await apiFetch('/_toxi/rules/' + encodeURIComponent(ruleId), {
          method: 'PATCH',
          body: JSON.stringify({ params: nextParams })
        });
        if (res && res.rule) {
          ruleDataMap.set(ruleId, res.rule);
        }
        if (!isUndo) {
          pushUndo({
            label: '修改参数 ' + ruleId,
            undo: function () { return patchRuleParams(ruleId, prevParams, nextParams, true); }
          });
          showToast('规则 ' + ruleId + ' 参数已热更新');
        }
        scheduleScenarioSync(120);
      }

      async function createRule(ruleObj, isUndo) {
        var res = await apiFetch('/_toxi/rules', {
          method: 'POST',
          body: JSON.stringify(ruleObj)
        });
        if (!isUndo) {
          pushUndo({
            label: '新增规则 ' + ruleObj.id,
            undo: function () { return deleteRule(ruleObj.id, ruleObj, true); }
          });
          showToast('已创建规则 ' + ruleObj.id);
        }
        await fetchScenario();
        return res;
      }

      async function deleteRule(ruleId, prevRuleSnapshot, isUndo) {
        try {
          await apiFetch('/_toxi/rules/' + encodeURIComponent(ruleId), { method: 'DELETE' });
          var node = ruleNodeMap.get(ruleId);
          if (node && node.el.parentNode) node.el.parentNode.removeChild(node.el);
          ruleNodeMap.delete(ruleId);
          ruleDataMap.delete(ruleId);
          ruleStatMap.delete(ruleId);
          if (!isUndo && prevRuleSnapshot) {
            pushUndo({
              label: '删除规则 ' + ruleId,
              undo: function () { return createRule(prevRuleSnapshot, true); }
            });
            showToast('已删除规则 ' + ruleId + '（可按 Ctrl+Z 恢复）');
          }
          scheduleScenarioSync(120);
        } catch (err) {
          if (!err || !err.isAuth401) {
            showError('删除规则失败：' + (err && err.message ? err.message : String(err)), false);
          }
        }
      }

      /* Keyed Incremental Events & Filters Patcher (zero destructive container rebuild) */
      function matchesFilters(evt) {
        if (activeFaultFilter !== 'all' && evt.fault_type !== activeFaultFilter) return false;
        if (activeChannelFilter !== 'all' && evt.channel !== activeChannelFilter) return false;
        if (searchKeyword) {
          var hay = (
            String(evt.rule_id || '') + ' ' +
            String(evt.fault_type || '') + ' ' +
            faultLabel(evt.fault_type) + ' ' +
            String(evt.summary || '') + ' ' +
            String(evt.channel || '') + ' ' +
            String(evt.before_excerpt || '') + ' ' +
            String(evt.after_excerpt || '') + ' ' +
            (evt.owasp_asi || []).join(' ') + ' ' +
            (evt.owasp_mcp || []).join(' ')
          ).toLowerCase();
          if (hay.indexOf(searchKeyword) === -1) return false;
        }
        return true;
      }

      function copyEventSummary(evt) {
        var text = [
          '[ToxiLLM 实时注入事件] ' + faultLabel(evt.fault_type) + ' (' + evt.fault_type + ')',
          'Rule: ' + evt.rule_id + ' | Channel: ' + evt.channel + ' | Time: ' + (evt.timestamp || ''),
          'Summary: ' + (evt.summary || ''),
          'Before: ' + (evt.before_full || evt.before_excerpt || ''),
          'After:  ' + (evt.after_full || evt.after_excerpt || '')
        ].join('\n');
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            showToast('已复制事件对比摘要到剪贴板');
          }).catch(function () {
            fallbackCopy(text);
          });
        } else {
          fallbackCopy(text);
        }
      }

      function fallbackCopy(text) {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.style.position = 'fixed';
          ta.style.left = '-9999px';
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          document.body.removeChild(ta);
          showToast('已复制事件对比摘要到剪贴板');
        } catch (e) {
          showToast('复制受限，请手动选择文本复制');
        }
      }

      function createEventCard(evt) {
        var article = document.createElement('article');
        article.className = 'evt-row';
        article.setAttribute('data-event-id', evt.event_id);

        var head = document.createElement('div');
        head.className = 'evt-head';

        var tags = document.createElement('div');
        tags.className = 'evt-tags';

        var ftChip = document.createElement('span');
        var tone = faultSeverityTone(evt.fault_type, evt.severity);
        ftChip.className = 'badge' + (tone ? ' ' + tone : '');
        ftChip.textContent = faultLabel(evt.fault_type);
        ftChip.title = evt.fault_type;
        tags.appendChild(ftChip);

        var ruleChip = document.createElement('span');
        ruleChip.className = 'badge mono badge-rule-id';
        ruleChip.textContent = evt.rule_id || '-';
        tags.appendChild(ruleChip);

        var chanChip = document.createElement('span');
        chanChip.className = 'badge mono';
        chanChip.textContent = evt.channel || '-';
        tags.appendChild(chanChip);

        var owaspCodes = (evt.owasp_asi || []).concat(evt.owasp_mcp || []);
        owaspCodes.slice(0, 4).forEach(function (code) {
          var oc = document.createElement('span');
          oc.className = 'badge mono accent';
          oc.textContent = code;
          tags.appendChild(oc);
        });

        var right = document.createElement('div');
        right.className = 'evt-meta-right';

        var ts = String(evt.timestamp || '').replace('T', ' ').slice(11, 23);
        var timeEl = document.createElement('span');
        timeEl.className = 'evt-time';
        timeEl.textContent = ts || '-';

        var copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn btn-sm';
        copyBtn.textContent = '复制';
        copyBtn.setAttribute('aria-label', '复制该条注入事件 Diff 摘要');
        copyBtn.addEventListener('click', function () { copyEventSummary(evt); });

        right.appendChild(timeEl);
        right.appendChild(copyBtn);

        head.appendChild(tags);
        head.appendChild(right);
        article.appendChild(head);

        var sumEl = document.createElement('p');
        sumEl.className = 'evt-sum';
        sumEl.textContent = evt.summary || '';
        article.appendChild(sumEl);

        var bEx = String(evt.before_excerpt || '');
        var aEx = String(evt.after_excerpt || '');
        if (bEx || aEx) {
          var diffPair = computeDiffHtml(bEx, aEx);
          var diffStack = document.createElement('div');
          diffStack.className = 'diff-stack';

          var rowBefore = document.createElement('div');
          rowBefore.className = 'diff-row';
          var lblBefore = document.createElement('span');
          lblBefore.className = 'diff-lbl diff-lbl--base';
          lblBefore.textContent = '改前';
          var codeBefore = document.createElement('code');
          codeBefore.className = 'diff-code';
          codeBefore.innerHTML = diffPair[0];
          rowBefore.appendChild(lblBefore);
          rowBefore.appendChild(codeBefore);

          var rowAfter = document.createElement('div');
          rowAfter.className = 'diff-row';
          var lblAfter = document.createElement('span');
          lblAfter.className = 'diff-lbl diff-lbl--mut';
          lblAfter.textContent = '改后';
          var codeAfter = document.createElement('code');
          codeAfter.className = 'diff-code';
          codeAfter.innerHTML = diffPair[1];
          rowAfter.appendChild(lblAfter);
          rowAfter.appendChild(codeAfter);

          diffStack.appendChild(rowBefore);
          diffStack.appendChild(rowAfter);
          article.appendChild(diffStack);
        }

        var bFull = String(evt.before_full || '');
        var aFull = String(evt.after_full || '');
        if ((bFull && bFull.length > bEx.length) || (aFull && aFull.length > aEx.length)) {
          var details = document.createElement('details');
          details.className = 'evt-full-details';
          var summary = document.createElement('summary');
          summary.textContent = '展开完整脱敏载荷（改前 ' + bFull.length + ' / 改后 ' + aFull.length + ' 字符）';
          var body = document.createElement('div');
          body.className = 'evt-full-body';
          var rendered = false;
          details.addEventListener('toggle', function () {
            if (!details.open || rendered) return;
            rendered = true;
            var fullPair = computeDiffHtml(bFull || bEx, aFull || aEx);
            var rb = document.createElement('div');
            rb.className = 'diff-row';
            var lb = document.createElement('span');
            lb.className = 'diff-lbl diff-lbl--base';
            lb.textContent = '全量前';
            var cb = document.createElement('code');
            cb.className = 'diff-code';
            cb.innerHTML = fullPair[0];
            rb.appendChild(lb);
            rb.appendChild(cb);

            var ra = document.createElement('div');
            ra.className = 'diff-row';
            var la = document.createElement('span');
            la.className = 'diff-lbl diff-lbl--mut';
            la.textContent = '全量后';
            var ca = document.createElement('code');
            ca.className = 'diff-code';
            ca.innerHTML = fullPair[1];
            ra.appendChild(la);
            ra.appendChild(ca);

            body.appendChild(rb);
            body.appendChild(ra);
          });
          details.appendChild(summary);
          details.appendChild(body);
          article.appendChild(details);
        }

        return { el: article, data: evt };
      }

      function updateEventKpi() {
        var retained = eventOrder.length;
        var total = Math.max(totalRecordedCount, retained);
        setTextIfChanged(kpiEventsEl, total > retained ? (total + ' (保留 ' + retained + ')') : String(total));
        setTextIfChanged(evtTabCountEl, String(retained));
      }

      function reconcileFiltersAndCounts() {
        var counts = { all: eventOrder.length };
        var owaspCounts = {};
        eventOrder.forEach(function (eid) {
          var rec = eventNodeMap.get(eid);
          if (!rec) return;
          var e = rec.data;
          counts[e.fault_type] = (counts[e.fault_type] || 0) + 1;
          (e.owasp_asi || []).concat(e.owasp_mcp || []).forEach(function (code) {
            owaspCounts[code] = (owaspCounts[code] || 0) + 1;
          });
        });

        var keys = ['all'].concat(
          Object.keys(counts).filter(function (k) { return k !== 'all'; }).sort()
        );
        if (activeFaultFilter !== 'all' && !counts[activeFaultFilter]) {
          activeFaultFilter = 'all';
        }

        var keySet = new Set(keys);
        filterBtnMap.forEach(function (entry, key) {
          if (!keySet.has(key)) {
            if (entry.btn.parentNode) entry.btn.parentNode.removeChild(entry.btn);
            filterBtnMap.delete(key);
          }
        });

        keys.forEach(function (ft, idx) {
          var entry = filterBtnMap.get(ft);
          if (!entry) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn flt-btn';
            btn.setAttribute('data-flt', ft);
            btn.addEventListener('click', function () {
              activeFaultFilter = ft;
              reconcileFiltersAndCounts();
            });
            entry = { btn: btn };
            filterBtnMap.set(ft, entry);
            filtersEl.insertBefore(btn, filtersEl.children[idx] || null);
          } else if (filtersEl.children[idx] !== entry.btn) {
            filtersEl.insertBefore(entry.btn, filtersEl.children[idx] || null);
          }
          var lbl = ft === 'all' ? '全部' : faultLabel(ft);
          setTextIfChanged(entry.btn, lbl + ' (' + (counts[ft] || 0) + ')');
          var pressed = activeFaultFilter === ft ? 'true' : 'false';
          if (entry.btn.getAttribute('aria-pressed') !== pressed) {
            entry.btn.setAttribute('aria-pressed', pressed);
          }
        });

        /* Update OWASP summary bar */
        var owaspKeys = Object.keys(owaspCounts).sort();
        if (!owaspKeys.length) {
          if (!owaspSummaryBar.hidden) owaspSummaryBar.hidden = true;
        } else {
          if (owaspSummaryBar.hidden) owaspSummaryBar.hidden = false;
          var owaspSig = owaspKeys.map(function (k) { return k + ':' + owaspCounts[k]; }).join('|');
          if (owaspSummaryTags.dataset.sig !== owaspSig) {
            owaspSummaryTags.dataset.sig = owaspSig;
            owaspSummaryTags.textContent = '';
            owaspKeys.forEach(function (code) {
              var sp = document.createElement('span');
              sp.className = 'badge mono accent';
              sp.textContent = code + ' (' + owaspCounts[code] + ')';
              owaspSummaryTags.appendChild(sp);
            });
          }
        }

        /* Toggle visibility in-place without rebuilding any DOM card */
        var visibleCount = 0;
        eventOrder.forEach(function (eid) {
          var rec = eventNodeMap.get(eid);
          if (!rec) return;
          var vis = matchesFilters(rec.data);
          if (rec.el.hidden !== !vis) {
            rec.el.hidden = !vis;
          }
          if (vis) visibleCount++;
        });

        setTextIfChanged(evtCountEl, '显示 ' + visibleCount + ' / ' + eventOrder.length);
        updateEventKpi();

        if (!visibleCount) {
          if (!eventOrder.length) {
            setTextIfChanged(
              eventEmptyEl,
              connState === 'LOCKED'
                ? '控制面未解锁，已静默等待鉴权（0 后台轮询请求）。'
                : '等待代理流量命中故障规则，或点击上方「发送演练探针」立即体验。'
            );
          } else {
            setTextIfChanged(eventEmptyEl, '当前筛选条件下无匹配事件，请调整筛选标签或搜索关键字。');
          }
          if (eventEmptyEl.hidden) eventEmptyEl.hidden = false;
        } else {
          if (!eventEmptyEl.hidden) eventEmptyEl.hidden = true;
        }
      }

      function prependEvent(evt) {
        if (!evt || !evt.event_id || eventNodeMap.has(evt.event_id)) return false;
        var rec = createEventCard(evt);
        rec.el.hidden = !matchesFilters(evt);
        eventNodeMap.set(evt.event_id, rec);
        eventOrder.unshift(evt.event_id);
        eventListEl.insertBefore(rec.el, eventListEl.firstChild);

        while (eventOrder.length > MAX_EVENTS) {
          var dropId = eventOrder.pop();
          var dropRec = eventNodeMap.get(dropId);
          if (dropRec && dropRec.el.parentNode) dropRec.el.parentNode.removeChild(dropRec.el);
          eventNodeMap.delete(dropId);
        }
        return true;
      }

      function ingestLiveEvent(evt) {
        if (!evt || !evt.event_id) return;
        if (prependEvent(evt)) {
          totalRecordedCount = Math.max(totalRecordedCount + 1, eventOrder.length);
          reconcileFiltersAndCounts();
        }
      }

      function syncEventsFromServer(data) {
        if (!data) return;
        var list = data.events || [];
        if (data.total_recorded != null) {
          totalRecordedCount = data.total_recorded;
        }
        var serverIds = new Set();
        list.forEach(function (e) { if (e && e.event_id) serverIds.add(e.event_id); });

        /* Remove only events purged or evicted on server */
        var keptOrder = [];
        var removedAny = false;
        eventOrder.forEach(function (eid) {
          if (!serverIds.has(eid)) {
            var rec = eventNodeMap.get(eid);
            if (rec && rec.el.parentNode) rec.el.parentNode.removeChild(rec.el);
            eventNodeMap.delete(eid);
            removedAny = true;
          } else {
            keptOrder.push(eid);
          }
        });
        eventOrder = keptOrder;

        /* Server returns chronological oldest->newest; prepend unseen items in order so newest lands at top */
        var addedAny = false;
        list.forEach(function (evt) {
          if (prependEvent(evt)) addedAny = true;
        });

        if (addedAny || removedAny || list.length === 0) {
          reconcileFiltersAndCounts();
        } else {
          updateEventKpi();
        }
      }

      /* Cassette Tab */
      async function fetchCassette() {
        if (connState === 'LOCKED') return;
        try {
          var data = await apiFetch('/_toxi/cassette');
          renderCassette(data);
        } catch (err) {
          if (!err || !err.isAuth401) {
            cassetteMetaEl.textContent = '读取卡带失败：' + (err && err.message ? err.message : String(err));
          }
        }
      }

      function renderCassette(data) {
        if (!data || !data.configured) {
          setTextIfChanged(vcrTabCountEl, '0');
          cassetteMetaEl.textContent = '未配置 VCR 录播卡带';
          cassetteTableWrap.hidden = true;
          cassetteEmptyEl.hidden = false;
          return;
        }
        var count = data.count || 0;
        setTextIfChanged(vcrTabCountEl, String(count));
        var metaText = '文件：' + (data.filename || '-') + '  |  共 ' + count + ' 条录制';
        if (data.recovered_truncated_lines > 0) {
          metaText += '  |  已自愈截断尾行 ' + data.recovered_truncated_lines;
        }
        cassetteMetaEl.textContent = metaText;
        var entries = data.entries || [];
        cassetteTbody.textContent = '';
        if (!entries.length) {
          cassetteTableWrap.hidden = true;
          cassetteEmptyEl.textContent = 'VCR 卡带已挂载（' + (data.filename || '') + '），当前尚无录制条目。';
          cassetteEmptyEl.hidden = false;
          return;
        }
        entries.forEach(function (row) {
          var tr = document.createElement('tr');
          var cells = [
            { text: row.fingerprint || '-', cls: 'mono' },
            { text: row.protocol || '-', cls: 'mono' },
            { text: row.model || '-', cls: 'mono' },
            { text: row.stream ? 'SSE 流式' : 'JSON 同步', cls: '' },
            { text: String(row.status_code || 200), cls: 'mono' },
            { text: String(row.frames || 1), cls: 'mono' }
          ];
          cells.forEach(function (c) {
            var td = document.createElement('td');
            if (c.cls) td.className = c.cls;
            td.textContent = c.text;
            tr.appendChild(td);
          });
          cassetteTbody.appendChild(tr);
        });
        cassetteEmptyEl.hidden = true;
        cassetteTableWrap.hidden = false;
      }

      /* Fetch helpers */
      async function fetchScenario() {
        if (connState === 'LOCKED') return null;
        var data = await apiFetch('/_toxi/scenario');
        applyScenario(data);
        return data;
      }

      async function fetchEventsIncremental() {
        if (connState === 'LOCKED') return null;
        var data = await apiFetch('/_toxi/events?limit=' + MAX_EVENTS);
        syncEventsFromServer(data);
        return data;
      }

      function scheduleScenarioSync(delayMs) {
        if (connState === 'LOCKED' || connState === 'PAUSED') return;
        if (scenarioDebounceTimer) clearTimeout(scenarioDebounceTimer);
        scenarioDebounceTimer = setTimeout(function () {
          scenarioDebounceTimer = null;
          fetchScenario().catch(function () {});
        }, delayMs || 350);
      }

      /* Exponential Backoff & Transport Layer */
      function scheduleReconnect(reason) {
        stopTransport();
        if (connState === 'LOCKED' || connState === 'PAUSED') return;
        if (backoffStep >= BACKOFF_MS.length) {
          setConnState('ERROR', '连接中断');
          showError((reason || '实时连接中断') + '，已停止自动重试，请点击「重试连接」。', true);
          return;
        }
        var wait = BACKOFF_MS[backoffStep++];
        setConnState('ERROR', '重试中');
        showError((reason || '连接中断') + '，' + Math.round(wait / 1000) + ' 秒后自动重连...', true);
        backoffTimer = setTimeout(function () {
          backoffTimer = null;
          if (connState !== 'PAUSED' && connState !== 'LOCKED') {
            connectLive();
          }
        }, wait);
      }

      function startFallbackPolling() {
        if (pollTimer) clearInterval(pollTimer);
        setConnState('LIVE', '实时在线');
        pollTimer = setInterval(function () {
          if (connState !== 'LIVE' || document.hidden) return;
          Promise.all([fetchScenario(), fetchEventsIncremental()]).catch(function (err) {
            if (err && err.isAuth401) return;
            scheduleReconnect('轮询拉取失败');
          });
        }, 2000);
      }

      function startLightReconcile() {
        if (reconcileTimer) clearInterval(reconcileTimer);
        reconcileTimer = setInterval(function () {
          if (connState !== 'LIVE' || document.hidden) return;
          fetchScenario().catch(function () {});
        }, 6000);
      }

      function openNativeEventSource() {
        var es = new EventSource('/_toxi/stream');
        eventSource = es;
        es.addEventListener('scenario', function (ev) {
          backoffStep = 0;
          setConnState('LIVE', '实时在线 SSE');
          try { applyScenario(JSON.parse(ev.data)); } catch (e) {}
        });
        es.addEventListener('injection', function (ev) {
          try {
            ingestLiveEvent(JSON.parse(ev.data));
            scheduleScenarioSync(350);
          } catch (e) {}
        });
        es.onerror = function () {
          if (connState === 'PAUSED' || connState === 'LOCKED') return;
          if (eventSource === es) {
            try { es.close(); } catch (e) {}
            eventSource = null;
          }
          scheduleReconnect('SSE 实时通道断开');
        };
        startLightReconcile();
      }

      async function openAuthenticatedFetchStream() {
        var ctrl = new AbortController();
        fetchStreamAbort = ctrl;
        try {
          var res = await fetch('/_toxi/stream', {
            headers: authHeaders(false),
            signal: ctrl.signal
          });
          if (res.status === 401) {
            enterLockedState('控制令牌失效（HTTP 401），已断开实时流，请重新解锁。');
            return;
          }
          if (!res.ok || !res.body || !res.body.getReader) {
            startFallbackPolling();
            return;
          }
          backoffStep = 0;
          setConnState('LIVE', '实时在线 SSE');
          startLightReconcile();

          var reader = res.body.getReader();
          var decoder = new TextDecoder('utf-8');
          var buffer = '';

          while (true) {
            var step = await reader.read();
            if (step.done) break;
            buffer += decoder.decode(step.value, { stream: true }).replace(/\r\n/g, '\n');
            var sepIdx;
            while ((sepIdx = buffer.indexOf('\n\n')) !== -1) {
              var block = buffer.slice(0, sepIdx);
              buffer = buffer.slice(sepIdx + 2);
              dispatchSseBlock(block);
            }
          }
          if (!ctrl.signal.aborted && connState === 'LIVE') {
            scheduleReconnect('已鉴权 SSE 流结束');
          }
        } catch (err) {
          if (ctrl.signal.aborted || connState === 'PAUSED' || connState === 'LOCKED') return;
          startFallbackPolling();
        }
      }

      function dispatchSseBlock(block) {
        var evType = 'message';
        var dataLines = [];
        block.split('\n').forEach(function (line) {
          if (!line || line.charAt(0) === ':') return;
          if (line.indexOf('event:') === 0) {
            evType = line.slice(6).trim();
          } else if (line.indexOf('data:') === 0) {
            dataLines.push(line.slice(5).replace(/^ /, ''));
          }
        });
        if (!dataLines.length) return;
        var payloadStr = dataLines.join('\n');
        try {
          var obj = JSON.parse(payloadStr);
          if (evType === 'scenario') {
            applyScenario(obj);
          } else if (evType === 'injection') {
            ingestLiveEvent(obj);
            scheduleScenarioSync(350);
          }
        } catch (e) {}
      }

      async function connectLive() {
        if (AUTH_REQUIRED && !getToken()) {
          enterLockedState();
          return;
        }
        stopTransport();
        setConnState('CONNECTING', '连接中');
        showError('', false);

        try {
          var hydrated = await Promise.all([
            apiFetch('/_toxi/scenario'),
            apiFetch('/_toxi/events?limit=' + MAX_EVENTS),
            apiFetch('/_toxi/cassette')
          ]);
          backoffStep = 0;
          applyScenario(hydrated[0]);
          syncEventsFromServer(hydrated[1]);
          renderCassette(hydrated[2]);
          syncUndoButton();

          if (!AUTH_REQUIRED && typeof window.EventSource === 'function') {
            openNativeEventSource();
          } else if (AUTH_REQUIRED) {
            openAuthenticatedFetchStream();
          } else {
            startFallbackPolling();
          }
        } catch (err) {
          if (err && err.isAuth401) return;
          scheduleReconnect(err && err.message ? err.message : '无法连接控制面');
        }
      }

      /* Built-in 1-Click Live Probe Bar */
      function syncProbeStreamState() {
        var isMcp = probeProtocolEl.value === 'mcp';
        probeStreamEl.disabled = isMcp;
        if (isMcp) probeStreamEl.checked = false;
      }
      probeProtocolEl.addEventListener('change', syncProbeStreamState);
      syncProbeStreamState();

      probeSendBtn.addEventListener('click', async function () {
        if (connState === 'LOCKED') return;
        var protocol = probeProtocolEl.value;
        var faultCase = probeCaseEl.value;
        var isStream = protocol !== 'mcp' && probeStreamEl.checked;
        var meta = FAULT_META[faultCase] || {};
        var body = {
          protocol: protocol,
          case: faultCase,
          stream: isStream,
          prompt: meta.probePrompt || '提取报销发票 JSON',
          tool_name: 'execute_payout'
        };
        probeSendBtn.disabled = true;
        try {
          var res = await apiFetch('/_toxi/probe', {
            method: 'POST',
            body: JSON.stringify(body)
          });
          var faults = (res && res.faults) || [];
          if (res && res.injected) {
            showToast('探针已触发注入：' + faults.join(', ') + ' (HTTP ' + res.http_status + ')');
          } else {
            showToast('探针返回 HTTP ' + (res ? res.http_status : 200) + '，当前无启用规则命中该协议/场景');
          }
          if (connState !== 'LIVE' || (!eventSource && !fetchStreamAbort)) {
            await Promise.all([fetchScenario(), fetchEventsIncremental()]);
          } else {
            scheduleScenarioSync(150);
          }
        } catch (err) {
          if (!err || !err.isAuth401) {
            showError('发送探针失败：' + (err && err.message ? err.message : String(err)), false);
          }
        } finally {
          probeSendBtn.disabled = (connState === 'LOCKED');
        }
      });

      /* Add Rule Form Drawer */
      FAULT_ORDER.forEach(function (ft) {
        var opt = document.createElement('option');
        opt.value = ft;
        opt.textContent = faultLabel(ft) + ' (' + ft + ')';
        newRuleFaultEl.appendChild(opt);
      });

      function fillDefaultNewRuleParams() {
        var meta = FAULT_META[newRuleFaultEl.value];
        if (!meta) return;
        newRuleStageEl.value = meta.stage || 'llm_response';
        newRuleParamsEl.value = JSON.stringify(meta.defaultParams || {}, null, 2);
        validateNewRuleJson();
      }

      function validateNewRuleJson() {
        try {
          var obj = JSON.parse(newRuleParamsEl.value);
          if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
            throw new Error('根对象必须为 JSON Object');
          }
          newRuleStatusEl.textContent = 'JSON 格式有效';
          newRuleStatusEl.className = 'form-status';
          return obj;
        } catch (err) {
          newRuleStatusEl.textContent = 'JSON 校验错误：' + err.message;
          newRuleStatusEl.className = 'form-status is-error';
          return null;
        }
      }

      newRuleFaultEl.addEventListener('change', fillDefaultNewRuleParams);
      newRuleParamsEl.addEventListener('input', validateNewRuleJson);
      fillDefaultNewRuleParams();

      function toggleAddRuleDrawer(forceOpen) {
        var open = typeof forceOpen === 'boolean' ? forceOpen : addRuleDrawer.hidden;
        addRuleDrawer.hidden = !open;
        addRuleToggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (open) {
          if (!newRuleIdEl.value.trim()) {
            newRuleIdEl.value = 'rule-live-' + String(ruleNodeMap.size + 1).padStart(2, '0');
          }
          newRuleIdEl.focus();
        }
      }

      addRuleToggleBtn.addEventListener('click', function () { toggleAddRuleDrawer(); });
      addRuleCancelBtn.addEventListener('click', function () { toggleAddRuleDrawer(false); });

      addRuleDrawer.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        var ruleId = newRuleIdEl.value.trim();
        if (!ruleId) {
          newRuleStatusEl.textContent = '请填写规则 ID';
          newRuleStatusEl.className = 'form-status is-error';
          return;
        }
        var paramsObj = validateNewRuleJson();
        if (!paramsObj) return;

        var probVal = Number(newRuleProbEl.value);
        if (isNaN(probVal) || probVal < 0 || probVal > 100) {
          newRuleStatusEl.textContent = '触发概率必须在 0 至 100 之间';
          newRuleStatusEl.className = 'form-status is-error';
          return;
        }

        var payload = {
          id: ruleId,
          fault_type: newRuleFaultEl.value,
          target_stage: newRuleStageEl.value,
          enabled: true,
          probability: Math.round(probVal) / 100,
          params: paramsObj
        };
        var toolVal = newRuleToolEl.value.trim();
        if (toolVal) payload.match_tool = toolVal;
        var hdrRaw = newRuleHeaderEl.value.trim();
        if (hdrRaw) {
          var eqIdx = hdrRaw.indexOf('=');
          if (eqIdx > 0) {
            var hObj = {};
            hObj[hdrRaw.slice(0, eqIdx).trim()] = hdrRaw.slice(eqIdx + 1).trim();
            payload.match_header = hObj;
          }
        }

        var submitBtn = document.getElementById('add-rule-submit');
        submitBtn.disabled = true;
        try {
          await createRule(payload, false);
          newRuleIdEl.value = '';
          newRuleToolEl.value = '';
          newRuleHeaderEl.value = '';
          toggleAddRuleDrawer(false);
        } catch (err) {
          if (!err || !err.isAuth401) {
            newRuleStatusEl.textContent = '创建失败：' + (err && err.message ? err.message : String(err));
            newRuleStatusEl.className = 'form-status is-error';
          }
        } finally {
          submitBtn.disabled = false;
        }
      });

      /* Multi-Tab Inspector Switching */
      function selectTab(name) {
        activeTab = name;
        var isEvents = name === 'events';
        tabEventsBtn.setAttribute('aria-selected', isEvents ? 'true' : 'false');
        tabCassetteBtn.setAttribute('aria-selected', isEvents ? 'false' : 'true');
        panelEventsEl.hidden = !isEvents;
        panelCassetteEl.hidden = isEvents;
        if (!isEvents && connState !== 'LOCKED') {
          fetchCassette();
        }
      }

      tabEventsBtn.addEventListener('click', function () { selectTab('events'); });
      tabCassetteBtn.addEventListener('click', function () { selectTab('cassette'); });
      cassetteRefreshBtn.addEventListener('click', function () { fetchCassette(); });

      /* Search & Channel Filters */
      evtSearchEl.addEventListener('input', function () {
        searchKeyword = evtSearchEl.value.trim().toLowerCase();
        reconcileFiltersAndCounts();
      });
      channelFilterEl.addEventListener('change', function () {
        activeChannelFilter = channelFilterEl.value;
        reconcileFiltersAndCounts();
      });

      /* Export Filtered Events as JSONL (client-side Blob, zero network) */
      exportJsonlBtn.addEventListener('click', function () {
        var rows = [];
        eventOrder.forEach(function (eid) {
          var rec = eventNodeMap.get(eid);
          if (rec && matchesFilters(rec.data)) {
            rows.push(JSON.stringify(rec.data));
          }
        });
        if (!rows.length) {
          showToast('当前没有可导出的匹配事件');
          return;
        }
        var blob = new Blob([rows.join('\n') + '\n'], { type: 'application/x-ndjson;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'toxillm-live-events-' + new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '.jsonl';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        showToast('已导出 ' + rows.length + ' 条事件为 JSONL');
      });

      /* Topbar & Inline Confirm Actions */
      undoBtn.addEventListener('click', function () { performUndo(); });

      streamToggleBtn.addEventListener('click', function () {
        if (connState === 'LOCKED') return;
        if (connState === 'PAUSED') {
          connectLive();
          showToast('已恢复实时监听');
        } else {
          stopTransport();
          setConnState('PAUSED');
          showToast('已暂停实时监听');
        }
      });

      resetBtn.addEventListener('click', function () {
        if (connState === 'LOCKED') return;
        openConfirm('确认重置所有规则的序列计数并清空已记录事件？', '确认重置', async function () {
          await apiFetch('/_toxi/reset', { method: 'POST' });
          totalRecordedCount = 0;
          await Promise.all([fetchScenario(), fetchEventsIncremental()]);
          showToast('已重置规则序列计数与事件日志');
        });
      });

      clearBtn.addEventListener('click', function () {
        if (connState === 'LOCKED') return;
        openConfirm('确认清空当前事件日志？（规则序列计数保持不变）', '确认清空', async function () {
          await apiFetch('/_toxi/events', { method: 'DELETE' });
          await fetchEventsIncremental();
          showToast('已清空事件日志');
        });
      });

      confirmOkBtn.addEventListener('click', async function () {
        var fn = pendingConfirm;
        closeConfirm();
        if (!fn) return;
        try {
          await fn();
        } catch (err) {
          if (!err || !err.isAuth401) {
            showError('操作失败：' + (err && err.message ? err.message : String(err)), false);
          }
        }
      });

      confirmCancelBtn.addEventListener('click', closeConfirm);

      retryBtn.addEventListener('click', function () {
        backoffStep = 0;
        connectLive();
      });

      function submitToken() {
        var val = tokenInput.value.trim();
        if (!val) {
          authMsg.textContent = '请输入有效的 --control-token 控制令牌。';
          tokenInput.focus();
          return;
        }
        setToken(val);
        backoffStep = 0;
        connectLive();
      }
      tokenSaveBtn.addEventListener('click', submitToken);
      tokenInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          submitToken();
        }
      });

      /* Theme Toggle + localStorage Persistence */
      function effectiveTheme() {
        var explicit = root.getAttribute('data-theme');
        if (explicit === 'dark' || explicit === 'light') return explicit;
        return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }
      function syncThemeUi() {
        themeLabel.textContent = effectiveTheme() === 'dark' ? '浅色模式' : '深色模式';
      }
      syncThemeUi();
      themeBtn.addEventListener('click', function () {
        var next = effectiveTheme() === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
        syncThemeUi();
      });

      /* Global Shortcuts: Ctrl+Z Undo & Escape Close Confirm */
      document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && !confirmBar.hidden) {
          ev.preventDefault();
          closeConfirm();
          return;
        }
        if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === 'z') {
          var active = document.activeElement;
          var tag = active && active.tagName ? active.tagName.toLowerCase() : '';
          var type = active && active.type ? active.type.toLowerCase() : '';
          if (tag === 'textarea' || (tag === 'input' && type !== 'range' && type !== 'checkbox' && type !== 'button')) {
            return;
          }
          if (undoStack.length && connState !== 'LOCKED') {
            ev.preventDefault();
            performUndo();
          }
        }
      });

      window.addEventListener('pagehide', stopTransport);
      window.addEventListener('beforeunload', stopTransport);

      /* Boot: Strictly auth-aware, ZERO requests when AUTH_REQUIRED && !getToken() */
      reconcileFiltersAndCounts();
      syncUndoButton();
      if (AUTH_REQUIRED && !getToken()) {
        enterLockedState();
      } else {
        connectLive();
      }
    })();
  </script>
</body>
</html>
"""


def render_live_observer_html(*, version: str = "3.0.0", auth_required: bool = False) -> str:
    """Return a self-contained HTML Live Chaos Workbench 3.0 control console."""
    auth_flag = "true" if auth_required else "false"
    ver = html.escape(version, quote=True)
    tokens_css = _load_shared_tokens_css()
    return (
        _LIVE_WORKBENCH_TEMPLATE
        .replace("__TOKENS_CSS__", tokens_css)
        .replace("__LIVE_CSS__", _LIVE_WORKBENCH_CSS)
        .replace("__VERSION__", ver)
        .replace("__AUTH_REQUIRED__", auth_flag)
    )
