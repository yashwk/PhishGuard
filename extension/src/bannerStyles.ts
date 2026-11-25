export const BANNER_SHADOW_CSS = `
:host {
  all: initial;
  display: block;
  margin: 8px 0 12px;
}

.pg-root {
  --bg: #ffffff;
  --bg-sub: #f4f4f5;
  --border: #e4e4e7;
  --text: #18181b;
  --muted: #71717a;
  --safe: #059669;
  --suspicious: #d97706;
  --malicious: #dc2626;
  font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--text);
  background: var(--bg);
  border: 1px solid var(--border);
  border-left: 3px solid var(--border);
  border-radius: 5px;
  padding: 8px 12px;
}

.pg-root[data-theme="dark"] {
  --bg: #141417;
  --bg-sub: #1c1c21;
  --border: #26262b;
  --text: #ededef;
  --muted: #a1a1aa;
  --safe: #34d399;
  --suspicious: #fbbf24;
  --malicious: #f87171;
}

.pg-root.tone-safe { border-left-color: var(--safe); }
.pg-root.tone-suspicious { border-left-color: var(--suspicious); }
.pg-root.tone-malicious,
.pg-root.tone-error { border-left-color: var(--malicious); }

.pg-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.pg-left,
.pg-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.pg-verdict { font-weight: 600; font-size: 13px; }
.pg-verdict.tone-safe { color: var(--safe); }
.pg-verdict.tone-suspicious { color: var(--suspicious); }
.pg-verdict.tone-malicious { color: var(--malicious); }
.pg-sep { color: var(--muted); }
.pg-cat { font-weight: 500; }

.pg-mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 11.5px;
  color: var(--muted);
}

.pg-btn {
  background: transparent;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 2px 8px;
  font: inherit;
  font-size: 11.5px;
  font-weight: 500;
  cursor: pointer;
}

.pg-btn:hover { background: var(--bg-sub); }
.pg-btn.is-active {
  border-color: var(--text);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.pg-details {
  margin-top: 9px;
  padding-top: 9px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pg-signal-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.pg-signal-table td { padding: 3px 4px; }
.pg-signal-table td.num {
  text-align: right;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  width: 54px;
}
.pg-signal-table td.hot { color: var(--malicious); font-weight: 600; }
.pg-rule-cell { width: 110px; }
.pg-rule { height: 2px; background: var(--border); width: 100%; }
.pg-rule > span { display: block; height: 100%; background: var(--muted); }
.pg-rule > span.hot { background: var(--malicious); }

.pg-urls {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: var(--suspicious);
  word-break: break-all;
}

.pg-foot {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11.5px;
  color: var(--muted);
}

.pg-fb-row { display: inline-flex; align-items: center; gap: 5px; }
`;

export const ROW_BADGE_SHADOW_CSS = `
:host {
  all: initial;
  display: inline-flex;
  align-items: center;
  vertical-align: middle;
  margin-right: 6px;
}

.pg-pill {
  --bg: #ffffff;
  --bg-hover: #f4f4f5;
  --border: #d4d4d8;
  --text: #3f3f46;
  --safe: #059669;
  --suspicious: #d97706;
  --malicious: #dc2626;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 18px;
  padding: 0 6px;
  border-radius: 3px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--text);
  font-family: Inter, system-ui, -apple-system, sans-serif;
  font-size: 10.5px;
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
  cursor: pointer;
}

.pg-pill[data-theme="dark"] {
  --bg: #141417;
  --bg-hover: #222227;
  --border: #2e2e36;
  --text: #a1a1aa;
  --safe: #34d399;
  --suspicious: #fbbf24;
  --malicious: #f87171;
}

.pg-pill:hover {
  background: var(--bg-hover);
}

.pg-pill.tone-safe {
  color: var(--safe);
  border-color: rgba(5, 150, 105, 0.35);
}

.pg-pill[data-theme="dark"].tone-safe {
  border-color: rgba(52, 211, 153, 0.32);
}

.pg-pill.tone-suspicious {
  color: var(--suspicious);
  border-color: rgba(217, 119, 6, 0.45);
}

.pg-pill[data-theme="dark"].tone-suspicious {
  border-color: rgba(251, 191, 36, 0.4);
}

.pg-pill.tone-malicious {
  color: var(--malicious);
  border-color: rgba(220, 38, 38, 0.5);
  font-weight: 600;
}

.pg-pill[data-theme="dark"].tone-malicious {
  border-color: rgba(248, 113, 113, 0.48);
}

.pg-pill.is-idle {
  opacity: 0;
  transition: opacity 0.12s ease;
}

:host(.is-row-hovered) .pg-pill.is-idle,
.pg-pill.is-loading {
  opacity: 1;
}
`;
