import { useState } from "react";
import type { BenchmarkRun, ModelBenchmarkMetrics } from "../types";

interface Props {
  runs: BenchmarkRun[];
  onRefresh: () => void;
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

interface PlotRow {
  label: string;
  meanMs: number;
  p95Ms: number;
  costPer1k: number;
}

function TufteLatencyPlot({ rows }: { rows: PlotRow[] }) {
  const width = 760;
  const labelW = 195;
  const rightPad = 95;
  const plotW = width - labelW - rightPad;
  const rowH = 34;
  const topPad = 18;
  const axisY = topPad + rows.length * rowH + 8;
  const height = axisY + 28;
  const maxVal = Math.max(100, ...rows.map((r) => r.p95Ms || r.meanMs));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => Math.round(maxVal * t));

  return (
    <svg className="pg-svg-plot" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Latency mean and p95 comparison">
      {ticks.map((tick) => {
        const x = labelW + (tick / maxVal) * plotW;
        return (
          <g key={tick}>
            <line x1={x} y1={topPad} x2={x} y2={axisY} stroke="#232329" strokeWidth="1" />
            <text x={x} y={axisY + 16} textAnchor="middle" className="pg-svg-tick">
              {tick >= 1000 ? `${(tick / 1000).toFixed(1)}s` : `${tick}ms`}
            </text>
          </g>
        );
      })}
      <line x1={labelW} y1={axisY} x2={labelW + plotW} y2={axisY} stroke="#3f3f46" strokeWidth="1" />

      {rows.map((r, idx) => {
        const y = topPad + idx * rowH + rowH / 2;
        const xMean = labelW + (r.meanMs / maxVal) * plotW;
        const xP95 = labelW + (r.p95Ms / maxVal) * plotW;
        const isLlm = r.label.includes("llm");
        const color = isLlm ? "#f87171" : "#ededef";
        return (
          <g key={r.label}>
            <text x={labelW - 12} y={y + 4} textAnchor="end" className="pg-svg-label">
              {r.label}
            </text>
            <line x1={labelW} y1={y} x2={xP95} y2={y} stroke="#3f3f46" strokeWidth="1.5" strokeDasharray="2 2" />
            <line x1={labelW} y1={y} x2={xMean} y2={y} stroke={color} strokeWidth="2.5" />
            <circle cx={xMean} cy={y} r="3.5" fill={color} />
            <circle cx={xP95} cy={y} r="2.5" fill="#71717a" />
            <text x={xP95 + 8} y={y + 4} className="pg-svg-val">
              {r.meanMs.toFixed(0)} ms
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function TufteCostPlot({ rows }: { rows: PlotRow[] }) {
  const width = 760;
  const labelW = 195;
  const rightPad = 95;
  const plotW = width - labelW - rightPad;
  const rowH = 34;
  const topPad = 18;
  const axisY = topPad + rows.length * rowH + 8;
  const height = axisY + 28;
  const maxVal = Math.max(0.01, ...rows.map((r) => r.costPer1k));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => maxVal * t);

  return (
    <svg className="pg-svg-plot" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Cost per 1000 messages comparison">
      {ticks.map((tick, i) => {
        const x = labelW + (tick / maxVal) * plotW;
        return (
          <g key={i}>
            <line x1={x} y1={topPad} x2={x} y2={axisY} stroke="#232329" strokeWidth="1" />
            <text x={x} y={axisY + 16} textAnchor="middle" className="pg-svg-tick">
              ${tick.toFixed(3)}
            </text>
          </g>
        );
      })}
      <line x1={labelW} y1={axisY} x2={labelW + plotW} y2={axisY} stroke="#3f3f46" strokeWidth="1" />

      {rows.map((r, idx) => {
        const y = topPad + idx * rowH + rowH / 2;
        const xVal = labelW + (r.costPer1k / maxVal) * plotW;
        return (
          <g key={r.label}>
            <text x={labelW - 12} y={y + 4} textAnchor="end" className="pg-svg-label">
              {r.label}
            </text>
            <line x1={labelW} y1={y} x2={xVal} y2={y} stroke="#a1a1aa" strokeWidth="2.5" />
            <circle cx={xVal} cy={y} r="3.5" fill="#ededef" />
            <text x={xVal + 8} y={y + 4} className="pg-svg-val">
              ${r.costPer1k.toFixed(4)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function BenchmarkView({ runs, onRefresh }: Props) {
  const [selectedId, setSelectedId] = useState<string>(runs[0]?.id ?? "");
  const activeRun = runs.find((r) => r.id === selectedId) ?? runs[0];

  if (!activeRun) {
    return (
      <div className="pg-empty-line">
        <p className="pg-muted">
          No benchmark runs recorded yet. Execute <code>benchmarks/run_benchmark.py</code> and
          refresh.
        </p>
        <button className="pg-btn pg-btn-ghost" onClick={onRefresh}>
          Refresh
        </button>
      </div>
    );
  }

  const allEntries = Object.entries(activeRun.summary_metrics) as [string, ModelBenchmarkMetrics][];
  const validEntries = allEntries.filter(([, m]) => m.evaluated_count > 0);
  const skippedCount = allEntries.length - validEntries.length;

  const plotRows: PlotRow[] = validEntries.map(([key, m]) => ({
    label: key,
    meanMs: m.latency_mean_ms ?? 0,
    p95Ms: m.latency_p95_ms ?? 0,
    costPer1k: m.cost_per_1k_usd ?? 0,
  }));

  const handleExportCsv = () => {
    const cols = [
      "model_key",
      "evaluated_count",
      "accuracy",
      "precision",
      "recall",
      "f1",
      "false_positive_rate",
      "brier_score",
      "ece",
      "latency_mean_ms",
      "latency_p50_ms",
      "latency_p95_ms",
      "avg_input_tokens",
      "avg_output_tokens",
      "cost_per_1k_usd",
    ];
    const lines = [cols.join(",")];
    for (const [key, m] of validEntries) {
      const row = cols.map((c) =>
        c === "model_key" ? key : String((m as unknown as Record<string, unknown>)[c] ?? ""),
      );
      lines.push(row.join(","));
    }
    downloadFile(`${activeRun.id}.csv`, lines.join("\n"), "text/csv");
  };

  return (
    <div className="pg-stack">
      <div className="pg-bench-bar">
        <select
          aria-label="Select benchmark run"
          className="pg-select"
          value={activeRun.id}
          onChange={(e) => setSelectedId(e.target.value)}
        >
          {runs.map((r) => (
            <option key={r.id} value={r.id}>
              {r.name} (n={r.sample_count}) · {new Date(r.created_at).toLocaleDateString()}
            </option>
          ))}
        </select>
        <div className="pg-bench-actions">
          <button className="pg-btn pg-btn-ghost" onClick={onRefresh}>
            Refresh
          </button>
          <button className="pg-btn pg-btn-ghost" onClick={handleExportCsv}>
            CSV
          </button>
          <button
            className="pg-btn pg-btn-ghost"
            onClick={() =>
              downloadFile(
                `${activeRun.id}.json`,
                JSON.stringify(activeRun, null, 2),
                "application/json",
              )
            }
          >
            JSON
          </button>
        </div>
      </div>

      {skippedCount > 0 && (
        <p className="pg-note-line">
          {skippedCount} unauthenticated legacy slot(s) omitted from this historical run.
        </p>
      )}

      <div className="pg-block">
        <div className="pg-block-label">
          <span>Evaluation Summary ({activeRun.dataset_name})</span>
          <span className="mono">n = {activeRun.sample_count}</span>
        </div>
        <div className="pg-table-scroll">
          <table className="pg-table pg-booktabs">
            <thead>
              <tr>
                <th>Model</th>
                <th className="num">N</th>
                <th className="num">Acc</th>
                <th className="num">F1</th>
                <th className="num">FPR</th>
                <th className="num">Brier</th>
                <th className="num">ECE</th>
                <th className="num">Mean ms</th>
                <th className="num">p95 ms</th>
                <th className="num">Cost / 1k</th>
              </tr>
            </thead>
            <tbody>
              {validEntries.map(([key, m]) => (
                <tr key={key}>
                  <td className="mono">{key}</td>
                  <td className="num mono">{m.evaluated_count}</td>
                  <td className="num mono">{m.accuracy?.toFixed(3) ?? "-"}</td>
                  <td className="num mono">{m.f1?.toFixed(3) ?? "-"}</td>
                  <td className="num mono">{m.false_positive_rate?.toFixed(3) ?? "-"}</td>
                  <td className="num mono">{m.brier_score?.toFixed(4) ?? "-"}</td>
                  <td className="num mono">{m.ece?.toFixed(4) ?? "-"}</td>
                  <td className="num mono">{m.latency_mean_ms?.toFixed(0) ?? "-"}</td>
                  <td className="num mono">{m.latency_p95_ms?.toFixed(0) ?? "-"}</td>
                  <td className="num mono">
                    {m.cost_per_1k_usd !== undefined ? `$${m.cost_per_1k_usd.toFixed(4)}` : "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="pg-block">
        <div className="pg-block-label">
          <span>Latency Profile</span>
          <span className="mono pg-muted">solid = mean, dashed = p95</span>
        </div>
        <TufteLatencyPlot rows={plotRows} />
      </div>

      <div className="pg-block">
        <div className="pg-block-label">
          <span>Estimated Cost per 1,000 Messages</span>
          <span className="mono pg-muted">USD</span>
        </div>
        <TufteCostPlot rows={plotRows} />
      </div>
    </div>
  );
}
