import type { ScanResponse } from "../types";

interface Props {
  result: ScanResponse;
}

function verdictTone(verdict: ScanResponse["verdict"]): "safe" | "suspicious" | "malicious" {
  if (verdict === "Malicious") return "malicious";
  if (verdict === "Suspicious") return "suspicious";
  return "safe";
}

function formatLabel(val: string): string {
  return val
    .split("_")
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : ""))
    .join(" ");
}

export function ScanResultCard({ result }: Props) {
  const tone = verdictTone(result.verdict);
  const totalMasked =
    result.redaction_summary.emails_masked +
    result.redaction_summary.phones_masked +
    result.redaction_summary.ids_masked +
    result.redaction_summary.names_masked;

  const hasAuth =
    result.auth_signals.spf ||
    result.auth_signals.dkim ||
    result.auth_signals.dmarc ||
    result.auth_signals.reply_to_mismatch ||
    result.auth_signals.return_path_mismatch;

  return (
    <section className="pg-result">
      <div className={`pg-verdict-row tone-${tone}`}>
        <div className="pg-verdict-left">
          <span className={`pg-verdict-word tone-${tone}`}>{result.verdict}</span>
          <span className="pg-sep">/</span>
          <span className="pg-verdict-cat">{formatLabel(result.threat_category)}</span>
          <span className="pg-verdict-meta mono">
            {result.model} · {result.mode}
          </span>
        </div>

        <dl className="pg-verdict-nums mono">
          <div>
            <dt>Risk</dt>
            <dd>{result.risk_score.toFixed(2)} / 4.00</dd>
          </div>
          <div>
            <dt>P(threat)</dt>
            <dd>{result.is_malicious_prob.toFixed(2)}</dd>
          </div>
          <div>
            <dt>Conf.</dt>
            <dd>{result.confidence.toFixed(2)}</dd>
          </div>
          <div>
            <dt>Latency</dt>
            <dd>{result.latency_ms.toFixed(0)} ms</dd>
          </div>
        </dl>
      </div>

      {result.signals.length > 0 && (
        <div className="pg-block">
          <div className="pg-block-label">
            <span>Signal Breakdown</span>
            <span className="mono">
              {result.signals.filter((s) => s.triggered).length} of {result.signals.length} &gt;= 0.50
            </span>
          </div>
          <table className="pg-table pg-booktabs">
            <thead>
              <tr>
                <th>Signal</th>
                <th className="num">Probability</th>
                <th className="rule-col" aria-hidden="true" />
                <th className="num">State</th>
              </tr>
            </thead>
            <tbody>
              {result.signals.map((sig) => (
                <tr key={sig.key}>
                  <td>{sig.label}</td>
                  <td className={`num mono ${sig.triggered ? "tone-malicious-text" : ""}`}>
                    {sig.probability.toFixed(2)}
                  </td>
                  <td className="rule-col">
                    <div className="pg-tufte-rule">
                      <span
                        className={sig.triggered ? "is-hot" : ""}
                        style={{ width: `${Math.round(sig.probability * 100)}%` }}
                      />
                    </div>
                  </td>
                  <td className={`num mono ${sig.triggered ? "tone-malicious-text" : "pg-muted"}`}>
                    {sig.triggered ? "Triggered" : "Clear"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(hasAuth || result.urls_detected.length > 0 || result.spam_triage) && (
        <div className="pg-block">
          <div className="pg-block-label">
            <span>Extracted Technical Context</span>
          </div>
          <div className="pg-kv-list mono">
            {result.spam_triage && (
              <div className="pg-kv-row">
                <span className="pg-muted">Spam Triage</span>
                <span className={result.spam_triage.recommend_inbox_recovery ? "tone-safe-text" : ""}>
                  {result.spam_triage.reason || formatLabel(result.spam_triage.category)} (
                  {Math.round(result.spam_triage.confidence * 100)}%)
                  {result.moved_to_inbox ? " · Moved to Inbox" : ""}
                </span>
              </div>
            )}
            {hasAuth && (
              <div className="pg-kv-row">
                <span className="pg-muted">Auth</span>
                <span>
                  {[
                    result.auth_signals.spf ? `SPF=${result.auth_signals.spf}` : null,
                    result.auth_signals.dkim ? `DKIM=${result.auth_signals.dkim}` : null,
                    result.auth_signals.dmarc ? `DMARC=${result.auth_signals.dmarc}` : null,
                    result.auth_signals.reply_to_mismatch ? "Reply-To mismatch" : null,
                    result.auth_signals.return_path_mismatch ? "Return-Path mismatch" : null,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
              </div>
            )}
            {result.urls_detected.map((u) => {
              const flags = [
                u.display_text_mismatch ? "href mismatch" : null,
                u.has_userinfo_at ? "@ userinfo spoof" : null,
                u.is_punycode ? "punycode" : null,
                u.has_brand_subdomain ? "brand subdomain" : null,
                u.has_unusual_port ? "unusual port" : null,
                u.is_form_action ? "form action" : null,
                u.is_shortener ? "shortener" : null,
                u.is_ip_literal ? "IP literal" : null,
              ]
                .filter(Boolean)
                .join(", ");
              return (
                <div className="pg-kv-row" key={u.url}>
                  <span className="pg-muted">URL</span>
                  <span className={flags ? "tone-suspicious-text" : ""}>
                    {u.url}
                    {flags ? ` (${flags})` : ""}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="pg-telemetry mono">
        <span>Tokens: {result.input_tokens} in / {result.output_tokens} out</span>
        <span>Cost: ${result.estimated_cost_usd.toFixed(6)}</span>
        <span>
          PII Masking: {result.redaction_summary.enabled ? `${totalMasked} masked` : "Disabled"}
        </span>
      </div>
    </section>
  );
}
