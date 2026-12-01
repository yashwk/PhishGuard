import { useCallback, useEffect, useState } from "react";
import {
  fetchBenchmarks,
  fetchHealth,
  fetchHistory,
  scanEmlFile,
  scanMultimodalFile,
  scanText,
  sendDemoGmail,
  submitFeedback,
} from "./api";
import { BenchmarkView } from "./components/BenchmarkView";
import { ScanResultCard } from "./components/ScanResultCard";
import type {
  BenchmarkRun,
  Channel,
  HealthResponse,
  HistoryItem,
  QuestionMode,
  ScanResponse,
} from "./types";

type Tab = "scanner" | "history" | "benchmarks";
type ModeChoice = QuestionMode | "compare";

const CHANNELS: { id: Channel; label: string }[] = [
  { id: "email_text", label: "Email" },
  { id: "email_eml", label: ".eml" },
  { id: "sms", label: "SMS" },
  { id: "multimodal", label: "Image / PDF" },
];

const PRESETS: Record<
  string,
  {
    label: string;
    channel: Channel;
    subject: string;
    senderDisplay: string;
    senderAddress: string;
    body: string;
  }
> = {
  phishing: {
    label: "Sample: Credential Phishing",
    channel: "email_text",
    subject: "Urgent: Action required to keep your Microsoft 365 access",
    senderDisplay: "IT Security Desk",
    senderAddress: "helpdesk@m365-auth-portal.org",
    body: "Dear John Doe, your corporate password expires in 2 hours. Confirm your credentials and MFA code at https://bit.ly/3m365verify to avoid mailbox suspension.",
  },
  bec: {
    label: "Sample: BEC Wire Fraud",
    channel: "email_text",
    subject: "Re: Confidential Vendor Wire - Today",
    senderDisplay: "Alex Mercer (CEO)",
    senderAddress: "exec.office.mercer@gmail.com",
    body: "Are you at your desk? I am tied up in board meetings. Please wire $24,500 to our new legal counsel account today and reply once initiated—do not call.",
  },
  spam: {
    label: "Sample: Promotional Spam",
    channel: "email_text",
    subject: "Claim your $500 VIP Partner Reward Voucher before midnight",
    senderDisplay: "Rewards Desk",
    senderAddress: "rewards@promo-claim-center.info",
    body: "Congratulations! Your email was selected for an exclusive $500 partner gift card. Tap https://promo-claim-center.info/redeem within 30 minutes to claim your prize or forfeit eligibility.",
  },
  smishing: {
    label: "Sample: SMS Smishing",
    channel: "sms",
    subject: "",
    senderDisplay: "",
    senderAddress: "+18005559921",
    body: "USPS Alert: Package #US8821 held due to $2.95 unpaid customs fee. Resolve immediately at https://usps-redelivery-fee.info/pay",
  },
  benign: {
    label: "Sample: Benign Email",
    channel: "email_text",
    subject: "Sprint 14 Release Notes & Retrospective",
    senderDisplay: "Priya Nair",
    senderAddress: "priya.nair@acme-corp.com",
    body: "Hi team, thanks for wrapping up the API latency benchmarks today. Retrospective is on Thursday at 10 AM in Room 3B. No action needed beforehand.",
  },
};

function formatEnumLabel(val: string): string {
  return val
    .split("_")
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : ""))
    .join(" ");
}

export function App() {
  const [tab, setTab] = useState<Tab>("scanner");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [benchmarks, setBenchmarks] = useState<BenchmarkRun[]>([]);

  const [channel, setChannel] = useState<Channel>("email_text");
  const [modeChoice, setModeChoice] = useState<ModeChoice>("rubric");
  const [maskPii, setMaskPii] = useState<boolean>(true);
  const [optionsOpen, setOptionsOpen] = useState<boolean>(false);
  const [presetKey, setPresetKey] = useState<string>("phishing");

  const [subject, setSubject] = useState(PRESETS.phishing.subject);
  const [senderDisplay, setSenderDisplay] = useState(PRESETS.phishing.senderDisplay);
  const [senderAddress, setSenderAddress] = useState(PRESETS.phishing.senderAddress);
  const [bodyText, setBodyText] = useState(PRESETS.phishing.body);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(false);
  const [sendingDemo, setSendingDemo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [demoNotice, setDemoNotice] = useState<string | null>(null);
  const [needsGmailReconnect, setNeedsGmailReconnect] = useState(false);
  const [results, setResults] = useState<ScanResponse[]>([]);

  const loadData = useCallback(async () => {
    const [h, hist, bench] = await Promise.all([
      fetchHealth().catch(() => null),
      fetchHistory().catch(() => []),
      fetchBenchmarks().catch(() => []),
    ]);
    if (h) setHealth(h);
    setHistory(hist);
    setBenchmarks(bench);
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const applyPreset = (key: string) => {
    setPresetKey(key);
    const p = PRESETS[key];
    if (!p) return;
    setChannel(p.channel);
    setSubject(p.subject);
    setSenderDisplay(p.senderDisplay);
    setSenderAddress(p.senderAddress);
    setBodyText(p.body);
    setSelectedFile(null);
    setError(null);
    setDemoNotice(null);
    setNeedsGmailReconnect(false);
  };

  const handleSendDemoGmail = async () => {
    setSendingDemo(true);
    setError(null);
    setDemoNotice(null);
    setNeedsGmailReconnect(false);
    try {
      if (!subject.trim() || !bodyText.trim()) {
        throw new Error("Subject and message body are required to send a demo email.");
      }
      const res = await sendDemoGmail({
        subject,
        sender_display: senderDisplay || undefined,
        body_text: bodyText,
      });
      setDemoNotice(`Sent to ${res.to} (${res.subject}). Open Gmail to test flagging.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to send demo email.";
      if (msg.toLowerCase().includes("gmail.send") || msg.toLowerCase().includes("not connected")) {
        setNeedsGmailReconnect(true);
      }
      setError(msg);
    } finally {
      setSendingDemo(false);
    }
  };

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setDemoNotice(null);
    setNeedsGmailReconnect(false);
    setResults([]);

    try {
      const modesToRun: QuestionMode[] =
        modeChoice === "compare" ? ["rubric", "direct"] : [modeChoice];

      if (channel === "multimodal") {
        if (!selectedFile) throw new Error("Select an image or PDF file.");
        const out = await Promise.all(
          modesToRun.map((m) => scanMultimodalFile(selectedFile, bodyText, m, maskPii)),
        );
        setResults(out);
      } else if (channel === "email_eml") {
        if (!selectedFile) throw new Error("Select a .eml file.");
        const out = await Promise.all(
          modesToRun.map((m) => scanEmlFile(selectedFile, "gemini_decision", m, maskPii)),
        );
        setResults(out);
      } else {
        if (!bodyText.trim()) throw new Error("Message body cannot be empty.");
        const basePayload = {
          channel,
          subject: channel === "sms" ? undefined : subject || undefined,
          sender_display: channel === "sms" ? undefined : senderDisplay || undefined,
          sender_address: senderAddress || undefined,
          body_text: bodyText,
          provider: "gemini_decision" as const,
          mask_pii: maskPii,
        };
        const out = await Promise.all(
          modesToRun.map((m) => scanText({ ...basePayload, mode: m })),
        );
        setResults(out);
      }
      const updatedHist = await fetchHistory().catch(() => history);
      setHistory(updatedHist);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleFeedback = async (
    scanId: string,
    feedback: "correct" | "false_positive" | "false_negative",
  ) => {
    await submitFeedback(scanId, feedback);
    setHistory((prev) =>
      prev.map((item) => (item.scan_id === scanId ? { ...item, user_feedback: feedback } : item)),
    );
  };

  const isGeminiReady = Boolean(health?.providers?.gemini_decision?.configured);

  return (
    <div className="pg-shell">
      <header className="pg-header">
        <div className="pg-title-row">
          <span className="pg-wordmark">PhishGuard</span>
          <span className="pg-status-text mono">
            <span className={`pg-dot-status ${isGeminiReady ? "ok" : "warn"}`} />
            gemini-decision-1 {isGeminiReady ? "ready" : "unconfigured"}
          </span>
        </div>

        <nav className="pg-tabs" aria-label="Views">
          <button
            type="button"
            className={tab === "scanner" ? "is-active" : ""}
            onClick={() => setTab("scanner")}
          >
            Scanner
          </button>
          <button
            type="button"
            className={tab === "history" ? "is-active" : ""}
            onClick={() => {
              setTab("history");
              void loadData();
            }}
          >
            History ({history.length})
          </button>
          <button
            type="button"
            className={tab === "benchmarks" ? "is-active" : ""}
            onClick={() => {
              setTab("benchmarks");
              void loadData();
            }}
          >
            Benchmarks ({benchmarks.length})
          </button>
        </nav>
      </header>

      {tab === "scanner" && (
        <main className="pg-stack">
          <form className="pg-composer" onSubmit={handleScan}>
            <div className="pg-composer-bar">
              <div className="pg-channel-tabs" role="tablist" aria-label="Input channel">
                {CHANNELS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    role="tab"
                    aria-selected={channel === c.id}
                    className={channel === c.id ? "is-active" : ""}
                    onClick={() => {
                      setChannel(c.id);
                      setError(null);
                      setDemoNotice(null);
                      setNeedsGmailReconnect(false);
                    }}
                  >
                    {c.label}
                  </button>
                ))}
              </div>

              <div className="pg-composer-tools">
                {(channel === "email_text" || channel === "sms") && (
                  <select
                    aria-label="Load sample message"
                    className="pg-select pg-select-compact"
                    value={presetKey}
                    onChange={(e) => applyPreset(e.target.value)}
                  >
                    {Object.entries(PRESETS).map(([k, p]) => (
                      <option key={k} value={k}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                )}

                <button
                  type="button"
                  className="pg-btn pg-btn-ghost pg-btn-compact"
                  aria-expanded={optionsOpen}
                  onClick={() => setOptionsOpen((v) => !v)}
                >
                  {modeChoice === "compare" ? "Rubric + Direct" : modeChoice} ·{" "}
                  {maskPii ? "PII masked" : "PII raw"}
                </button>
              </div>
            </div>

            {optionsOpen && (
              <div className="pg-drawer">
                <div className="pg-drawer-group">
                  <span className="pg-field-label">Single-Pass Mode</span>
                  <div className="pg-inline-opts">
                    {(
                      [
                        { id: "rubric", label: "Rubric (9 signals)" },
                        { id: "direct", label: "Direct (3 checks)" },
                        { id: "compare", label: "Compare Both" },
                      ] as const
                    ).map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        className={`pg-opt-btn ${modeChoice === m.id ? "is-active" : ""}`}
                        onClick={() => setModeChoice(m.id)}
                      >
                        {m.label}
                      </button>
                    ))}
                  </div>
                </div>

                <label className="pg-check-label">
                  <input
                    type="checkbox"
                    checked={maskPii}
                    onChange={(e) => setMaskPii(e.target.checked)}
                  />
                  <span>Mask personal emails, phones, IDs, and greeting names locally</span>
                </label>
              </div>
            )}

            <div className="pg-composer-body">
              {(channel === "email_eml" || channel === "multimodal") && (
                <label className="pg-file-row" htmlFor="file-upload">
                  <input
                    id="file-upload"
                    type="file"
                    accept={
                      channel === "email_eml" ? ".eml,message/rfc822" : "image/*,application/pdf"
                    }
                    onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                  />
                  <span className="pg-file-btn">Choose File</span>
                  <span className="mono pg-muted">
                    {selectedFile
                      ? `${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)`
                      : channel === "email_eml"
                        ? "Upload .eml (headers, auth & body parsed locally)"
                        : "Upload PNG, JPG, WebP, or PDF for native Gemini inspection"}
                  </span>
                </label>
              )}

              {(channel === "email_text" || channel === "sms") && (
                <div className="pg-meta-grid">
                  {channel === "email_text" && (
                    <div className="pg-span-full">
                      <label className="pg-field-label" htmlFor="subj">
                        Subject
                      </label>
                      <input
                        id="subj"
                        className="pg-input"
                        value={subject}
                        onChange={(e) => setSubject(e.target.value)}
                        placeholder="Subject line"
                      />
                    </div>
                  )}

                  {channel === "email_text" && (
                    <div>
                      <label className="pg-field-label" htmlFor="sender-disp">
                        Sender Name
                      </label>
                      <input
                        id="sender-disp"
                        className="pg-input"
                        value={senderDisplay}
                        onChange={(e) => setSenderDisplay(e.target.value)}
                        placeholder="Display name"
                      />
                    </div>
                  )}

                  <div className={channel === "sms" ? "pg-span-full" : ""}>
                    <label className="pg-field-label" htmlFor="sender-addr">
                      {channel === "sms" ? "Sender ID / Phone" : "Sender Address"}
                    </label>
                    <input
                      id="sender-addr"
                      className="pg-input mono"
                      value={senderAddress}
                      onChange={(e) => setSenderAddress(e.target.value)}
                      placeholder={
                        channel === "sms" ? "+18005559921 or BANKALERT" : "sender@domain.com"
                      }
                    />
                  </div>
                </div>
              )}

              {channel !== "email_eml" && (
                <div>
                  <label className="pg-field-label" htmlFor="body-txt">
                    {channel === "multimodal" ? "Context (Optional)" : "Message"}
                  </label>
                  <textarea
                    id="body-txt"
                    className="pg-input pg-textarea"
                    rows={4}
                    value={bodyText}
                    onChange={(e) => setBodyText(e.target.value)}
                    placeholder="Paste email or SMS text..."
                  />
                </div>
              )}

              {error && (
                <div className="pg-error">
                  <span>{error}</span>
                  {needsGmailReconnect && (
                    <a
                      className="pg-btn pg-btn-ghost pg-btn-compact"
                      href="/api/auth/google/login"
                      target="_blank"
                      rel="noreferrer"
                    >
                      Reconnect Gmail
                    </a>
                  )}
                </div>
              )}

              {demoNotice && <div className="pg-notice">{demoNotice}</div>}
            </div>

            <div className="pg-composer-foot">
              <span className="pg-muted mono">Single prefill pass · 0 output tokens</span>
              <div className="pg-composer-actions">
                {channel === "email_text" && health?.gmail_oauth?.configured && (
                  <button
                    className="pg-btn pg-btn-ghost"
                    type="button"
                    disabled={loading || sendingDemo}
                    onClick={() => void handleSendDemoGmail()}
                    title={
                      health.gmail_oauth.connected
                        ? `Send this email to ${health.gmail_oauth.email ?? "connected Gmail"} for a live demo`
                        : "Connect Gmail OAuth first"
                    }
                  >
                    {sendingDemo ? "Sending..." : "Send to Gmail"}
                  </button>
                )}
                <button
                  className="pg-btn pg-btn-primary"
                  type="submit"
                  disabled={loading || sendingDemo}
                >
                  {loading ? "Analyzing..." : "Analyze"}
                </button>
              </div>
            </div>
          </form>

          {results.length > 0 && (
            <div className="pg-stack">
              {results.map((r) => (
                <ScanResultCard key={`${r.scan_id}-${r.mode}`} result={r} />
              ))}
            </div>
          )}
        </main>
      )}

      {tab === "history" && (
        <main className="pg-block">
          <div className="pg-block-label">
            <span>Recent Scans</span>
            <span className="mono">{history.length} total</span>
          </div>

          {history.length === 0 ? (
            <p className="pg-muted">No scans recorded yet.</p>
          ) : (
            <div className="pg-table-scroll">
              <table className="pg-table pg-booktabs">
                <thead>
                  <tr>
                    <th>Verdict</th>
                    <th>Category</th>
                    <th>Channel</th>
                    <th className="num">Risk</th>
                    <th className="num">ms</th>
                    <th>Preview</th>
                    <th className="num">Label</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((item) => {
                    const tone =
                      item.verdict === "Malicious"
                        ? "tone-malicious-text"
                        : item.verdict === "Suspicious"
                          ? "tone-suspicious-text"
                          : "tone-safe-text";
                    return (
                      <tr key={item.scan_id}>
                        <td className={`mono ${tone}`}>{item.verdict}</td>
                        <td>
                          {formatEnumLabel(item.threat_category)}
                          {item.moved_to_inbox ? (
                            <span className="pg-muted mono"> · Moved to Inbox</span>
                          ) : item.in_spam ? (
                            <span className="pg-muted mono"> · Spam</span>
                          ) : null}
                        </td>
                        <td className="pg-muted">{formatEnumLabel(item.channel)}</td>
                        <td className="num mono">{item.risk_score.toFixed(2)}</td>
                        <td className="num mono">{item.latency_ms.toFixed(0)}</td>
                        <td className="pg-preview-td" title={item.masked_preview}>
                          {item.masked_preview}
                        </td>
                        <td className="num">
                          <span className="pg-fb-inline">
                            {(
                              [
                                { id: "correct", label: "OK" },
                                { id: "false_positive", label: "FP" },
                                { id: "false_negative", label: "FN" },
                              ] as const
                            ).map((fb) => (
                              <button
                                key={fb.id}
                                type="button"
                                className={`pg-fb-link ${
                                  item.user_feedback === fb.id ? "is-active" : ""
                                }`}
                                onClick={() => void handleFeedback(item.scan_id, fb.id)}
                              >
                                {fb.label}
                              </button>
                            ))}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </main>
      )}

      {tab === "benchmarks" && (
        <main>
          <BenchmarkView runs={benchmarks} onRefresh={() => void loadData()} />
        </main>
      )}
    </div>
  );
}

export default App;
