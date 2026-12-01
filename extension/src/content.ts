import { BANNER_SHADOW_CSS, ROW_BADGE_SHADOW_CSS } from "./bannerStyles";
import type {
  CachedVerdict,
  ExtensionSettings,
  ExtractedEmailPayload,
  ExtractedURL,
  FeedbackValue,
  InboxRowPayload,
  LinkItem,
  ScanResponse,
  ThemeChoice,
} from "./types";

const BANNER_ATTR = "data-pg-banner";
const PROCESSED_ATTR = "data-pg-sig";
const ROW_BADGE_ATTR = "data-pg-row-badge";
const ROW_WIRED_ATTR = "data-pg-row-wired";
const ROW_VERDICT_ATTR = "data-pg-verdict";
const LINK_FLAG_CLASS = "pg-link-flagged";
const LINK_TAG_CLASS = "pg-link-tag";

const HOVER_DWELL_MS = 700;
const MAX_HOVER_AGE_DAYS = 60;

const INVISIBLE_RE = /[\u034f\u200b-\u200f\u2060\ufeff\u00ad]+/g;
const SPACE_RUN_RE = /[ \t\u00a0\u2007]+/g;
const NEWLINE_RUN_RE = /\n{3,}/g;

const MONTHS: Record<string, number> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

let currentSettings: ExtensionSettings | null = null;
const knownVerdicts = new Map<string, CachedVerdict>();
const inflightRows = new Set<string>();
const lookedUpKeys = new Set<string>();

function isSpamView(): boolean {
  return /^#spam(?:\/|$|\?)/i.test(window.location.hash || "");
}

function hashString(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16);
}

function isContextValid(): boolean {
  try {
    return Boolean(typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id);
  } catch {
    return false;
  }
}

function safeSendMessage<T = unknown>(
  message: Record<string, unknown>,
  callback?: (response: T | undefined) => void,
) {
  if (!isContextValid()) {
    observer.disconnect();
    return;
  }
  try {
    chrome.runtime.sendMessage(message, (response: T | undefined) => {
      if (!isContextValid()) return;
      const err = chrome.runtime.lastError;
      if (err) {
        callback?.(undefined);
        return;
      }
      callback?.(response);
    });
  } catch {
    observer.disconnect();
  }
}

function detectGmailTheme(): "dark" | "light" {
  let el: Element | null =
    document.querySelector(".a3s") ||
    document.querySelector('div[role="main"]') ||
    document.body;
  while (el) {
    const bg = window.getComputedStyle(el).backgroundColor;
    const match = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (match) {
      const alpha = match[4] !== undefined ? Number(match[4]) : 1;
      if (alpha > 0.1) {
        const r = Number(match[1]);
        const g = Number(match[2]);
        const b = Number(match[3]);
        const luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
        return luminance < 0.5 ? "dark" : "light";
      }
    }
    el = el.parentElement;
  }
  return "light";
}

function resolveTheme(choice?: ThemeChoice): "dark" | "light" {
  if (choice === "dark" || choice === "light") return choice;
  return detectGmailTheme();
}

function syncDocumentTheme(choice?: ThemeChoice): "dark" | "light" {
  const theme = resolveTheme(choice);
  document.documentElement.setAttribute("data-pg-theme", theme);
  document.querySelectorAll(`[${BANNER_ATTR}="true"]`).forEach((host) => {
    const root = host.shadowRoot?.querySelector(".pg-root");
    root?.setAttribute("data-theme", theme);
  });
  document.querySelectorAll(`[${ROW_BADGE_ATTR}="true"]`).forEach((host) => {
    const pill = host.shadowRoot?.querySelector(".pg-pill");
    pill?.setAttribute("data-theme", theme);
  });
  return theme;
}

function formatCategory(cat: string): string {
  return cat
    .split("_")
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : ""))
    .join(" ");
}

function parseRowTimestamp(dateTitle: string, dateText: string): number | null {
  if (dateTitle) {
    const parsed = Date.parse(dateTitle);
    if (!Number.isNaN(parsed)) return parsed;
  }

  const clean = dateText.trim();
  if (!clean) return null;

  // Time-only strings like "6:10 PM" or "18:10" mean today.
  if (/\d{1,2}:\d{2}/.test(clean)) {
    return Date.now();
  }

  // Numeric dates like "11/25/25" or "25/11/2025"
  const slashMatch = clean.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/);
  if (slashMatch) {
    const a = Number(slashMatch[1]);
    const b = Number(slashMatch[2]);
    let y = Number(slashMatch[3]);
    if (y < 100) y += 2000;
    const month = a > 12 ? b - 1 : a - 1;
    const day = a > 12 ? a : b;
    return new Date(y, month, day).getTime();
  }

  // Short month-day like "Nov 25" or "25 Nov"
  const monMatch = clean.match(/^([A-Za-z]{3,})\s+(\d{1,2})$|^(\d{1,2})\s+([A-Za-z]{3,})$/);
  if (monMatch) {
    const monStr = (monMatch[1] || monMatch[4] || "").slice(0, 3).toLowerCase();
    const day = Number(monMatch[2] || monMatch[3]);
    const month = MONTHS[monStr];
    if (month !== undefined) {
      const now = new Date();
      let candidate = new Date(now.getFullYear(), month, day);
      if (candidate.getTime() > now.getTime() + 7 * 86400 * 1000) {
        candidate = new Date(now.getFullYear() - 1, month, day);
      }
      return candidate.getTime();
    }
  }

  return null;
}

function isRowOlderThanDays(row: Element, maxDays: number): boolean {
  const dateEl = row.querySelector(".xW span[title], .xW span");
  const dateTitle = dateEl?.getAttribute("title") || "";
  const dateText = dateEl?.textContent || "";
  const ts = parseRowTimestamp(dateTitle, dateText);
  if (ts === null) return false;
  return Date.now() - ts > maxDays * 86400 * 1000;
}

function cleanBodyText(bodyEl: Element): { bodyText: string; linkItems: LinkItem[] } {
  const clone = bodyEl.cloneNode(true) as Element;

  clone
    .querySelectorAll(`style, script, noscript, [aria-hidden="true"], .${LINK_TAG_CLASS}`)
    .forEach((el) => el.remove());

  clone.querySelectorAll<HTMLElement>("[style]").forEach((el) => {
    const style = el.getAttribute("style")?.toLowerCase() || "";
    if (
      style.includes("display:none") ||
      style.includes("display: none") ||
      style.includes("visibility:hidden") ||
      style.includes("visibility: hidden") ||
      style.includes("font-size:0") ||
      style.includes("font-size: 0")
    ) {
      el.remove();
    }
  });

  const seenHrefs = new Set<string>();
  const linkItems: LinkItem[] = [];
  clone.querySelectorAll("a[href]").forEach((a) => {
    const href = (a.getAttribute("href") || "").trim();
    if (!href.startsWith("http://") && !href.startsWith("https://")) return;
    if (seenHrefs.has(href) || linkItems.length >= 50) return;
    seenHrefs.add(href);
    const text = (a.textContent || "").replace(INVISIBLE_RE, "").replace(SPACE_RUN_RE, " ").trim();
    linkItems.push({ href, text: text.slice(0, 120) });
  });

  const rawText = (() => {
    clone.querySelectorAll("br").forEach((br) => br.replaceWith("\n"));
    clone.querySelectorAll("td, th").forEach((cell) => {
      cell.append(" ");
    });
    clone.querySelectorAll("p, div, li, tr, h1, h2, h3, h4").forEach((el) => {
      el.append("\n");
    });
    return clone.textContent || "";
  })();

  const normalized = rawText
    .replace(INVISIBLE_RE, "")
    .replace(SPACE_RUN_RE, " ")
    .replace(/ *\n */g, "\n")
    .replace(NEWLINE_RUN_RE, "\n\n")
    .trim();

  return { bodyText: normalized, linkItems };
}

function extractAttachments(messageNode: Element): string[] {
  const names = new Set<string>();
  messageNode.querySelectorAll(".aQH .aV3, [download_url] .aV3, .aZo .aV3").forEach((el) => {
    const name = (el.textContent || "").trim();
    if (name) names.add(name);
  });
  return Array.from(names).slice(0, 15);
}

function getCanonicalMessageNodes(): Element[] {
  const primary = Array.from(document.querySelectorAll("div[data-message-id]"));
  const fallbackAds = Array.from(document.querySelectorAll("div.adn.ads")).filter(
    (adn) => !adn.querySelector("div[data-message-id]") && !adn.closest("div[data-message-id]"),
  );

  return [...primary, ...fallbackAds].filter((node) => {
    if (node.closest('div[role="dialog"]')) return false;
    if (node.querySelector('[contenteditable="true"]')) return false;
    if ((node as HTMLElement).offsetParent === null) return false;
    return true;
  });
}

function threadPermIdToLegacyHex(permId: string | null): string | undefined {
  if (!permId) return undefined;
  const match = permId.match(/^#?thread-f:(\d+)$/);
  if (!match) return undefined;
  try {
    return BigInt(match[1]).toString(16);
  } catch {
    return undefined;
  }
}

function extractThreadKeyFromOpenView(
  messageNode: Element,
  senderAddress: string,
  subject: string,
): string {
  // Never match inbox table rows (tr.zA) which stay mounted (hidden) in Gmail's DOM!
  const mainPane = messageNode.closest('[role="main"]') || document.querySelector('div[role="main"]');
  const subjectEl = mainPane?.querySelector("h2.hP");
  if (subjectEl) {
    const legacyFromSubject = subjectEl.getAttribute("data-legacy-thread-id")?.trim();
    if (legacyFromSubject) return legacyFromSubject;
    const hexFromPerm = threadPermIdToLegacyHex(subjectEl.getAttribute("data-thread-perm-id"));
    if (hexFromPerm) return hexFromPerm;
  }

  const ownThread = messageNode.closest("[data-legacy-thread-id], [data-thread-perm-id]");
  if (ownThread && !ownThread.closest("tr.zA")) {
    const legacy = ownThread.getAttribute("data-legacy-thread-id")?.trim();
    if (legacy) return legacy;
    const hex = threadPermIdToLegacyHex(ownThread.getAttribute("data-thread-perm-id"));
    if (hex) return hex;
  }

  if (mainPane) {
    const candidates = Array.from(
      mainPane.querySelectorAll("[data-legacy-thread-id], [data-thread-perm-id]"),
    );
    for (const el of candidates) {
      if (el.closest("tr.zA")) continue;
      if ((el as HTMLElement).offsetParent === null) continue;
      const legacy = el.getAttribute("data-legacy-thread-id")?.trim();
      if (legacy) return legacy;
      const hex = threadPermIdToLegacyHex(el.getAttribute("data-thread-perm-id"));
      if (hex) return hex;
    }
  }

  return `sub_${hashString(`${senderAddress.toLowerCase()}|${subject}`)}`;
}

function extractMessagePayload(messageNode: Element): ExtractedEmailPayload | null {
  const bodyEl = messageNode.querySelector(".a3s.aiL, .a3s");
  if (!bodyEl) return null;

  const { bodyText, linkItems } = cleanBodyText(bodyEl);
  if (!bodyText) return null;

  const mainPane = messageNode.closest('[role="main"]') || document.querySelector('div[role="main"]');
  const subjectEl = mainPane?.querySelector("h2.hP") || document.querySelector("h2.hP");
  const subject = (subjectEl?.textContent || "").trim();

  const senderEl =
    messageNode.querySelector("span.gD") ||
    messageNode.querySelector(".gE span[email], .iw span[email]");
  const senderAddress = senderEl?.getAttribute("email")?.trim() || "";
  const senderDisplay = (senderEl?.getAttribute("name") || senderEl?.textContent || "").trim();

  const attachments = extractAttachments(messageNode);
  const messageId =
    messageNode.getAttribute("data-legacy-message-id") ||
    messageNode.getAttribute("data-message-id") ||
    "";
  const threadKey = extractThreadKeyFromOpenView(messageNode, senderAddress, subject);
  // Stable signature keyed on messageId when available so late-loading images/attachments don't trigger duplicate scans.
  const signature = messageId
    ? hashString(`${messageId}|${threadKey}`)
    : hashString(`${threadKey}|${subject}|${senderAddress}|${bodyText.slice(0, 500)}`);

  return {
    signature,
    threadKey,
    messageId: messageId || undefined,
    subject,
    senderDisplay,
    senderAddress,
    bodyText: bodyText.slice(0, 25000),
    links: linkItems.map((l) => l.href),
    linkItems,
    attachments,
  };
}

function clearLinkHighlights(messageNode: Element) {
  const bodyEl = messageNode.querySelector(".a3s.aiL, .a3s");
  if (!bodyEl) return;
  bodyEl.querySelectorAll(`a.${LINK_FLAG_CLASS}`).forEach((a) => {
    a.classList.remove(LINK_FLAG_CLASS);
  });
  bodyEl.querySelectorAll(`.${LINK_TAG_CLASS}`).forEach((tag) => tag.remove());
}

function getUrlFlagReasons(u: ExtractedURL): string[] {
  const reasons: string[] = [];
  if (u.display_text_mismatch) reasons.push("href mismatch");
  if (u.has_userinfo_at) reasons.push("@ userinfo spoof");
  if (u.is_punycode) reasons.push("punycode");
  if (u.has_brand_subdomain) reasons.push("brand subdomain");
  if (u.has_unusual_port) reasons.push("unusual port");
  if (u.is_form_action) reasons.push("form action");
  if (u.is_shortener) reasons.push("shortener");
  if (u.is_ip_literal) reasons.push("IP literal");
  return reasons;
}

function applyLinkHighlights(messageNode: Element, urls: ExtractedURL[]) {
  clearLinkHighlights(messageNode);
  const flagged = urls.filter((u) => getUrlFlagReasons(u).length > 0);
  if (flagged.length === 0) return;

  const bodyEl = messageNode.querySelector(".a3s.aiL, .a3s");
  if (!bodyEl) return;

  const flaggedMap = new Map<string, ExtractedURL>();
  for (const item of flagged) {
    flaggedMap.set(item.url, item);
  }

  bodyEl.querySelectorAll("a[href]").forEach((anchor) => {
    const href = (anchor.getAttribute("href") || "").trim();
    const match = flaggedMap.get(href);
    if (!match) return;

    anchor.classList.add(LINK_FLAG_CLASS);
    const reasons = getUrlFlagReasons(match).join(",");

    const tag = document.createElement("span");
    tag.className = LINK_TAG_CLASS;
    tag.textContent = `[${match.domain || "link"}: ${reasons}]`;
    anchor.insertAdjacentElement("afterend", tag);
  });
}

function getOrCreateShadowRoot(messageNode: Element): { host: HTMLElement; root: HTMLElement } {
  const theme = syncDocumentTheme(currentSettings?.theme);
  const existing = messageNode.querySelector(`[${BANNER_ATTR}="true"]`);
  if (existing instanceof HTMLElement && existing.shadowRoot) {
    const existingRoot = existing.shadowRoot.querySelector(".pg-root");
    if (existingRoot instanceof HTMLElement) {
      existingRoot.setAttribute("data-theme", theme);
      return { host: existing, root: existingRoot };
    }
    existing.remove();
  }

  const host = document.createElement("div");
  host.setAttribute(BANNER_ATTR, "true");
  const shadow = host.attachShadow({ mode: "open" });

  const style = document.createElement("style");
  style.textContent = BANNER_SHADOW_CSS;

  const root = document.createElement("div");
  root.className = "pg-root";
  root.setAttribute("data-theme", theme);

  shadow.append(style, root);

  const bodyEl = messageNode.querySelector(".a3s.aiL, .a3s");
  if (bodyEl && bodyEl.parentElement) {
    bodyEl.parentElement.insertBefore(host, bodyEl);
  } else {
    messageNode.prepend(host);
  }
  return { host, root };
}

function renderIdleBanner(
  root: HTMLElement,
  payload: ExtractedEmailPayload,
  messageNode: Element,
) {
  root.className = "pg-root";
  root.replaceChildren();

  const row = document.createElement("div");
  row.className = "pg-row";

  const left = document.createElement("div");
  left.className = "pg-left";
  const title = document.createElement("strong");
  title.textContent = "PhishGuard";
  const hint = document.createElement("span");
  hint.className = "pg-mono";
  hint.textContent = "Auto-scan paused";
  left.append(title, hint);

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "pg-btn";
  btn.textContent = "Scan";
  btn.addEventListener("click", () => {
    void triggerScan(messageNode, payload, true);
  });

  row.append(left, btn);
  root.appendChild(row);
}

function renderLoadingBanner(root: HTMLElement) {
  root.className = "pg-root";
  root.replaceChildren();
  const label = document.createElement("span");
  label.className = "pg-mono";
  label.textContent = "PhishGuard · Analyzing single-pass System 1 signals...";
  root.appendChild(label);
}

function renderErrorBanner(
  root: HTMLElement,
  errorMsg: string,
  messageNode: Element,
  payload: ExtractedEmailPayload,
) {
  root.className = "pg-root tone-error";
  root.replaceChildren();

  const row = document.createElement("div");
  row.className = "pg-row";

  const text = document.createElement("span");
  text.textContent = `PhishGuard: ${errorMsg}`;

  const retryBtn = document.createElement("button");
  retryBtn.type = "button";
  retryBtn.className = "pg-btn";
  retryBtn.textContent = "Retry";
  retryBtn.addEventListener("click", () => {
    void triggerScan(messageNode, payload, true);
  });

  row.append(text, retryBtn);
  root.appendChild(row);
}

function renderResultBanner(
  root: HTMLElement,
  result: ScanResponse,
  messageNode: Element,
  payload: ExtractedEmailPayload,
) {
  const tone =
    result.verdict === "Malicious"
      ? "malicious"
      : result.verdict === "Suspicious"
        ? "suspicious"
        : "safe";

  root.className = `pg-root tone-${tone}`;
  root.replaceChildren();

  let expanded = true;
  let selectedFeedback: FeedbackValue | null = null;

  const topRow = document.createElement("div");
  topRow.className = "pg-row";

  const left = document.createElement("div");
  left.className = "pg-left";

  const verdictEl = document.createElement("span");
  verdictEl.className = `pg-verdict tone-${tone}`;
  verdictEl.textContent = result.verdict;

  const sep = document.createElement("span");
  sep.className = "pg-sep";
  sep.textContent = "/";

  const cat = document.createElement("span");
  cat.className = "pg-cat";
  cat.textContent = formatCategory(result.threat_category);

  const metrics = document.createElement("span");
  metrics.className = "pg-mono";
  metrics.textContent = `Risk ${result.risk_score.toFixed(2)}/4.0 · P ${result.is_malicious_prob.toFixed(
    2,
  )} · ${result.latency_ms.toFixed(0)} ms`;

  left.append(verdictEl, sep, cat, metrics);

  const right = document.createElement("div");
  right.className = "pg-right";

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "pg-btn";
  toggleBtn.textContent = expanded ? "Hide" : "Details";

  const rescanBtn = document.createElement("button");
  rescanBtn.type = "button";
  rescanBtn.className = "pg-btn";
  rescanBtn.textContent = "Re-scan";
  rescanBtn.addEventListener("click", () => {
    void triggerScan(messageNode, payload, true);
  });

  right.append(toggleBtn, rescanBtn);
  topRow.append(left, right);
  root.appendChild(topRow);

  const details = document.createElement("div");
  details.className = "pg-details";
  details.style.display = expanded ? "flex" : "none";

  if (result.signals.length > 0) {
    const topSignals = [...result.signals]
      .sort((a, b) => b.probability - a.probability)
      .slice(0, 4);

    const table = document.createElement("table");
    table.className = "pg-signal-table";
    for (const sig of topSignals) {
      const tr = document.createElement("tr");
      const tdLabel = document.createElement("td");
      tdLabel.textContent = sig.label;

      const tdProb = document.createElement("td");
      tdProb.className = `num ${sig.triggered ? "hot" : ""}`;
      tdProb.textContent = sig.probability.toFixed(2);

      const tdRule = document.createElement("td");
      tdRule.className = "pg-rule-cell";
      const ruleTrack = document.createElement("div");
      ruleTrack.className = "pg-rule";
      const ruleFill = document.createElement("span");
      if (sig.triggered) ruleFill.className = "hot";
      ruleFill.style.width = `${Math.round(sig.probability * 100)}%`;
      ruleTrack.appendChild(ruleFill);
      tdRule.appendChild(ruleTrack);

      tr.append(tdLabel, tdProb, tdRule);
      table.appendChild(tr);
    }
    details.appendChild(table);
  }

  const flaggedUrls = (result.urls_detected || []).filter(
    (u) => getUrlFlagReasons(u).length > 0,
  );
  if (flaggedUrls.length > 0) {
    const urlLine = document.createElement("div");
    urlLine.className = "pg-urls";
    urlLine.textContent = `Flagged links: ${flaggedUrls
      .map((u) => `${u.domain || u.url} (${getUrlFlagReasons(u).join(", ")})`)
      .join(" | ")}`;
    details.appendChild(urlLine);
  }

  if (result.spam_triage) {
    const triage = result.spam_triage;
    const isGenuine =
      triage.category === "genuine_otp_or_security" ||
      triage.category === "genuine_transactional";
    const triageBox = document.createElement("div");
    triageBox.className = `pg-triage ${isGenuine || result.moved_to_inbox ? "is-recovery" : ""}`;

    const triageInfo = document.createElement("div");
    const triageLabel = document.createElement("span");
    const triageTone =
      triage.category === "malicious_threat"
        ? "malicious"
        : isGenuine
          ? "safe"
          : "suspicious";
    triageLabel.className = `pg-triage-label tone-${triageTone}`;
    const confPct = Math.round(triage.confidence * 100);
    triageLabel.textContent = `Spam Triage: ${triage.reason || formatCategory(triage.category)} (${confPct}%)`;
    triageInfo.appendChild(triageLabel);

    if (result.move_error) {
      const errDiv = document.createElement("div");
      errDiv.className = "pg-triage-err";
      errDiv.textContent = result.move_error;
      triageInfo.appendChild(errDiv);
    }

    triageBox.appendChild(triageInfo);

    if (result.moved_to_inbox) {
      const movedTag = document.createElement("span");
      movedTag.className = "pg-mono";
      movedTag.textContent = "Moved to Inbox";
      triageBox.appendChild(movedTag);
    } else if (
      (triage.recommend_inbox_recovery || (result.verdict === "Safe" && isGenuine)) &&
      (payload.threadKey || payload.messageId)
    ) {
      const moveBtn = document.createElement("button");
      moveBtn.type = "button";
      moveBtn.className = "pg-btn";
      moveBtn.textContent = "Move to Inbox";
      moveBtn.addEventListener("click", () => {
        moveBtn.disabled = true;
        moveBtn.textContent = "Moving...";
        safeSendMessage<{ ok: boolean; error?: string }>(
          {
            type: "MOVE_TO_INBOX",
            threadId: payload.threadKey,
            messageId: payload.messageId,
            threadKey: payload.threadKey,
            scanId: result.scan_id,
          },
          (resp) => {
            if (!resp?.ok) {
              moveBtn.disabled = false;
              moveBtn.textContent = "Move to Inbox";
              const existingErr = triageInfo.querySelector(".pg-triage-err");
              if (existingErr) {
                existingErr.textContent = resp?.error || "Move failed";
              } else {
                const errDiv = document.createElement("div");
                errDiv.className = "pg-triage-err";
                errDiv.textContent = resp?.error || "Move failed";
                triageInfo.appendChild(errDiv);
              }
              return;
            }
            moveBtn.remove();
            const movedTag = document.createElement("span");
            movedTag.className = "pg-mono";
            movedTag.textContent = "Moved to Inbox";
            triageBox.appendChild(movedTag);
            triageBox.classList.add("is-recovery");
            if (payload.threadKey && knownVerdicts.has(payload.threadKey)) {
              const prev = knownVerdicts.get(payload.threadKey)!;
              knownVerdicts.set(payload.threadKey, { ...prev, moved_to_inbox: true });
            }
          },
        );
      });
      triageBox.appendChild(moveBtn);
    }

    details.appendChild(triageBox);
  }

  const foot = document.createElement("div");
  foot.className = "pg-foot";

  const piiTotal =
    result.redaction_summary.emails_masked +
    result.redaction_summary.phones_masked +
    result.redaction_summary.ids_masked +
    result.redaction_summary.names_masked;

  const metaSpan = document.createElement("span");
  metaSpan.className = "pg-mono";
  metaSpan.textContent = `${result.model} (${result.mode}) · ${
    result.redaction_summary.enabled ? `PII masked: ${piiTotal}` : "PII raw"
  }`;

  const fbRow = document.createElement("div");
  fbRow.className = "pg-fb-row";
  const fbLabel = document.createElement("span");
  fbLabel.textContent = "Label:";
  fbRow.appendChild(fbLabel);

  const fbButtons: { id: FeedbackValue; label: string; el: HTMLButtonElement }[] = [];
  for (const item of [
    { id: "correct", label: "OK" },
    { id: "false_positive", label: "FP" },
    { id: "false_negative", label: "FN" },
  ] as const) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "pg-btn";
    b.textContent = item.label;
    b.addEventListener("click", () => {
      safeSendMessage<{ ok: boolean }>(
        { type: "SUBMIT_FEEDBACK", scanId: result.scan_id, feedback: item.id },
        (resp) => {
          if (!resp?.ok) return;
          selectedFeedback = item.id;
          for (const btnInfo of fbButtons) {
            btnInfo.el.classList.toggle("is-active", btnInfo.id === selectedFeedback);
          }
        },
      );
    });
    fbButtons.push({ id: item.id, label: item.label, el: b });
    fbRow.appendChild(b);
  }

  foot.append(metaSpan, fbRow);
  details.appendChild(foot);
  root.appendChild(details);

  toggleBtn.addEventListener("click", () => {
    expanded = !expanded;
    details.style.display = expanded ? "flex" : "none";
    toggleBtn.textContent = expanded ? "Hide" : "Details";
  });

  if (result.verdict !== "Safe") {
    applyLinkHighlights(messageNode, result.urls_detected || []);
  } else {
    clearLinkHighlights(messageNode);
  }
}

async function triggerScan(
  messageNode: Element,
  payload: ExtractedEmailPayload,
  force: boolean,
) {
  const { root } = getOrCreateShadowRoot(messageNode);
  renderLoadingBanner(root);

  safeSendMessage<{ ok: boolean; result?: ScanResponse; error?: string }>(
    { type: "SCAN_EMAIL", payload, force, inSpamFolder: isSpamView() },
    (response) => {
      if (!messageNode.isConnected) return;
      const currentAttr = messageNode.getAttribute(PROCESSED_ATTR) || "";
      if (!currentAttr.startsWith(`${payload.signature}:`)) return;

      if (!response?.ok || !response.result) {
        renderErrorBanner(
          root,
          response?.error || "Extension unreachable — reload tab if updated",
          messageNode,
          payload,
        );
        return;
      }
      if (payload.threadKey) {
        knownVerdicts.set(payload.threadKey, {
          scan_id: response.result.scan_id,
          verdict: response.result.verdict,
          threat_category: response.result.threat_category,
          is_malicious_prob: response.result.is_malicious_prob,
          risk_score: response.result.risk_score,
          confidence: response.result.confidence,
          latency_ms: response.result.latency_ms,
          mode: response.result.mode,
          created_at: response.result.created_at,
          in_spam: response.result.in_spam,
          spam_triage: response.result.spam_triage ?? null,
          moved_to_inbox: response.result.moved_to_inbox,
          move_error: response.result.move_error,
        });
      }
      renderResultBanner(root, response.result, messageNode, payload);
    },
  );
}

/* ---------------- Inbox Row Inline Verdict + 700ms Hover + Scan Button ---------------- */

function extractInboxRowData(row: Element): InboxRowPayload | null {
  const senderEl = row.querySelector(".yW span[email]");
  const senderAddress = senderEl?.getAttribute("email")?.trim() || "";
  const senderDisplay = (
    senderEl?.getAttribute("name") ||
    row.querySelector(".yW .yP, .yW .zF")?.textContent ||
    ""
  ).trim();
  const subject = (row.querySelector(".bog, .bqe")?.textContent || "").trim();
  const rawSnippet = (row.querySelector(".y2")?.textContent || "").trim();
  const snippet = rawSnippet.replace(/^\s*[-–—]\s*/, "").trim();

  const tidNode = row.querySelector("[data-legacy-thread-id], [data-thread-id], [data-thread-perm-id]");
  const threadKey =
    tidNode?.getAttribute("data-legacy-thread-id")?.trim() ||
    threadPermIdToLegacyHex(tidNode?.getAttribute("data-thread-perm-id") || null) ||
    tidNode?.getAttribute("data-thread-id")?.replace(/^#thread-f:/, "").trim() ||
    `sub_${hashString(`${senderAddress.toLowerCase()}|${subject}`)}`;

  if (!subject && !snippet) return null;
  return { threadKey, subject, senderDisplay, senderAddress, snippet };
}

function getOrCreateRowBadge(row: Element): { host: HTMLElement; pill: HTMLButtonElement } | null {
  const theme = resolveTheme(currentSettings?.theme);
  const existing = row.querySelector(`[${ROW_BADGE_ATTR}="true"]`);
  if (existing instanceof HTMLElement && existing.shadowRoot) {
    const existingPill = existing.shadowRoot.querySelector(".pg-pill");
    if (existingPill instanceof HTMLButtonElement) {
      existingPill.setAttribute("data-theme", theme);
      return { host: existing, pill: existingPill };
    }
    existing.remove();
  }

  const anchor = row.querySelector(".y6") || row.querySelector(".a4W .xT");
  if (!anchor) return null;

  const host = document.createElement("span");
  host.setAttribute(ROW_BADGE_ATTR, "true");
  const shadow = host.attachShadow({ mode: "open" });

  const style = document.createElement("style");
  style.textContent = ROW_BADGE_SHADOW_CSS;

  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "pg-pill is-idle";
  pill.setAttribute("data-theme", theme);
  pill.textContent = "Scan";

  shadow.append(style, pill);
  anchor.prepend(host);
  return { host, pill };
}

function renderRowBadgeState(
  row: Element,
  pill: HTMLButtonElement,
  threadKey: string,
  isOld: boolean,
  errorText?: string,
) {
  const cached = knownVerdicts.get(threadKey);
  if (inflightRows.has(threadKey)) {
    row.removeAttribute(ROW_VERDICT_ATTR);
    pill.className = "pg-pill is-loading";
    pill.textContent = "Scanning...";
    pill.title = "Evaluating via PhishGuard";
    return;
  }

  if (cached) {
    if (cached.moved_to_inbox) {
      row.setAttribute(ROW_VERDICT_ATTR, "recovered");
      pill.className = "pg-pill tone-recovered";
      pill.textContent = "Moved to Inbox";
      pill.title = `${cached.spam_triage?.reason || "False positive"} — moved out of Spam to Inbox`;
      return;
    }

    const tone =
      cached.verdict === "Malicious"
        ? "malicious"
        : cached.verdict === "Suspicious"
          ? "suspicious"
          : "safe";
    row.setAttribute(ROW_VERDICT_ATTR, tone);
    pill.className = `pg-pill tone-${tone}`;
    if (cached.verdict === "Safe" && cached.spam_triage?.recommend_inbox_recovery) {
      pill.textContent =
        cached.spam_triage.category === "genuine_otp_or_security"
          ? "Genuine OTP · Safe"
          : "False Positive · Safe";
    } else {
      pill.textContent =
        cached.verdict === "Safe"
          ? "Safe"
          : cached.verdict === "Malicious"
            ? `MALICIOUS · ${cached.risk_score.toFixed(1)}`
            : `Suspicious · ${cached.risk_score.toFixed(1)}`;
    }
    const triageNote = cached.spam_triage?.reason ? ` · ${cached.spam_triage.reason}` : "";
    pill.title = `${cached.verdict} · ${formatCategory(cached.threat_category)} · Risk ${cached.risk_score.toFixed(
      2,
    )}/4.0${triageNote} (click to re-scan)`;
    return;
  }

  row.removeAttribute(ROW_VERDICT_ATTR);
  pill.className = "pg-pill is-idle";
  if (errorText) {
    pill.textContent = "Retry";
    pill.title = errorText;
  } else {
    pill.textContent = "Scan";
    pill.title = isOld
      ? "Older than 60 days — click to scan manually"
      : "Hover 700ms or click to scan with PhishGuard";
  }
}

function triggerRowScan(
  row: Element,
  rowData: InboxRowPayload,
  pill: HTMLButtonElement,
  isOld: boolean,
  isHover: boolean,
  force: boolean,
) {
  if (inflightRows.has(rowData.threadKey)) return;
  inflightRows.add(rowData.threadKey);
  renderRowBadgeState(row, pill, rowData.threadKey, isOld);

  safeSendMessage<{
    ok: boolean;
    cachedVerdict?: CachedVerdict;
    error?: string;
    skipped?: boolean;
    rateLimited?: boolean;
  }>({ type: "SCAN_INBOX_ROW", payload: rowData, isHover, force, inSpamFolder: isSpamView() }, (resp) => {
    inflightRows.delete(rowData.threadKey);
    if (!row.isConnected) return;

    if (resp?.ok && resp.cachedVerdict) {
      knownVerdicts.set(rowData.threadKey, resp.cachedVerdict);
      renderRowBadgeState(row, pill, rowData.threadKey, isOld);
    } else if (resp?.skipped) {
      renderRowBadgeState(row, pill, rowData.threadKey, isOld);
    } else {
      renderRowBadgeState(row, pill, rowData.threadKey, isOld, resp?.error || "Scan failed");
    }
  });
}

function scanInboxRows() {
  const rows = Array.from(document.querySelectorAll("tr.zA"));
  if (rows.length === 0) return;

  const missingKeys: string[] = [];
  const rowEntries: {
    row: Element;
    data: InboxRowPayload;
    badge: { host: HTMLElement; pill: HTMLButtonElement };
    isOld: boolean;
  }[] = [];

  for (const row of rows) {
    const data = extractInboxRowData(row);
    if (!data) continue;
    const badge = getOrCreateRowBadge(row);
    if (!badge) continue;
    const isOld = isRowOlderThanDays(row, MAX_HOVER_AGE_DAYS);

    renderRowBadgeState(row, badge.pill, data.threadKey, isOld);
    rowEntries.push({ row, data, badge, isOld });

    if (!knownVerdicts.has(data.threadKey) && !lookedUpKeys.has(data.threadKey)) {
      lookedUpKeys.add(data.threadKey);
      missingKeys.push(data.threadKey);
    }

    if (!row.getAttribute(ROW_WIRED_ATTR)) {
      row.setAttribute(ROW_WIRED_ATTR, "true");
      let hoverTimer: number | undefined;

      badge.pill.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        window.clearTimeout(hoverTimer);
        const freshData = extractInboxRowData(row);
        const freshOld = isRowOlderThanDays(row, MAX_HOVER_AGE_DAYS);
        if (freshData) {
          triggerRowScan(row, freshData, badge.pill, freshOld, false, true);
        }
      });

      row.addEventListener("mouseenter", () => {
        badge.host.classList.add("is-row-hovered");
        if (!currentSettings?.hoverScan) return;
        const freshData = extractInboxRowData(row);
        const freshOld = isRowOlderThanDays(row, MAX_HOVER_AGE_DAYS);
        if (
          !freshData ||
          freshOld ||
          knownVerdicts.has(freshData.threadKey) ||
          inflightRows.has(freshData.threadKey)
        ) {
          return;
        }

        window.clearTimeout(hoverTimer);
        hoverTimer = window.setTimeout(() => {
          if (!row.isConnected || !badge.host.classList.contains("is-row-hovered")) return;
          triggerRowScan(row, freshData, badge.pill, freshOld, true, false);
        }, HOVER_DWELL_MS);
      });

      row.addEventListener("mouseleave", () => {
        badge.host.classList.remove("is-row-hovered");
        window.clearTimeout(hoverTimer);
      });
    }
  }

  if (missingKeys.length > 0) {
    safeSendMessage<{ ok: boolean; verdicts?: Record<string, CachedVerdict> }>(
      { type: "LOOKUP_THREADS", threadKeys: missingKeys },
      (resp) => {
        if (!resp?.ok || !resp.verdicts) return;
        for (const [k, v] of Object.entries(resp.verdicts)) {
          knownVerdicts.set(k, v);
        }
        for (const entry of rowEntries) {
          if (resp.verdicts[entry.data.threadKey] && entry.row.isConnected) {
            renderRowBadgeState(entry.row, entry.badge.pill, entry.data.threadKey, entry.isOld);
          }
        }
      },
    );
  }
}

/* ---------------- Main Sync Loop & Scoped Observer ---------------- */

let passInFlight = false;
let passQueued = false;

function runPass() {
  if (passInFlight) {
    passQueued = true;
    return;
  }
  passInFlight = true;

  safeSendMessage<{ ok: boolean; settings?: ExtensionSettings }>(
    { type: "GET_SETTINGS" },
    (resp) => {
      passInFlight = false;
      const shouldRerun = passQueued;
      passQueued = false;

      if (resp?.ok && resp.settings) {
        currentSettings = resp.settings;
        syncDocumentTheme(currentSettings.theme);

        scanInboxRows();

        const messageNodes = getCanonicalMessageNodes();
        const inSpam = isSpamView();
        messageNodes.forEach((node) => {
          const payload = extractMessagePayload(node);
          if (!payload) return;

          const stateKey = `${payload.signature}:${currentSettings?.mode}:${currentSettings?.maskPii}:${inSpam ? "spam" : "inbox"}`;
          const prevKey = node.getAttribute(PROCESSED_ATTR);
          if (prevKey === stateKey) return;
          node.setAttribute(PROCESSED_ATTR, stateKey);

          const { root } = getOrCreateShadowRoot(node);
          if (currentSettings?.autoScan) {
            void triggerScan(node, payload, false);
          } else {
            renderIdleBanner(root, payload, node);
          }
        });
      }

      if (shouldRerun) {
        window.setTimeout(runPass, 80);
      }
    },
  );
}

let debounceTimer: number | undefined;
let observedRoot: Element | null = null;

const observer = new MutationObserver(() => {
  window.clearTimeout(debounceTimer);
  debounceTimer = window.setTimeout(() => {
    attachObserverIfNeeded();
    runPass();
  }, 300);
});

function attachObserverIfNeeded() {
  const target = document.querySelector('div[role="main"]') || document.body;
  if (observedRoot === target) return;
  observer.disconnect();
  observedRoot = target;
  observer.observe(target, { childList: true, subtree: true });
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (!isContextValid()) return;
  if (area === "sync") {
    runPass();
  } else if (area === "local" && changes.pg_verdict_cache_v1?.newValue) {
    const updated = changes.pg_verdict_cache_v1.newValue as Record<string, CachedVerdict>;
    for (const [k, v] of Object.entries(updated)) {
      knownVerdicts.set(k, v);
    }
    scanInboxRows();
  }
});

window.addEventListener("hashchange", () => {
  window.setTimeout(() => {
    attachObserverIfNeeded();
    runPass();
  }, 350);
});

window.addEventListener("popstate", () => {
  window.setTimeout(() => {
    attachObserverIfNeeded();
    runPass();
  }, 350);
});

attachObserverIfNeeded();
window.setTimeout(runPass, 700);
