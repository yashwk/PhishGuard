import {
  DEFAULT_SETTINGS,
  type CachedVerdict,
  type ExtensionSettings,
  type ExtractedEmailPayload,
  type FeedbackValue,
  type InboxRowPayload,
  type ScanResponse,
} from "./types";

const VERDICT_STORAGE_KEY = "pg_verdict_cache_v1";
const FULL_SCAN_STORAGE_KEY = "pg_full_scans_v1";
const MAX_STORED_VERDICTS = 500;
const MAX_STORED_FULL_SCANS = 150;

// Free-tier safety margins (below Gemini 200 RPM and 50,000 TPM)
const WINDOW_MS = 60_000;
const MAX_RPM = 150;
const MAX_TPM = 42_000;
const MAX_INFLIGHT_HOVER = 2;

const tokenEvents: { ts: number; tokens: number }[] = [];
let inflightHoverCount = 0;

function pruneWindow(now: number) {
  const cutoff = now - WINDOW_MS;
  while (tokenEvents.length > 0 && tokenEvents[0].ts <= cutoff) {
    tokenEvents.shift();
  }
}

function checkRateBudget(estTokens: number): string | null {
  const now = Date.now();
  pruneWindow(now);
  const usedReqs = tokenEvents.length;
  const usedTokens = tokenEvents.reduce((acc, e) => acc + e.tokens, 0);

  if (usedReqs >= MAX_RPM) {
    const wait = Math.max(1, Math.ceil((WINDOW_MS - (now - tokenEvents[0].ts)) / 1000));
    return `Rate guard (${MAX_RPM} RPM) active — retry in ${wait}s`;
  }
  if (tokenEvents.length > 0 && usedTokens + estTokens > MAX_TPM) {
    const wait = Math.max(1, Math.ceil((WINDOW_MS - (now - tokenEvents[0].ts)) / 1000));
    return `Token guard (${MAX_TPM} TPM) active — retry in ${wait}s`;
  }
  return null;
}

function recordUsage(estTokens: number, actualTokens?: number) {
  const tokens = typeof actualTokens === "number" && actualTokens > 0 ? actualTokens : estTokens;
  tokenEvents.push({ ts: Date.now(), tokens });
}

async function getSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(stored as Partial<ExtensionSettings>) };
}

async function readVerdictStore(): Promise<Record<string, CachedVerdict>> {
  const data = await chrome.storage.local.get(VERDICT_STORAGE_KEY);
  return (data?.[VERDICT_STORAGE_KEY] as Record<string, CachedVerdict>) || {};
}

async function writeVerdictStore(entries: Record<string, CachedVerdict>) {
  const keys = Object.keys(entries);
  if (keys.length > MAX_STORED_VERDICTS) {
    keys
      .sort((a, b) => (entries[a].created_at || "").localeCompare(entries[b].created_at || ""))
      .slice(0, keys.length - MAX_STORED_VERDICTS)
      .forEach((oldKey) => {
        delete entries[oldKey];
      });
  }
  await chrome.storage.local.set({ [VERDICT_STORAGE_KEY]: entries });
}

async function readFullScanStore(): Promise<Record<string, ScanResponse>> {
  const data = await chrome.storage.local.get(FULL_SCAN_STORAGE_KEY);
  return (data?.[FULL_SCAN_STORAGE_KEY] as Record<string, ScanResponse>) || {};
}

async function saveFullScan(key: string, res: ScanResponse) {
  const store = await readFullScanStore();
  store[key] = res;
  const keys = Object.keys(store);
  if (keys.length > MAX_STORED_FULL_SCANS) {
    keys
      .sort((a, b) => (store[a].created_at || "").localeCompare(store[b].created_at || ""))
      .slice(0, keys.length - MAX_STORED_FULL_SCANS)
      .forEach((oldKey) => {
        delete store[oldKey];
      });
  }
  await chrome.storage.local.set({ [FULL_SCAN_STORAGE_KEY]: store });
}

function toCachedVerdict(res: ScanResponse): CachedVerdict {
  return {
    scan_id: res.scan_id,
    verdict: res.verdict,
    threat_category: res.threat_category,
    is_malicious_prob: res.is_malicious_prob,
    risk_score: res.risk_score,
    confidence: res.confidence,
    latency_ms: res.latency_ms,
    mode: res.mode,
    created_at: res.created_at || new Date().toISOString(),
    in_spam: res.in_spam,
    spam_triage: res.spam_triage ?? null,
    moved_to_inbox: res.moved_to_inbox,
    move_error: res.move_error,
  };
}

async function saveVerdictForThread(threadKey: string | undefined, res: ScanResponse) {
  if (!threadKey) return;
  const store = await readVerdictStore();
  store[threadKey] = toCachedVerdict(res);
  await writeVerdictStore(store);
}

async function parseErrorDetail(res: Response): Promise<string> {
  let detail = `HTTP ${res.status}`;
  try {
    const errJson = await res.json();
    if (errJson?.detail) detail = String(errJson.detail);
  } catch {
    // ignore
  }
  return detail;
}

async function tryScanViaGmailApi(
  baseUrl: string,
  params: {
    messageId?: string;
    threadId?: string;
    threadKey?: string;
    mode: string;
    maskPii: boolean;
    spamTriage: boolean;
  },
): Promise<ScanResponse | null> {
  if (!params.messageId && !params.threadId) return null;
  const res = await fetch(`${baseUrl}/api/scan/gmail`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message_id: params.messageId,
      thread_id: params.threadId,
      thread_key: params.threadKey,
      mode: params.mode,
      mask_pii: params.maskPii,
      spam_triage: params.spamTriage,
    }),
  });
  if (res.status === 401 || res.status === 503) {
    return null;
  }
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res));
  }
  return (await res.json()) as ScanResponse;
}

async function tryMoveToInbox(
  baseUrl: string,
  params: { threadId?: string; messageId?: string },
): Promise<{ moved: boolean; status?: number; error?: string }> {
  if (!params.threadId && !params.messageId) {
    return { moved: false, error: "Missing Gmail thread or message ID." };
  }
  const res = await fetch(`${baseUrl}/api/gmail/move-to-inbox`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      thread_id: params.threadId,
      message_id: params.messageId,
    }),
  });
  if (!res.ok) {
    return { moved: false, status: res.status, error: await parseErrorDetail(res) };
  }
  return { moved: true };
}

async function maybeAutoMoveSpam(
  baseUrl: string,
  settings: ExtensionSettings,
  inSpamFolder: boolean,
  result: ScanResponse,
  ids: { threadId?: string; messageId?: string },
): Promise<ScanResponse> {
  const isSpam = inSpamFolder || Boolean(result.in_spam);
  if (
    !isSpam ||
    !settings.autoMoveSpam ||
    !result.spam_triage?.recommend_inbox_recovery ||
    (!ids.threadId && !ids.messageId)
  ) {
    return result;
  }
  const movedRes = await tryMoveToInbox(baseUrl, ids);
  if (movedRes.moved) {
    return { ...result, moved_to_inbox: true, move_error: undefined };
  }
  return { ...result, moved_to_inbox: false, move_error: movedRes.error };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "GET_SETTINGS") {
    getSettings()
      .then((settings) => sendResponse({ ok: true, settings }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "LOOKUP_THREADS") {
    const threadKeys = (message.threadKeys as string[]) || [];
    (async () => {
      try {
        const settings = await getSettings();
        const store = await readVerdictStore();
        const result: Record<string, CachedVerdict> = {};
        const missing: string[] = [];

        for (const key of threadKeys) {
          if (store[key]) {
            result[key] = store[key];
          } else {
            missing.push(key);
          }
        }

        if (missing.length > 0) {
          const baseUrl = settings.backendUrl.replace(/\/+$/, "");
          try {
            const res = await fetch(`${baseUrl}/api/history/lookup`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ thread_keys: missing.slice(0, 100) }),
            });
            if (res.ok) {
              const data = (await res.json()) as { verdicts?: Record<string, CachedVerdict> };
              const dbMatches = data.verdicts || {};
              let updated = false;
              for (const [k, v] of Object.entries(dbMatches)) {
                result[k] = v;
                store[k] = v;
                updated = true;
              }
              if (updated) {
                await writeVerdictStore(store);
              }
            }
          } catch {
            // Backend temporarily unavailable; return local cached verdicts cleanly.
          }
        }

        sendResponse({ ok: true, verdicts: result });
      } catch (err) {
        sendResponse({ ok: false, error: String(err), verdicts: {} });
      }
    })();
    return true;
  }

  if (message?.type === "SUBMIT_FEEDBACK") {
    const scanId = String(message.scanId || "");
    const feedback = message.feedback as FeedbackValue;
    (async () => {
      try {
        const settings = await getSettings();
        const baseUrl = settings.backendUrl.replace(/\/+$/, "");
        const res = await fetch(`${baseUrl}/api/history/${encodeURIComponent(scanId)}/feedback`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ feedback }),
        });
        if (!res.ok) throw new Error(await parseErrorDetail(res));
        sendResponse({ ok: true, feedback });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to save feedback",
        });
      }
    })();
    return true;
  }

  if (message?.type === "MOVE_TO_INBOX") {
    const threadId = message.threadId ? String(message.threadId) : undefined;
    const messageId = message.messageId ? String(message.messageId) : undefined;
    const threadKey = message.threadKey ? String(message.threadKey) : threadId;
    const scanId = message.scanId ? String(message.scanId) : undefined;
    (async () => {
      try {
        const settings = await getSettings();
        const baseUrl = settings.backendUrl.replace(/\/+$/, "");
        const res = await tryMoveToInbox(baseUrl, { threadId, messageId });
        if (!res.moved) {
          sendResponse({ ok: false, status: res.status, error: res.error || "Move failed" });
          return;
        }
        if (threadKey) {
          const store = await readVerdictStore();
          if (store[threadKey]) {
            store[threadKey] = {
              ...store[threadKey],
              moved_to_inbox: true,
              move_error: undefined,
            };
            await writeVerdictStore(store);
          }
        }
        const fullStore = await readFullScanStore();
        let fullUpdated = false;
        for (const [k, item] of Object.entries(fullStore)) {
          if ((threadKey && k.startsWith(`${threadKey}:`)) || (scanId && item.scan_id === scanId)) {
            fullStore[k] = { ...item, moved_to_inbox: true, move_error: undefined };
            fullUpdated = true;
          }
        }
        if (fullUpdated) {
          await chrome.storage.local.set({ [FULL_SCAN_STORAGE_KEY]: fullStore });
        }
        sendResponse({ ok: true, moved: true });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to move thread to Inbox",
        });
      }
    })();
    return true;
  }

  if (message?.type === "SCAN_INBOX_ROW") {
    const row = message.payload as InboxRowPayload;
    const isHover = Boolean(message.isHover);
    const force = Boolean(message.force);
    const inSpamFolder = Boolean(message.inSpamFolder);

    (async () => {
      if (isHover && inflightHoverCount >= MAX_INFLIGHT_HOVER) {
        sendResponse({ ok: false, skipped: true, error: "Hover concurrency cap reached" });
        return;
      }

      const estTokens = 550;
      const limitMsg = checkRateBudget(estTokens);
      if (limitMsg) {
        sendResponse({ ok: false, rateLimited: true, error: limitMsg });
        return;
      }

      if (isHover) inflightHoverCount += 1;
      try {
        const settings = await getSettings();
        if (!force) {
          const store = await readVerdictStore();
          const hit = store[row.threadKey];
          if (hit && (!inSpamFolder || hit.spam_triage)) {
            sendResponse({ ok: true, cachedVerdict: hit, cached: true });
            return;
          }
        }

        const baseUrl = settings.backendUrl.replace(/\/+$/, "");
        let result: ScanResponse | null = null;
        let usedFullMime = false;

        try {
          result = await tryScanViaGmailApi(baseUrl, {
            threadId: row.threadKey,
            threadKey: row.threadKey,
            mode: settings.mode,
            maskPii: settings.maskPii,
            spamTriage: inSpamFolder,
          });
          if (result) usedFullMime = true;
        } catch {
          result = null;
        }

        if (!result) {
          const previewText = [row.subject, row.snippet].filter(Boolean).join("\n\n").trim();
          if (!previewText) {
            sendResponse({ ok: false, error: "Empty inbox row text" });
            return;
          }
          const res = await fetch(`${baseUrl}/api/scan`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              channel: "email_text",
              subject: row.subject || undefined,
              sender_display: row.senderDisplay || undefined,
              sender_address: row.senderAddress || undefined,
              body_text: previewText,
              thread_key: row.threadKey,
              provider: settings.provider,
              mode: settings.mode,
              mask_pii: settings.maskPii,
              spam_triage: inSpamFolder,
            }),
          });
          if (!res.ok) throw new Error(await parseErrorDetail(res));
          result = (await res.json()) as ScanResponse;
        }

        recordUsage(estTokens, result.input_tokens);
        result = await maybeAutoMoveSpam(baseUrl, settings, inSpamFolder, result, {
          threadId: row.threadKey,
        });
        await saveVerdictForThread(row.threadKey, result);
        if (usedFullMime) {
          const fullKey = `${row.threadKey}:${settings.provider}:${settings.mode}:${settings.maskPii}`;
          await saveFullScan(fullKey, result);
        }

        sendResponse({ ok: true, cachedVerdict: toCachedVerdict(result), cached: false });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to scan row",
        });
      } finally {
        if (isHover) inflightHoverCount = Math.max(0, inflightHoverCount - 1);
      }
    })();

    return true;
  }

  if (message?.type === "SCAN_EMAIL") {
    const payload = message.payload as ExtractedEmailPayload;
    const force = Boolean(message.force);
    const inSpamFolder = Boolean(message.inSpamFolder);

    (async () => {
      try {
        const settings = await getSettings();
        const idPart = payload.threadKey || payload.messageId || payload.signature;
        const fullKey = `${idPart}:${settings.provider}:${settings.mode}:${settings.maskPii}`;
        const sigKey = `${payload.signature}:${settings.provider}:${settings.mode}:${settings.maskPii}`;

        if (!force) {
          const fullStore = await readFullScanStore();
          const hit = fullStore[fullKey] || fullStore[sigKey];
          if (hit && (!inSpamFolder || hit.spam_triage)) {
            await saveVerdictForThread(payload.threadKey, hit);
            sendResponse({ ok: true, result: hit, cached: true });
            return;
          }
        }

        const estTokens = Math.max(500, Math.round(payload.bodyText.length / 4) + 600);
        const limitMsg = checkRateBudget(estTokens);
        if (limitMsg) {
          sendResponse({ ok: false, rateLimited: true, error: limitMsg });
          return;
        }

        const baseUrl = settings.backendUrl.replace(/\/+$/, "");
        let result: ScanResponse | null = null;

        try {
          result = await tryScanViaGmailApi(baseUrl, {
            messageId: payload.messageId,
            threadId: payload.threadKey,
            threadKey: payload.threadKey,
            mode: settings.mode,
            maskPii: settings.maskPii,
            spamTriage: inSpamFolder,
          });
        } catch {
          result = null;
        }

        if (!result) {
          const res = await fetch(`${baseUrl}/api/scan`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              channel: "email_text",
              subject: payload.subject || undefined,
              sender_display: payload.senderDisplay || undefined,
              sender_address: payload.senderAddress || undefined,
              body_text: payload.bodyText,
              links: payload.links,
              link_items: payload.linkItems,
              attachments: payload.attachments,
              thread_key: payload.threadKey,
              provider: settings.provider,
              mode: settings.mode,
              mask_pii: settings.maskPii,
              spam_triage: inSpamFolder,
            }),
          });
          if (!res.ok) throw new Error(await parseErrorDetail(res));
          result = (await res.json()) as ScanResponse;
        }

        recordUsage(estTokens, result.input_tokens);
        result = await maybeAutoMoveSpam(baseUrl, settings, inSpamFolder, result, {
          threadId: payload.threadKey,
          messageId: payload.messageId,
        });
        await saveVerdictForThread(payload.threadKey, result);
        await saveFullScan(fullKey, result);
        if (sigKey !== fullKey) {
          await saveFullScan(sigKey, result);
        }
        sendResponse({ ok: true, result, cached: false });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to reach PhishGuard backend",
        });
      }
    })();

    return true;
  }

  return false;
});
