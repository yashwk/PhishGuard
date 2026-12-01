import type {
  BenchmarkRun,
  Channel,
  DemoGmailSendResponse,
  HealthResponse,
  HistoryItem,
  ProviderName,
  QuestionMode,
  ScanResponse,
} from "./types";

const BASE = "";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, init);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // ignore non-json body
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/health");
}

export function scanText(payload: {
  channel: Channel;
  subject?: string;
  sender_display?: string;
  sender_address?: string;
  body_text: string;
  provider: ProviderName;
  mode: QuestionMode;
  mask_pii: boolean;
}): Promise<ScanResponse> {
  return requestJson<ScanResponse>("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function scanEmlFile(
  file: File,
  provider: ProviderName,
  mode: QuestionMode,
  maskPii: boolean,
): Promise<ScanResponse> {
  const form = new FormData();
  form.append("file", file);
  form.append("provider", provider);
  form.append("mode", mode);
  form.append("mask_pii", String(maskPii));
  return requestJson<ScanResponse>("/api/scan/eml", {
    method: "POST",
    body: form,
  });
}

export function scanMultimodalFile(
  file: File,
  contextText: string,
  mode: QuestionMode,
  maskPii: boolean,
): Promise<ScanResponse> {
  const form = new FormData();
  form.append("file", file);
  form.append("context_text", contextText);
  form.append("mode", mode);
  form.append("mask_pii", String(maskPii));
  return requestJson<ScanResponse>("/api/scan/multimodal", {
    method: "POST",
    body: form,
  });
}

export function fetchHistory(limit = 50): Promise<HistoryItem[]> {
  return requestJson<HistoryItem[]>(`/api/history?limit=${limit}`);
}

export function submitFeedback(
  scanId: string,
  feedback: "correct" | "false_positive" | "false_negative",
): Promise<{ scan_id: string; feedback: string }> {
  return requestJson(`/api/history/${scanId}/feedback`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ feedback }),
  });
}

export function fetchBenchmarks(): Promise<BenchmarkRun[]> {
  return requestJson<BenchmarkRun[]>("/api/benchmarks");
}

export function sendDemoGmail(payload: {
  preset?: string;
  to_email?: string;
  subject?: string;
  sender_display?: string;
  body_text?: string;
}): Promise<DemoGmailSendResponse> {
  return requestJson<DemoGmailSendResponse>("/api/demo/send-gmail", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}
