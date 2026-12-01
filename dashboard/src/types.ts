export type Channel = "email_text" | "email_eml" | "sms" | "multimodal";
export type ProviderName = "gemini_decision";
export type QuestionMode = "rubric" | "direct";
export type Verdict = "Safe" | "Suspicious" | "Malicious";

export interface SpamTriageResult {
  category:
    | "genuine_otp_or_security"
    | "genuine_transactional"
    | "marketing_spam"
    | "malicious_threat";
  confidence: number;
  probabilities: Record<string, number>;
  recommend_inbox_recovery: boolean;
  reason: string;
}

export interface SignalResult {
  key: string;
  label: string;
  probability: number;
  triggered: boolean;
}

export interface RedactionSummary {
  enabled: boolean;
  emails_masked: number;
  phones_masked: number;
  ids_masked: number;
  names_masked: number;
}

export interface ExtractedURL {
  url: string;
  domain: string;
  is_shortener: boolean;
  is_ip_literal: boolean;
  display_text_mismatch: boolean;
  is_punycode?: boolean;
  has_userinfo_at?: boolean;
  has_unusual_port?: boolean;
  has_brand_subdomain?: boolean;
  is_form_action?: boolean;
}

export interface AuthSignals {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  reply_to_mismatch: boolean;
  return_path_mismatch: boolean;
}

export interface ScanResponse {
  scan_id: string;
  created_at: string;
  channel: Channel;
  provider: ProviderName;
  model: string;
  mode: QuestionMode;
  verdict: Verdict;
  threat_category: string;
  category_probabilities: Record<string, number>;
  is_malicious_prob: number;
  risk_score: number;
  risk_score_normalized: number;
  confidence: number;
  signals: SignalResult[];
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  estimated_cost_usd: number;
  redaction_summary: RedactionSummary;
  urls_detected: ExtractedURL[];
  auth_signals: AuthSignals;
  masked_preview: string;
  in_spam?: boolean;
  spam_triage?: SpamTriageResult | null;
  moved_to_inbox?: boolean;
}

export interface HistoryItem {
  scan_id: string;
  created_at: string;
  channel: Channel;
  provider: ProviderName;
  model: string;
  mode: QuestionMode;
  verdict: Verdict;
  threat_category: string;
  risk_score: number;
  confidence: number;
  latency_ms: number;
  input_tokens: number;
  estimated_cost_usd: number;
  masked_preview: string;
  user_feedback: string | null;
  signals: SignalResult[];
  in_spam?: boolean;
  spam_triage?: SpamTriageResult | null;
  moved_to_inbox?: boolean;
}

export interface ModelBenchmarkMetrics {
  evaluated_count: number;
  error_count: number;
  tp?: number;
  fp?: number;
  tn?: number;
  fn?: number;
  accuracy?: number;
  precision?: number;
  recall?: number;
  f1?: number;
  false_positive_rate?: number;
  roc_auc?: number | null;
  brier_score?: number;
  ece?: number;
  latency_mean_ms?: number;
  latency_p50_ms?: number;
  latency_p95_ms?: number;
  avg_input_tokens?: number;
  avg_output_tokens?: number;
  total_cost_usd?: number;
  cost_per_1k_usd?: number;
}

export interface BenchmarkRun {
  id: string;
  name: string;
  created_at: string;
  dataset_name: string;
  sample_count: number;
  config: Record<string, unknown>;
  summary_metrics: Record<string, ModelBenchmarkMetrics>;
}

export interface HealthResponse {
  status: string;
  providers: Record<string, { configured: boolean; supports_multimodal: boolean }>;
  gmail_oauth?: {
    configured: boolean;
    connected: boolean;
    email: string | null;
  };
  default_mask_pii: boolean;
}

export interface DemoGmailSendResponse {
  sent: boolean;
  message_id: string;
  thread_id: string;
  to: string;
  subject: string;
}
