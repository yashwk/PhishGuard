export type ProviderName = "gemini_decision";
export type QuestionMode = "rubric" | "direct";
export type Verdict = "Safe" | "Suspicious" | "Malicious";
export type FeedbackValue = "correct" | "false_positive" | "false_negative";
export type ThemeChoice = "auto" | "dark" | "light";

export interface ExtensionSettings {
  backendUrl: string;
  dashboardUrl: string;
  provider: ProviderName;
  mode: QuestionMode;
  theme: ThemeChoice;
  autoScan: boolean;
  hoverScan: boolean;
  maskPii: boolean;
  autoMoveSpam: boolean;
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  backendUrl: "http://127.0.0.1:8000",
  dashboardUrl: "http://127.0.0.1:5173",
  provider: "gemini_decision",
  mode: "rubric",
  theme: "auto",
  autoScan: true,
  hoverScan: true,
  maskPii: true,
  autoMoveSpam: true,
};

export interface LinkItem {
  href: string;
  text: string;
}

export interface ExtractedEmailPayload {
  signature: string;
  threadKey?: string;
  messageId?: string;
  subject: string;
  senderDisplay: string;
  senderAddress: string;
  bodyText: string;
  links: string[];
  linkItems: LinkItem[];
  attachments: string[];
}

export interface InboxRowPayload {
  threadKey: string;
  subject: string;
  senderDisplay: string;
  senderAddress: string;
  snippet: string;
}

export type SpamTriageCategory =
  | "genuine_otp_or_security"
  | "genuine_transactional"
  | "marketing_spam"
  | "malicious_threat";

export interface SpamTriageResult {
  category: SpamTriageCategory;
  confidence: number;
  probabilities: Record<string, number>;
  recommend_inbox_recovery: boolean;
  reason: string;
}

export interface CachedVerdict {
  scan_id: string;
  verdict: Verdict;
  threat_category: string;
  is_malicious_prob: number;
  risk_score: number;
  confidence: number;
  latency_ms: number;
  mode: string;
  created_at: string;
  in_spam?: boolean;
  spam_triage?: SpamTriageResult | null;
  moved_to_inbox?: boolean;
  move_error?: string;
}

export interface SignalResult {
  key: string;
  label: string;
  probability: number;
  triggered: boolean;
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

export interface ScanResponse {
  scan_id: string;
  created_at: string;
  provider: ProviderName;
  model: string;
  mode: QuestionMode;
  verdict: Verdict;
  threat_category: string;
  is_malicious_prob: number;
  risk_score: number;
  confidence: number;
  signals: SignalResult[];
  urls_detected: ExtractedURL[];
  latency_ms: number;
  input_tokens: number;
  estimated_cost_usd: number;
  redaction_summary: {
    enabled: boolean;
    emails_masked: number;
    phones_masked: number;
    ids_masked: number;
    names_masked: number;
  };
  in_spam?: boolean;
  spam_triage?: SpamTriageResult | null;
  moved_to_inbox?: boolean;
  move_error?: string;
}
