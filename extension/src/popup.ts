import {
  DEFAULT_SETTINGS,
  type ExtensionSettings,
  type QuestionMode,
  type ThemeChoice,
} from "./types";

const backendInput = document.getElementById("backend-url") as HTMLInputElement;
const dashboardInput = document.getElementById("dashboard-url") as HTMLInputElement;
const modeSelect = document.getElementById("mode") as HTMLSelectElement;
const themeSelect = document.getElementById("theme") as HTMLSelectElement;
const autoScanCheck = document.getElementById("auto-scan") as HTMLInputElement;
const hoverScanCheck = document.getElementById("hover-scan") as HTMLInputElement;
const maskPiiCheck = document.getElementById("mask-pii") as HTMLInputElement;
const saveBtn = document.getElementById("save-btn") as HTMLButtonElement;
const openDashBtn = document.getElementById("open-dash-btn") as HTMLButtonElement;
const statusEl = document.getElementById("status") as HTMLDivElement;
const gmailStatusText = document.getElementById("gmail-status-text") as HTMLSpanElement;
const gmailAuthBtn = document.getElementById("gmail-auth-btn") as HTMLButtonElement;

function applyTheme(choice: ThemeChoice) {
  const resolved =
    choice === "auto"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : choice;
  document.documentElement.setAttribute("data-theme", resolved);
}

async function refreshGmailStatus(backendUrl: string) {
  const base = backendUrl.replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/api/auth/google/status`);
    if (!res.ok) throw new Error();
    const data = (await res.json()) as {
      configured: boolean;
      connected: boolean;
      email: string | null;
    };
    if (!data.configured) {
      gmailStatusText.textContent = "DOM mode (OAuth unconfigured)";
      gmailAuthBtn.hidden = true;
      return;
    }
    gmailAuthBtn.hidden = false;
    if (data.connected) {
      gmailStatusText.textContent = data.email ? `Connected: ${data.email}` : "Connected";
      gmailAuthBtn.textContent = "Disconnect";
      gmailAuthBtn.dataset.action = "disconnect";
    } else {
      gmailStatusText.textContent = "Not connected (DOM mode)";
      gmailAuthBtn.textContent = "Connect";
      gmailAuthBtn.dataset.action = "connect";
    }
  } catch {
    gmailStatusText.textContent = "Backend unreachable";
    gmailAuthBtn.hidden = true;
  }
}

async function init() {
  const stored = (await chrome.storage.sync.get(DEFAULT_SETTINGS)) as ExtensionSettings;
  backendInput.value = stored.backendUrl;
  dashboardInput.value = stored.dashboardUrl;
  modeSelect.value = stored.mode;
  themeSelect.value = stored.theme;
  autoScanCheck.checked = stored.autoScan;
  hoverScanCheck.checked = stored.hoverScan;
  maskPiiCheck.checked = stored.maskPii;
  applyTheme(stored.theme);
  await refreshGmailStatus(stored.backendUrl);
}

themeSelect.addEventListener("change", () => {
  applyTheme(themeSelect.value as ThemeChoice);
});

gmailAuthBtn.addEventListener("click", async () => {
  const base = (backendInput.value.trim() || DEFAULT_SETTINGS.backendUrl).replace(/\/+$/, "");
  if (gmailAuthBtn.dataset.action === "disconnect") {
    try {
      await fetch(`${base}/api/auth/google/disconnect`, { method: "POST" });
      await refreshGmailStatus(base);
    } catch {
      gmailStatusText.textContent = "Backend unreachable";
    }
  } else {
    void chrome.tabs.create({ url: `${base}/api/auth/google/login` });
  }
});

saveBtn.addEventListener("click", async () => {
  const updated: ExtensionSettings = {
    backendUrl: backendInput.value.trim() || DEFAULT_SETTINGS.backendUrl,
    dashboardUrl: dashboardInput.value.trim() || DEFAULT_SETTINGS.dashboardUrl,
    provider: "gemini_decision",
    mode: modeSelect.value as QuestionMode,
    theme: themeSelect.value as ThemeChoice,
    autoScan: autoScanCheck.checked,
    hoverScan: hoverScanCheck.checked,
    maskPii: maskPiiCheck.checked,
  };
  await chrome.storage.sync.set(updated);
  applyTheme(updated.theme);
  statusEl.textContent = "Settings saved.";
  window.setTimeout(() => {
    statusEl.textContent = "";
  }, 2000);
});

openDashBtn.addEventListener("click", () => {
  const target = dashboardInput.value.trim() || DEFAULT_SETTINGS.dashboardUrl;
  void chrome.tabs.create({ url: target });
});

void init();
