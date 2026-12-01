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
const autoMoveSpamCheck = document.getElementById("auto-move-spam") as HTMLInputElement;
const saveBtn = document.getElementById("save-btn") as HTMLButtonElement;
const openDashBtn = document.getElementById("open-dash-btn") as HTMLButtonElement;
const statusEl = document.getElementById("status") as HTMLDivElement;
const gmailStatusText = document.getElementById("gmail-status-text") as HTMLSpanElement;
const gmailAuthBtn = document.getElementById("gmail-auth-btn") as HTMLButtonElement;
const demoBox = document.getElementById("demo-box") as HTMLDivElement;
const demoPresetSelect = document.getElementById("demo-preset") as HTMLSelectElement;
const sendDemoBtn = document.getElementById("send-demo-btn") as HTMLButtonElement;

function setStatus(message: string, isWarn = false) {
  statusEl.textContent = message;
  statusEl.style.color = isWarn ? "var(--warn)" : "var(--ok)";
}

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
      demoBox.hidden = true;
      return;
    }
    gmailAuthBtn.hidden = false;
    if (data.connected) {
      gmailStatusText.textContent = data.email ? `Connected: ${data.email}` : "Connected";
      gmailAuthBtn.textContent = "Disconnect";
      gmailAuthBtn.dataset.action = "disconnect";
      demoBox.hidden = false;
    } else {
      gmailStatusText.textContent = "Not connected (DOM mode)";
      gmailAuthBtn.textContent = "Connect";
      gmailAuthBtn.dataset.action = "connect";
      demoBox.hidden = true;
    }
  } catch {
    gmailStatusText.textContent = "Backend unreachable";
    gmailAuthBtn.hidden = true;
    demoBox.hidden = true;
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
  autoMoveSpamCheck.checked = stored.autoMoveSpam;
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
    autoMoveSpam: autoMoveSpamCheck.checked,
  };
  await chrome.storage.sync.set(updated);
  applyTheme(updated.theme);
  setStatus("Settings saved.");
  window.setTimeout(() => {
    statusEl.textContent = "";
  }, 2000);
});

sendDemoBtn.addEventListener("click", async () => {
  const base = (backendInput.value.trim() || DEFAULT_SETTINGS.backendUrl).replace(/\/+$/, "");
  sendDemoBtn.disabled = true;
  sendDemoBtn.textContent = "Sending...";
  setStatus("");
  try {
    const res = await fetch(`${base}/api/demo/send-gmail`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ preset: demoPresetSelect.value }),
    });
    const body = (await res.json().catch(() => ({}))) as {
      detail?: string;
      to?: string;
      subject?: string;
    };
    if (!res.ok) {
      if (res.status === 403 || res.status === 401) {
        gmailAuthBtn.hidden = false;
        gmailAuthBtn.textContent = "Reconnect";
        gmailAuthBtn.dataset.action = "connect";
      }
      setStatus(body.detail || `Failed (${res.status})`, true);
      return;
    }
    setStatus(`Sent to ${body.to || "inbox"}. Refresh Gmail to view.`);
  } catch {
    setStatus("Backend unreachable", true);
  } finally {
    sendDemoBtn.disabled = false;
    sendDemoBtn.textContent = "Send";
  }
});

openDashBtn.addEventListener("click", () => {
  const target = dashboardInput.value.trim() || DEFAULT_SETTINGS.dashboardUrl;
  void chrome.tabs.create({ url: target });
});

void init();
