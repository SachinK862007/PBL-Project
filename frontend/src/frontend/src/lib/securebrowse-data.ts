import { createContext, useContext } from "react";
import type { RiskLevel } from "./risk";

export type SignalTone = "success" | "warning" | "info" | "destructive";

export interface DetectionSignal {
  id: string;
  label: string;
  detail: string;
  tone: SignalTone;
}

export interface ScanRecord {
  id: string;
  domain: string;
  /** ISO date, e.g. "2026-11-24". */
  date: string;
  /** 24h time, e.g. "14:32". */
  time: string;
  score: number;
  level: RiskLevel;
  action: string;
  explanation: string;
  signals: DetectionSignal[];
  warningSigns: string[];
  verified: boolean;
}

export interface ProtectionSettings {
  protectionEnabled: boolean;
  blockHighRisk: boolean;
  warnSuspicious: boolean;
  storeHistory: boolean;
  shareAnonymousStats: boolean;
  lockProtection: boolean;
}

export interface AppState {
  protectionEnabled: boolean;
  history: ScanRecord[];
  settings: ProtectionSettings;
  currentSite: ScanRecord;
}

export interface AppActions {
  setProtectionEnabled: (enabled: boolean) => void;
  updateSettings: (patch: Partial<ProtectionSettings>) => void;
  addScan: (record: ScanRecord) => void;
  clearHistory: () => void;
}

export type AppStore = AppState & AppActions;

export const AppStateContext = createContext<AppStore | null>(null);

export function useAppState(): AppStore {
  const store = useContext(AppStateContext);
  if (!store) {
    throw new Error("useAppState must be used within AppStateProvider");
  }
  return store;
}

export const CURRENT_SITE: ScanRecord = {
  id: "scan-current",
  domain: "example.com",
  date: "2026-11-24",
  time: "14:32",
  score: 82,
  level: "safe",
  action: "Allowed",
  explanation: "No threats detected on this domain.",
  verified: true,
  signals: [
    {
      id: "ssl",
      label: "SSL Certificate",
      detail: "Valid & active",
      tone: "success",
    },
    {
      id: "cookies",
      label: "Third-Party Cookies",
      detail: "8 trackers found",
      tone: "warning",
    },
    {
      id: "csp",
      label: "Content Security",
      detail: "Standard policy active",
      tone: "info",
    },
  ],
  warningSigns: [
    "Eight third-party trackers request cross-site cookies.",
    "No phishing patterns detected in the page structure.",
  ],
};

export const SAMPLE_HISTORY: ScanRecord[] = [
  CURRENT_SITE,
  {
    id: "scan-2",
    domain: "secure-bank-login.co",
    date: "2026-11-24",
    time: "13:08",
    score: 18,
    level: "high-risk",
    action: "Blocked",
    explanation:
      "This domain imitates a bank login page and was blocked before loading.",
    verified: false,
    signals: [
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: "Mismatched issuer",
        tone: "destructive",
      },
      {
        id: "domain",
        label: "Domain Reputation",
        detail: "Registered 3 days ago",
        tone: "destructive",
      },
      {
        id: "form",
        label: "Credential Form",
        detail: "Posts to unknown host",
        tone: "warning",
      },
    ],
    warningSigns: [
      "Domain registered three days ago.",
      "Login form submits credentials to an unrelated host.",
      "Brand logo copied from a major bank.",
    ],
  },
  {
    id: "scan-3",
    domain: "docs.workspace.io",
    date: "2026-11-23",
    time: "18:45",
    score: 91,
    level: "safe",
    action: "Allowed",
    explanation: "Trusted documentation host with a valid certificate.",
    verified: true,
    signals: [
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: "Valid & active",
        tone: "success",
      },
      {
        id: "cookies",
        label: "Third-Party Cookies",
        detail: "No trackers found",
        tone: "success",
      },
      {
        id: "csp",
        label: "Content Security",
        detail: "Strict policy active",
        tone: "success",
      },
    ],
    warningSigns: [],
  },
  {
    id: "scan-4",
    domain: "free-gift-cards.net",
    date: "2026-11-23",
    time: "11:20",
    score: 52,
    level: "suspicious",
    action: "Warned",
    explanation:
      "Aggressive pop-ups and a countdown timer suggest a scam giveaway.",
    verified: false,
    signals: [
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: "Valid but new",
        tone: "warning",
      },
      {
        id: "popups",
        label: "Pop-up Behavior",
        detail: "4 exit-intent pop-ups",
        tone: "warning",
      },
      {
        id: "csp",
        label: "Content Security",
        detail: "No policy set",
        tone: "info",
      },
    ],
    warningSigns: [
      "Countdown timer pressures immediate action.",
      "Requests payment details for a free prize.",
    ],
  },
  {
    id: "scan-5",
    domain: "news.dailybrief.com",
    date: "2026-11-22",
    time: "09:14",
    score: 76,
    level: "safe",
    action: "Allowed",
    explanation: "Established news site with minor ad trackers.",
    verified: true,
    signals: [
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: "Valid & active",
        tone: "success",
      },
      {
        id: "cookies",
        label: "Third-Party Cookies",
        detail: "3 ad trackers found",
        tone: "warning",
      },
      {
        id: "csp",
        label: "Content Security",
        detail: "Standard policy active",
        tone: "info",
      },
    ],
    warningSigns: ["Three advertising trackers request cookies."],
  },
  {
    id: "scan-6",
    domain: "account-verify.support",
    date: "2026-11-21",
    time: "20:02",
    score: 31,
    level: "high-risk",
    action: "Blocked",
    explanation: "Lookalike support domain asking for account recovery codes.",
    verified: false,
    signals: [
      {
        id: "domain",
        label: "Domain Reputation",
        detail: "Lookalike pattern",
        tone: "destructive",
      },
      {
        id: "form",
        label: "Credential Form",
        detail: "Requests recovery codes",
        tone: "destructive",
      },
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: "Free certificate",
        tone: "warning",
      },
    ],
    warningSigns: [
      "Domain mimics a known support address.",
      "Asks for one-time recovery codes.",
    ],
  },
];

export const DEFAULT_SETTINGS: ProtectionSettings = {
  protectionEnabled: true,
  blockHighRisk: true,
  warnSuspicious: true,
  storeHistory: true,
  shareAnonymousStats: false,
  lockProtection: false,
};

export const INITIAL_STATE: AppState = {
  protectionEnabled: true,
  history: SAMPLE_HISTORY,
  settings: DEFAULT_SETTINGS,
  currentSite: CURRENT_SITE,
};

/** Build a scan record from a raw URL string for the simulated scanner. */
export function buildScanFromUrl(rawUrl: string): ScanRecord {
  const cleaned = rawUrl
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "");
  const domain = cleaned || "unknown-site.com";
  const seed = domain.split("").reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
  const score = 30 + (seed % 65);
  const level: RiskLevel =
    score >= 70 ? "safe" : score >= 40 ? "suspicious" : "high-risk";
  const now = new Date();
  const date = now.toISOString().slice(0, 10);
  const time = now.toTimeString().slice(0, 5);
  const safe = level === "safe";
  return {
    id: `scan-${now.getTime()}`,
    domain,
    date,
    time,
    score,
    level,
    action: safe ? "Allowed" : level === "suspicious" ? "Warned" : "Blocked",
    explanation: safe
      ? "No threats detected on this domain."
      : level === "suspicious"
        ? "Some signals look unusual. Review the warning signs before continuing."
        : "Multiple high-risk signals detected. This site is not safe to visit.",
    verified: safe,
    signals: [
      {
        id: "ssl",
        label: "SSL Certificate",
        detail: safe ? "Valid & active" : "Weak or unverified",
        tone: safe ? "success" : "warning",
      },
      {
        id: "cookies",
        label: "Third-Party Cookies",
        detail: safe ? "2 trackers found" : "9 trackers found",
        tone: safe ? "warning" : "destructive",
      },
      {
        id: "csp",
        label: "Content Security",
        detail: safe ? "Standard policy active" : "No policy set",
        tone: safe ? "info" : "warning",
      },
    ],
    warningSigns: safe
      ? ["No phishing patterns detected in the page structure."]
      : [
          "Domain age and reputation look suspicious.",
          "Page requests sensitive information unexpectedly.",
        ],
  };
}
