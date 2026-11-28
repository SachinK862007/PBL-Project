import { RiskBadge } from "@/components/logs/RiskBadge";
import { ClearHistoryDialog } from "@/components/settings/ClearHistoryDialog";
import { PinSetup } from "@/components/settings/PinSetup";
import { SettingRow, SettingsSection } from "@/components/settings/SettingRow";
import { Button } from "@/components/ui/button";
import { Toaster } from "@/components/ui/sonner";
import { type RiskLevel, clampScore, riskMeta } from "@/lib/risk";
import { type ScanRecord, useAppState } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { Link } from "@tanstack/react-router";
import {
  ArrowLeft,
  CalendarClock,
  Database,
  Eye,
  History,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

const HISTORY_CAP = 50;

const ACTION_TONE: Record<string, string> = {
  Allowed: "text-success",
  Warned: "text-warning",
  Blocked: "text-destructive",
};

function formatDate(iso: string): string {
  const date = new Date(`${iso}T00:00:00`);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function ScoreRing({ score, level }: { score: number; level: RiskLevel }) {
  const meta = riskMeta(level);
  const value = clampScore(score);
  const radius = 46;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (value / 100) * circumference;

  return (
    <div
      data-ocid="details.score_ring"
      className="relative grid size-32 shrink-0 place-items-center"
    >
      <svg
        viewBox="0 0 120 120"
        className="size-32 -rotate-90"
        aria-hidden="true"
      >
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          strokeWidth="9"
          className="ring-gauge"
        />
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          strokeWidth="9"
          strokeLinecap="round"
          stroke={meta.color}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{
            transition: "stroke-dashoffset 0.7s cubic-bezier(0.4,0,0.2,1)",
          }}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="tabular font-display text-3xl font-semibold leading-none text-foreground">
          {value}
        </span>
        <span className="mt-1 text-[10px] font-medium uppercase tracking-[0.14em] text-muted-foreground">
          Score
        </span>
      </div>
    </div>
  );
}

function HistoryRow({ record, index }: { record: ScanRecord; index: number }) {
  return (
    <tr
      data-ocid={`details.history.row.${index + 1}`}
      className="border-b border-border/60 transition-smooth last:border-0 hover:bg-card/60"
    >
      <td className="py-3 pl-4 pr-3">
        <p className="truncate font-medium text-foreground">{record.domain}</p>
        <p className="mt-0.5 text-[11px] text-muted-foreground">
          {record.explanation}
        </p>
      </td>
      <td className="whitespace-nowrap px-3 py-3 text-muted-foreground">
        <span className="block">{formatDate(record.date)}</span>
        <span className="tabular block text-[11px] text-muted-foreground/80">
          {record.time}
        </span>
      </td>
      <td className="px-3 py-3">
        <RiskBadge level={record.level} />
      </td>
      <td className="whitespace-nowrap py-3 pl-3 pr-4 text-right">
        <span
          className={cn(
            "text-[12px] font-semibold",
            ACTION_TONE[record.action] ?? "text-muted-foreground",
          )}
        >
          {record.action}
        </span>
      </td>
    </tr>
  );
}

export default function FullDetailsPage() {
  const {
    currentSite,
    protectionEnabled,
    setProtectionEnabled,
    settings,
    updateSettings,
    history,
    clearHistory,
  } = useAppState();
  const [clearOpen, setClearOpen] = useState(false);
  const [pin, setPin] = useState<string | null>(null);

  const meta = riskMeta(currentSite.level);
  const used = history.length;
  const pct = Math.min(100, Math.round((used / HISTORY_CAP) * 100));

  const handleProtectionToggle = (enabled: boolean) => {
    setProtectionEnabled(enabled);
    if (enabled) {
      toast.success("Protection is back on", {
        description: "Every page you open is being scanned again.",
      });
    } else {
      toast.warning("Protection turned off", {
        description: "Sites will load without safety checks.",
      });
    }
  };

  return (
    <div
      data-ocid="details.page"
      className="min-h-dvh w-full bg-background bg-ambient"
    >
      <Toaster position="top-center" richColors closeButton />

      {/* Top bar */}
      <header className="sticky top-0 z-30 border-b border-border bg-card/95 backdrop-blur supports-[backdrop-filter]:bg-card/80">
        <div className="mx-auto flex w-full max-w-6xl items-center justify-between gap-4 px-5 py-3.5 sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-gradient-primary shadow-primary-glow">
              <ShieldCheck
                className="size-5 text-primary-foreground"
                strokeWidth={2.4}
              />
            </span>
            <div className="min-w-0">
              <p className="truncate font-display text-[15px] font-semibold tracking-tight text-foreground">
                SecureBrowse
              </p>
              <p className="truncate text-[11px] text-muted-foreground">
                Full protection details
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span
              data-ocid="details.protection_status"
              className={cn(
                "hidden items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium transition-smooth sm:inline-flex",
                protectionEnabled
                  ? "border-success/30 bg-success/12 text-success"
                  : "border-border bg-muted/40 text-muted-foreground",
              )}
            >
              <span
                className={cn(
                  "size-1.5 rounded-full",
                  protectionEnabled ? "bg-success" : "bg-muted-foreground",
                )}
              />
              {protectionEnabled ? "Protection ON" : "Protection OFF"}
            </span>
            <Button
              asChild
              variant="outline"
              data-ocid="details.back_button"
              className="h-9 rounded-full border-border bg-secondary/40 px-4 text-[13px] font-medium text-foreground transition-smooth hover:bg-secondary/70"
            >
              <Link to="/">
                <ArrowLeft className="size-4" strokeWidth={2.4} />
                Back to popup
              </Link>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl px-5 py-6 sm:px-8 sm:py-8">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
          {/* Left column: current site + history */}
          <div className="flex min-w-0 flex-col gap-5">
            {/* Current site hero */}
            <section
              data-ocid="details.current_site.section"
              className="relative overflow-hidden rounded-2xl border border-border bg-gradient-panel p-5 shadow-panel sm:p-6"
            >
              <div className="pointer-events-none absolute inset-x-0 -top-24 h-48 bg-[radial-gradient(60%_100%_at_50%_100%,oklch(0.64_0.185_258/0.16),transparent)]" />
              <div className="relative flex flex-col gap-5 sm:flex-row sm:items-center">
                <ScoreRing
                  score={currentSite.score}
                  level={currentSite.level}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="min-w-0 truncate font-display text-xl font-semibold text-foreground">
                      {currentSite.domain}
                    </h1>
                    <RiskBadge level={currentSite.level} />
                  </div>
                  <p className="mt-2 text-[13px] leading-relaxed text-muted-foreground">
                    {currentSite.explanation}
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5">
                      <CalendarClock className="size-3.5" strokeWidth={2.2} />
                      Scanned {formatDate(currentSite.date)} at{" "}
                      {currentSite.time}
                    </span>
                    <span
                      className={cn(
                        "inline-flex items-center gap-1.5 font-medium",
                        meta.textClass,
                      )}
                    >
                      <ShieldCheck className="size-3.5" strokeWidth={2.2} />
                      {meta.label} · {currentSite.action}
                    </span>
                  </div>
                </div>
              </div>

              {/* Detection signals */}
              <div className="relative mt-5">
                <h2 className="mb-2.5 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
                  Detection signals
                </h2>
                <ul
                  data-ocid="details.signals.list"
                  className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
                >
                  {currentSite.signals.map((signal, index) => (
                    <li
                      key={signal.id}
                      data-ocid={`details.signals.item.${index + 1}`}
                      className="rounded-xl border border-border/70 bg-card/60 p-3 transition-smooth hover:border-border hover:bg-card/85"
                    >
                      <p className="text-[12px] font-semibold text-foreground">
                        {signal.label}
                      </p>
                      <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
                        {signal.detail}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            </section>

            {/* Scan history */}
            <section
              data-ocid="details.history.section"
              className="rounded-2xl border border-border bg-card/70 shadow-subtle"
            >
              <div className="flex items-center justify-between gap-3 border-b border-border/70 px-4 py-3.5 sm:px-5">
                <div className="flex items-center gap-2">
                  <History
                    className="size-4 text-muted-foreground"
                    strokeWidth={2.2}
                  />
                  <h2 className="font-display text-[15px] font-semibold text-foreground">
                    Scan history
                  </h2>
                </div>
                <span className="tabular text-[11px] text-muted-foreground">
                  {used} {used === 1 ? "record" : "records"}
                </span>
              </div>

              {used === 0 ? (
                <div
                  data-ocid="details.history.empty_state"
                  className="flex flex-col items-center gap-2 px-6 py-12 text-center"
                >
                  <span className="grid size-11 place-items-center rounded-full border border-border bg-muted/40">
                    <History
                      className="size-5 text-muted-foreground"
                      strokeWidth={2}
                    />
                  </span>
                  <p className="text-[13px] font-medium text-foreground">
                    No scans recorded yet
                  </p>
                  <p className="max-w-xs text-[12px] leading-relaxed text-muted-foreground">
                    Pages you visit will appear here with their risk level and
                    the action SecureBrowse took.
                  </p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[520px] border-collapse text-left text-[13px]">
                    <thead>
                      <tr className="border-b border-border/70 text-[10px] uppercase tracking-wider text-muted-foreground">
                        <th
                          scope="col"
                          className="py-2.5 pl-4 pr-3 font-semibold sm:pl-5"
                        >
                          Domain
                        </th>
                        <th scope="col" className="px-3 py-2.5 font-semibold">
                          Date &amp; time
                        </th>
                        <th scope="col" className="px-3 py-2.5 font-semibold">
                          Risk
                        </th>
                        <th
                          scope="col"
                          className="py-2.5 pl-3 pr-4 text-right font-semibold sm:pr-5"
                        >
                          Action
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.map((record, index) => (
                        <HistoryRow
                          key={record.id}
                          record={record}
                          index={index}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>

          {/* Right column: settings */}
          <div className="flex min-w-0 flex-col gap-5">
            <SettingsSection
              ocid="details.privacy.section"
              icon={Eye}
              title="Privacy"
              description="Decide what SecureBrowse keeps and shares."
            >
              <SettingRow
                ocid="details.privacy.store_history.switch"
                icon={Database}
                tone="primary"
                title="Local-only history"
                description="Keep scan results on this device only. Nothing leaves your browser."
                checked={settings.storeHistory}
                onCheckedChange={(checked) =>
                  updateSettings({ storeHistory: checked })
                }
              />
              <SettingRow
                ocid="details.privacy.share_stats.switch"
                icon={Radar}
                tone="success"
                title="Anonymous threat sharing"
                description="Share stripped-down threat signals to improve detection for everyone."
                checked={settings.shareAnonymousStats}
                onCheckedChange={(checked) =>
                  updateSettings({ shareAnonymousStats: checked })
                }
              />
            </SettingsSection>

            <SettingsSection
              ocid="details.preferences.section"
              icon={ShieldCheck}
              title="Protection preferences"
              description="Choose how aggressively SecureBrowse steps in."
            >
              <SettingRow
                ocid="details.preferences.realtime_scan.switch"
                icon={Radar}
                tone="primary"
                title="Real-time scanning"
                description="Check every page as it loads before you interact with it."
                checked={protectionEnabled}
                onCheckedChange={handleProtectionToggle}
              />
              <SettingRow
                ocid="details.preferences.warning_pages.switch"
                icon={ShieldAlert}
                tone="warning"
                title="Warning pages"
                description="Show a full-screen warning before opening risky sites."
                checked={settings.warnSuspicious}
                onCheckedChange={(checked) =>
                  updateSettings({ warnSuspicious: checked })
                }
              />
            </SettingsSection>

            <SettingsSection
              ocid="details.history_controls.section"
              icon={History}
              title="Local scan history"
              description="Stored on this device and never uploaded."
            >
              <div className="rounded-xl border border-border/70 bg-card/60 p-3.5">
                <div className="flex items-baseline justify-between">
                  <p className="text-[13px] font-medium text-foreground">
                    History size
                  </p>
                  <p className="tabular text-[12px] text-muted-foreground">
                    <span className="font-semibold text-foreground">
                      {used}
                    </span>{" "}
                    / {HISTORY_CAP} records
                  </p>
                </div>
                <div
                  data-ocid="details.history.size_indicator"
                  className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted"
                  role="progressbar"
                  tabIndex={0}
                  aria-valuenow={used}
                  aria-valuemin={0}
                  aria-valuemax={HISTORY_CAP}
                  aria-label="Scan history usage"
                >
                  <div
                    className="h-full rounded-full bg-gradient-primary transition-[width] duration-500"
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <Button
                  type="button"
                  variant="outline"
                  data-ocid="details.history.clear_button"
                  onClick={() => setClearOpen(true)}
                  disabled={used === 0}
                  className="mt-3 h-9 w-full rounded-lg border-destructive/30 bg-transparent text-[13px] text-destructive hover:bg-destructive/10 hover:text-destructive"
                >
                  <Trash2 className="size-3.5" strokeWidth={2.2} />
                  {used === 0 ? "History is empty" : "Clear history"}
                </Button>
              </div>
            </SettingsSection>

            <SettingsSection
              ocid="details.lock.section"
              icon={Lock}
              title="Protection lock"
              description="Prevent accidental changes to your protection."
            >
              <SettingRow
                ocid="details.lock.toggle.switch"
                icon={Lock}
                tone="warning"
                title="Lock protection settings"
                description="Require a PIN before protection can be turned off or changed."
                checked={settings.lockProtection}
                onCheckedChange={(checked) =>
                  updateSettings({ lockProtection: checked })
                }
              />
              {settings.lockProtection ? (
                <PinSetup
                  hasPin={pin !== null}
                  onSave={(value) => {
                    setPin(value);
                    toast.success("PIN protection enabled", {
                      description: "You'll need this PIN to change protection.",
                    });
                  }}
                  onRemove={() => {
                    setPin(null);
                    toast("PIN removed", {
                      description: "Protection settings can be changed freely.",
                    });
                  }}
                />
              ) : null}
            </SettingsSection>
          </div>
        </div>

        <footer className="mt-8 border-t border-border/60 pt-4 text-center">
          <a
            href={`https://caffeine.ai?utm_source=caffeine-footer&utm_medium=referral&utm_content=${encodeURIComponent(
              typeof window !== "undefined" ? window.location.hostname : "",
            )}`}
            target="_blank"
            rel="noreferrer"
            className="text-[11px] text-muted-foreground transition-smooth hover:text-foreground"
          >
            © {new Date().getFullYear()}. Built with love using caffeine.ai
          </a>
        </footer>
      </main>

      <ClearHistoryDialog
        open={clearOpen}
        onOpenChange={setClearOpen}
        count={used}
        onConfirm={() => {
          clearHistory();
          toast.success("Scan history cleared", {
            description: "Your protection settings are unchanged.",
          });
        }}
      />
    </div>
  );
}
