import { riskMeta } from "@/lib/risk";
import type { ScanRecord } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  CheckCircle2,
  Lightbulb,
  ShieldAlert,
} from "lucide-react";
import { ScoreGauge } from "./ScoreGauge";
import { SignalRow } from "./SignalRow";

const RECOMMENDATION: Record<ScanRecord["level"], string> = {
  safe: "Safe to continue. Keep protection on and avoid entering sensitive data on unfamiliar pages.",
  suspicious:
    "Proceed with caution. Do not enter passwords or payment details until you confirm the site is legitimate.",
  "high-risk":
    "Leave this site now. Close the tab and never enter credentials or payment information here.",
};

export function ScanResultPanel({ record }: { record: ScanRecord }) {
  const meta = riskMeta(record.level);
  const RecIcon =
    record.level === "safe"
      ? CheckCircle2
      : record.level === "suspicious"
        ? AlertTriangle
        : ShieldAlert;

  return (
    <div
      data-ocid="scan.result_panel"
      className="animate-fade-in-up rounded-2xl border border-border bg-gradient-panel p-4 shadow-panel"
    >
      <div className="flex flex-col items-center">
        <ScoreGauge score={record.score} />
        <p className="mt-3 text-center text-[13px] text-muted-foreground">
          {record.explanation}
        </p>
      </div>

      <ul className="mt-4 space-y-3">
        {record.signals.map((signal) => (
          <SignalRow key={signal.id} signal={signal} />
        ))}
      </ul>

      {record.warningSigns.length > 0 && (
        <div
          data-ocid="scan.warning_signs"
          className="mt-4 rounded-xl border border-border bg-background/40 p-3"
        >
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            Detected warning signs
          </p>
          <ul className="space-y-1.5">
            {record.warningSigns.map((sign) => (
              <li
                key={sign}
                className="flex items-start gap-2 text-xs leading-relaxed text-foreground/90"
              >
                <span
                  className={cn(
                    "mt-1.5 size-1.5 shrink-0 rounded-full",
                    meta.tone === "success" ? "bg-success" : "bg-warning",
                  )}
                />
                {sign}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div
        data-ocid="scan.recommendation"
        className={cn(
          "mt-4 flex items-start gap-2.5 rounded-xl border p-3",
          meta.borderClass,
          meta.bgClass,
        )}
      >
        <RecIcon
          className={cn("mt-0.5 size-4 shrink-0", meta.textClass)}
          strokeWidth={2.2}
        />
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            Recommendation
          </p>
          <p className="mt-0.5 text-xs leading-relaxed text-foreground">
            {RECOMMENDATION[record.level]}
          </p>
        </div>
      </div>

      <p className="mt-3 flex items-center justify-center gap-1.5 text-[10px] text-muted-foreground">
        <Lightbulb className="size-3" />
        Simulated result for demonstration only
      </p>
    </div>
  );
}
