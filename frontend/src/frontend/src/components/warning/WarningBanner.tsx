import { cn } from "@/lib/utils";
import { ShieldAlert } from "lucide-react";

interface WarningBannerProps {
  domain: string;
  score: number;
}

export function WarningBanner({ domain, score }: WarningBannerProps) {
  return (
    <div
      data-ocid="warning.banner"
      className="relative overflow-hidden rounded-2xl border border-destructive/35 bg-destructive/10 px-4 py-5 text-center shadow-danger-glow"
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(120%_90%_at_50%_-20%,oklch(0.63_0.2_22/0.28),transparent_65%)]"
      />
      <div className="relative flex flex-col items-center gap-3">
        <span className="relative grid size-14 place-items-center rounded-full bg-destructive/15 ring-1 ring-destructive/40">
          <span
            aria-hidden="true"
            className="absolute inset-0 rounded-full bg-destructive/25 animate-pulse-ring"
          />
          <ShieldAlert
            className="relative size-7 text-destructive"
            strokeWidth={2.2}
          />
        </span>

        <span className="inline-flex items-center gap-1.5 rounded-full border border-destructive/40 bg-destructive/15 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-destructive">
          High Risk · Score {score}/100
        </span>

        <h1 className="font-display text-[22px] font-semibold leading-tight tracking-tight text-foreground">
          This site may be unsafe
        </h1>

        <p className="max-w-[30ch] text-[13px] leading-relaxed text-muted-foreground">
          SecureBrowse blocked{" "}
          <span
            data-ocid="warning.domain"
            className={cn(
              "break-all font-mono text-[12.5px] font-medium text-foreground",
            )}
          >
            {domain}
          </span>{" "}
          because it shows signs of a phishing attempt.
        </p>
      </div>
    </div>
  );
}
