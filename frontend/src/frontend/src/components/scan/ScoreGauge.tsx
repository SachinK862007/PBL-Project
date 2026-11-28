import { clampScore, riskMetaFromScore } from "@/lib/risk";
import { cn } from "@/lib/utils";

interface ScoreGaugeProps {
  score: number;
  size?: number;
  className?: string;
}

const STROKE = 10;

/** Circular risk gauge: blue→green arc for safe, amber/red for risk. */
export function ScoreGauge({ score, size = 168, className }: ScoreGaugeProps) {
  const value = clampScore(score);
  const meta = riskMetaFromScore(value);
  const radius = (size - STROKE) / 2;
  const circumference = 2 * Math.PI * radius;
  const dash = (value / 100) * circumference;
  const center = size / 2;

  return (
    <div
      className={cn("relative grid place-items-center", className)}
      style={{ width: size, height: size }}
      data-ocid="scan.score_gauge"
      aria-label={`Risk score ${value} out of 100, ${meta.label}`}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="gauge-arc" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="oklch(var(--primary))" />
            <stop offset="100%" stopColor={meta.color} />
          </linearGradient>
        </defs>
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          strokeWidth={STROKE}
          className="ring-gauge"
        />
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          strokeWidth={STROKE}
          strokeLinecap="round"
          stroke="url(#gauge-arc)"
          strokeDasharray={`${dash} ${circumference}`}
          style={{
            transition: "stroke-dasharray 0.9s cubic-bezier(0.4,0,0.2,1)",
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="flex items-baseline gap-0.5">
          <span className="tabular font-display text-[44px] font-bold leading-none text-foreground">
            {value}
          </span>
          <span className="text-xs font-medium text-muted-foreground">
            /100
          </span>
        </div>
        <span
          className={cn(
            "mt-1 font-display text-sm font-semibold uppercase tracking-wider",
            meta.textClass,
          )}
        >
          {meta.label}
        </span>
      </div>
    </div>
  );
}
