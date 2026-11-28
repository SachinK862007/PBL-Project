import { clampScore, riskMetaFromScore } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { motion, useReducedMotion } from "motion/react";
import { useEffect, useState } from "react";

const SIZE = 196;
const STROKE = 12;
const RADIUS = (SIZE - STROKE) / 2;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const ARC = 0.78; // 78% of the circle, leaving a gap at the bottom

interface RiskGaugeProps {
  score: number;
  disabled?: boolean;
}

export function RiskGauge({ score, disabled = false }: RiskGaugeProps) {
  const reduceMotion = useReducedMotion();
  const target = clampScore(score);
  const meta = riskMetaFromScore(target);
  const [display, setDisplay] = useState(reduceMotion ? target : 0);

  useEffect(() => {
    if (reduceMotion) {
      setDisplay(target);
      return;
    }
    let frame = 0;
    const start = performance.now();
    const duration = 900;
    const from = 0;
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - (1 - t) ** 3;
      setDisplay(Math.round(from + (target - from) * eased));
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, reduceMotion]);

  const progress = (display / 100) * ARC;
  const trackLength = CIRCUMFERENCE * ARC;
  const arcColor = disabled ? "oklch(var(--muted-foreground))" : meta.color;

  return (
    <div
      data-ocid="home.risk_gauge"
      data-score={target}
      data-level={meta.level}
      className={cn(
        "relative mx-auto grid w-full max-w-[196px] place-items-center transition-smooth",
        disabled && "opacity-55 grayscale",
      )}
      style={{ aspectRatio: "1 / 1" }}
    >
      <svg
        viewBox={`0 0 ${SIZE} ${SIZE}`}
        className="size-full -rotate-[126deg]"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="gauge-fill" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="oklch(var(--primary))" />
            <stop offset="100%" stopColor={meta.color} />
          </linearGradient>
        </defs>
        <circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          strokeWidth={STROKE}
          strokeLinecap="round"
          className="ring-gauge"
          strokeDasharray={`${trackLength} ${CIRCUMFERENCE}`}
        />
        <motion.circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          strokeWidth={STROKE}
          strokeLinecap="round"
          stroke={disabled ? arcColor : "url(#gauge-fill)"}
          strokeDasharray={`${CIRCUMFERENCE * progress} ${CIRCUMFERENCE}`}
          initial={false}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.3 }}
          style={{
            filter: disabled
              ? "none"
              : `drop-shadow(0 0 6px ${meta.color.replace(")", " / 0.45)")})`,
          }}
        />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="flex items-baseline gap-0.5">
          <span className="tabular font-display text-[52px] font-semibold leading-none text-foreground">
            {display}
          </span>
          <span className="text-sm font-medium text-muted-foreground">
            /100
          </span>
        </div>
        <span
          className={cn(
            "mt-1.5 text-[13px] font-semibold uppercase tracking-[0.14em]",
            disabled ? "text-muted-foreground" : meta.textClass,
          )}
        >
          {disabled ? "Paused" : meta.label}
        </span>
      </div>
    </div>
  );
}
