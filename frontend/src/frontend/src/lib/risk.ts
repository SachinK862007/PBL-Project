export type RiskLevel = "safe" | "suspicious" | "high-risk";

export interface RiskMeta {
  level: RiskLevel;
  label: string;
  /** Semantic token name used for text/border/bg tinting. */
  tone: "success" | "warning" | "destructive";
  /** Tailwind text class for the level label. */
  textClass: string;
  /** Tailwind background tint class for chips and icon wells. */
  bgClass: string;
  /** Tailwind border class for outlined chips. */
  borderClass: string;
  /** Raw OKLCH color string for SVG strokes and gradients. */
  color: string;
}

const RISK_META: Record<RiskLevel, RiskMeta> = {
  safe: {
    level: "safe",
    label: "Safe",
    tone: "success",
    textClass: "text-success",
    bgClass: "bg-success/12",
    borderClass: "border-success/30",
    color: "oklch(var(--success))",
  },
  suspicious: {
    level: "suspicious",
    label: "Suspicious",
    tone: "warning",
    textClass: "text-warning",
    bgClass: "bg-warning/12",
    borderClass: "border-warning/30",
    color: "oklch(var(--warning))",
  },
  "high-risk": {
    level: "high-risk",
    label: "High Risk",
    tone: "destructive",
    textClass: "text-destructive",
    bgClass: "bg-destructive/12",
    borderClass: "border-destructive/30",
    color: "oklch(var(--destructive))",
  },
};

/** Map a 0-100 risk score to its level. Higher score = safer. */
export function riskLevelFromScore(score: number): RiskLevel {
  if (score >= 70) return "safe";
  if (score >= 40) return "suspicious";
  return "high-risk";
}

export function riskMeta(level: RiskLevel): RiskMeta {
  return RISK_META[level];
}

export function riskMetaFromScore(score: number): RiskMeta {
  return RISK_META[riskLevelFromScore(score)];
}

/** Clamp any incoming score into the 0-100 gauge range. */
export function clampScore(score: number): number {
  if (Number.isNaN(score)) return 0;
  return Math.min(100, Math.max(0, Math.round(score)));
}
