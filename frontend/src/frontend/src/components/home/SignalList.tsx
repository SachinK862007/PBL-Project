import type { DetectionSignal, SignalTone } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  type LucideIcon,
  ShieldAlert,
} from "lucide-react";

const TONE_STYLES: Record<
  SignalTone,
  { icon: LucideIcon; well: string; iconClass: string; detail: string }
> = {
  success: {
    icon: CheckCircle2,
    well: "bg-success/12 border-success/25",
    iconClass: "text-success",
    detail: "text-success",
  },
  warning: {
    icon: AlertTriangle,
    well: "bg-warning/12 border-warning/25",
    iconClass: "text-warning",
    detail: "text-warning",
  },
  info: {
    icon: Info,
    well: "bg-primary/12 border-primary/25",
    iconClass: "text-primary",
    detail: "text-muted-foreground",
  },
  destructive: {
    icon: ShieldAlert,
    well: "bg-destructive/12 border-destructive/25",
    iconClass: "text-destructive",
    detail: "text-destructive",
  },
};

export function SignalList({ signals }: { signals: DetectionSignal[] }) {
  return (
    <ul data-ocid="home.signals.list" className="flex flex-col gap-2">
      {signals.map((signal, index) => {
        const tone = TONE_STYLES[signal.tone];
        const Icon = tone.icon;
        return (
          <li
            key={signal.id}
            data-ocid={`home.signals.item.${index + 1}`}
            className="flex items-center gap-3 rounded-xl border border-border/70 bg-card/50 px-3 py-2.5 transition-smooth hover:border-border hover:bg-card/80"
          >
            <span
              className={cn(
                "grid size-9 shrink-0 place-items-center rounded-full border",
                tone.well,
              )}
            >
              <Icon
                className={cn("size-[18px]", tone.iconClass)}
                strokeWidth={2.2}
              />
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[13px] font-semibold text-foreground">
                {signal.label}
              </p>
              <p className={cn("truncate text-xs", tone.detail)}>
                {signal.detail}
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
