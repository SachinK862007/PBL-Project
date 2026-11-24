import type { DetectionSignal, SignalTone } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";

const TONE_STYLES: Record<
  SignalTone,
  { well: string; icon: string; Icon: typeof CheckCircle2 }
> = {
  success: {
    well: "bg-success/12 text-success",
    icon: "text-success",
    Icon: CheckCircle2,
  },
  warning: {
    well: "bg-warning/12 text-warning",
    icon: "text-warning",
    Icon: AlertTriangle,
  },
  info: {
    well: "bg-primary/12 text-primary",
    icon: "text-primary",
    Icon: Info,
  },
  destructive: {
    well: "bg-destructive/12 text-destructive",
    icon: "text-destructive",
    Icon: ShieldAlert,
  },
};

export function SignalRow({ signal }: { signal: DetectionSignal }) {
  const tone = TONE_STYLES[signal.tone];
  const Icon = tone.Icon;
  return (
    <li className="flex items-center gap-3">
      <span
        className={cn(
          "grid size-9 shrink-0 place-items-center rounded-full",
          tone.well,
        )}
      >
        <Icon className="size-[18px]" strokeWidth={2.2} />
      </span>
      <div className="min-w-0">
        <p className="truncate text-[13px] font-semibold text-foreground">
          {signal.label}
        </p>
        <p className={cn("truncate text-xs", tone.icon)}>{signal.detail}</p>
      </div>
    </li>
  );
}
