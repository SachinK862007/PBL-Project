import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

interface SettingRowProps {
  icon: LucideIcon;
  title: string;
  description: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  ocid: string;
  disabled?: boolean;
  tone?: "primary" | "success" | "warning";
}

const TONE_STYLES: Record<
  NonNullable<SettingRowProps["tone"]>,
  { wrap: string; icon: string }
> = {
  primary: {
    wrap: "bg-primary/12 border-primary/25",
    icon: "text-primary",
  },
  success: {
    wrap: "bg-success/12 border-success/25",
    icon: "text-success",
  },
  warning: {
    wrap: "bg-warning/12 border-warning/25",
    icon: "text-warning",
  },
};

export function SettingRow({
  icon: Icon,
  title,
  description,
  checked,
  onCheckedChange,
  ocid,
  disabled = false,
  tone = "primary",
}: SettingRowProps) {
  const styles = TONE_STYLES[tone];
  const labelId = `${ocid}-label`;

  return (
    <div
      className={cn(
        "flex items-start gap-3 rounded-xl border border-border/70 bg-card/60 p-3 transition-smooth",
        disabled && "opacity-60",
      )}
    >
      <span
        className={cn(
          "mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg border",
          styles.wrap,
        )}
      >
        <Icon className={cn("size-4", styles.icon)} strokeWidth={2.2} />
      </span>
      <div className="min-w-0 flex-1">
        <p
          id={labelId}
          className="text-[13px] font-medium leading-snug text-foreground"
        >
          {title}
        </p>
        <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
          {description}
        </p>
      </div>
      <Switch
        data-ocid={ocid}
        checked={checked}
        onCheckedChange={onCheckedChange}
        disabled={disabled}
        aria-labelledby={labelId}
        className="mt-1"
      />
    </div>
  );
}

export function SettingsSection({
  title,
  description,
  icon: Icon,
  children,
  ocid,
}: {
  title: string;
  description?: string;
  icon: LucideIcon;
  children: ReactNode;
  ocid: string;
}) {
  return (
    <section data-ocid={ocid} className="space-y-2.5">
      <div className="flex items-center gap-2 px-0.5">
        <Icon className="size-3.5 text-muted-foreground" strokeWidth={2.2} />
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
          {title}
        </h2>
      </div>
      {description ? (
        <p className="-mt-1 px-0.5 text-[11px] leading-relaxed text-muted-foreground/80">
          {description}
        </p>
      ) : null}
      <div className="space-y-2">{children}</div>
    </section>
  );
}
