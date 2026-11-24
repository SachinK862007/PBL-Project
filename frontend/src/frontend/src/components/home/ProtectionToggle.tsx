import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import { ShieldCheck, ShieldOff } from "lucide-react";

interface ProtectionToggleProps {
  enabled: boolean;
  onChange: (enabled: boolean) => void;
}

export function ProtectionToggle({ enabled, onChange }: ProtectionToggleProps) {
  return (
    <div
      data-ocid="home.protection_toggle.panel"
      className={cn(
        "flex items-center gap-3 rounded-xl border px-3.5 py-3 transition-smooth",
        enabled
          ? "border-success/30 bg-success/[0.07]"
          : "border-border bg-muted/30",
      )}
    >
      <span
        className={cn(
          "grid size-9 shrink-0 place-items-center rounded-full border transition-smooth",
          enabled
            ? "border-success/30 bg-success/15 text-success"
            : "border-border bg-secondary/60 text-muted-foreground",
        )}
      >
        {enabled ? (
          <ShieldCheck className="size-[18px]" strokeWidth={2.3} />
        ) : (
          <ShieldOff className="size-[18px]" strokeWidth={2.3} />
        )}
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-[13px] font-semibold text-foreground">
          Protection {enabled ? "ON" : "OFF"}
        </p>
        <p className="truncate text-xs text-muted-foreground">
          {enabled
            ? "Scanning every page you open"
            : "Sites are not being checked"}
        </p>
      </div>
      <Switch
        data-ocid="home.protection_toggle.switch"
        checked={enabled}
        onCheckedChange={onChange}
        aria-label="Toggle protection"
        className={cn(
          "h-6 w-11 [&_[data-slot=switch-thumb]]:size-5",
          enabled && "data-[state=checked]:bg-success",
        )}
      />
    </div>
  );
}
