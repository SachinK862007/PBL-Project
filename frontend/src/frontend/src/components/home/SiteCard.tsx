import type { ScanRecord } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { BadgeCheck, Globe, ShieldQuestion } from "lucide-react";

export function SiteCard({ site }: { site: ScanRecord }) {
  return (
    <div
      data-ocid="home.site_card"
      className="flex items-center gap-3 rounded-xl border border-border bg-card/70 px-3.5 py-3 shadow-subtle"
    >
      <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-border bg-secondary/60">
        <Globe className="size-5 text-primary" strokeWidth={2.1} />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-[10px] font-medium uppercase tracking-[0.12em] text-muted-foreground">
          Current site
        </p>
        <p className="truncate font-display text-[15px] font-semibold text-foreground">
          {site.domain}
        </p>
      </div>
      <span
        data-ocid="home.site_verified_badge"
        className={cn(
          "inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium",
          site.verified
            ? "border-success/30 bg-success/12 text-success"
            : "border-warning/30 bg-warning/12 text-warning",
        )}
      >
        {site.verified ? (
          <BadgeCheck className="size-3.5" strokeWidth={2.4} />
        ) : (
          <ShieldQuestion className="size-3.5" strokeWidth={2.4} />
        )}
        {site.verified ? "Verified" : "Unverified"}
      </span>
    </div>
  );
}
