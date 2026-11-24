import { cn } from "@/lib/utils";
import { AlertTriangle, ShieldX } from "lucide-react";

interface ReasonListProps {
  reasons: string[];
}

export function ReasonList({ reasons }: ReasonListProps) {
  return (
    <section
      data-ocid="warning.reasons.section"
      aria-labelledby="warning-reasons-heading"
      className="rounded-2xl border border-border bg-card/80 p-4 shadow-panel"
    >
      <div className="mb-3 flex items-center gap-2">
        <span className="grid size-6 place-items-center rounded-md bg-destructive/12 text-destructive">
          <ShieldX className="size-3.5" strokeWidth={2.4} />
        </span>
        <h2
          id="warning-reasons-heading"
          className="font-display text-[13px] font-semibold tracking-tight text-foreground"
        >
          Why this site is flagged
        </h2>
        <span className="ml-auto rounded-full bg-muted/60 px-2 py-0.5 text-[10px] font-medium tabular text-muted-foreground">
          {reasons.length} signals
        </span>
      </div>

      <ul data-ocid="warning.reasons.list" className="flex flex-col gap-2">
        {reasons.map((reason, index) => (
          <li
            key={reason}
            data-ocid={`warning.reasons.item.${index + 1}`}
            className={cn(
              "flex items-start gap-2.5 rounded-xl border border-destructive/20 bg-destructive/[0.06] px-3 py-2.5",
            )}
          >
            <AlertTriangle
              className="mt-0.5 size-4 shrink-0 text-destructive"
              strokeWidth={2.2}
            />
            <span className="min-w-0 text-[12.5px] leading-relaxed text-foreground/90">
              {reason}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
